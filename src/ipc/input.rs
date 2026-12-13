//! File input / output normalisation for the IPC layer.
//!
//! The webview never sends large files as JSON. A file argument is either a **path** (Rust reads
//! it) or **inline base64 data** (small, in-memory blobs); results are either **written to a path**
//! or **returned as base64**. Loading validates the input and fails with a stable, descriptive
//! error (`fileNotFound`, `fileNotAFile`, `fileUnreadable`, `fileEmpty`, `fileTooLarge`,
//! `fileInvalid`) instead of an opaque I/O message.

use std::fs::{self, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::path::{Path, PathBuf};

use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::{Deserialize, Serialize};

use crate::error::{Result, SignatureClientError};

/// Largest file loaded into memory (signing hashes and re-embeds the whole file).
pub const DEFAULT_MAX_FILE_BYTES: u64 = 1024 * 1024 * 1024;
/// Inline IPC payloads are intentionally smaller than path-backed file inputs.
pub const DEFAULT_MAX_INLINE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Inline base64 output duplicates the payload in memory and is capped separately.
pub const DEFAULT_MAX_INLINE_OUTPUT_BYTES: usize = 64 * 1024 * 1024;
/// Bound user-controlled filesystem path and metadata strings before further processing.
pub const MAX_PATH_BYTES: usize = 16 * 1024;
pub const MAX_FILE_NAME_BYTES: usize = 255;
pub const MAX_MIME_TYPE_BYTES: usize = 255;

fn validate_text_field(value: &str, max_bytes: usize, label: &str) -> Result<()> {
    let has_spoofing_control = value.chars().any(|ch| {
        ch.is_control()
            || matches!(
                ch,
                '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}'
            )
    });
    if value.trim().is_empty() || value.len() > max_bytes || has_spoofing_control {
        return Err(err(
            "fileInvalid",
            format!("Invalid {label}: it is empty, too long, or contains control characters."),
        ));
    }
    Ok(())
}

fn validate_metadata(name: Option<&str>, mime_type: Option<&str>) -> Result<()> {
    if let Some(name) = name {
        validate_text_field(name, MAX_FILE_NAME_BYTES, "file name")?;
    }
    if let Some(mime_type) = mime_type {
        validate_text_field(mime_type, MAX_MIME_TYPE_BYTES, "MIME type")?;
        if mime_type.trim() != mime_type {
            return Err(err(
                "fileInvalid",
                "MIME type must not contain surrounding whitespace.",
            ));
        }
    }
    Ok(())
}

fn max_base64_encoded_len(max_bytes: u64) -> usize {
    let encoded = (max_bytes as u128).div_ceil(3) * 4;
    encoded.min(usize::MAX as u128) as usize
}

fn check_inline_output_size(len: usize) -> Result<()> {
    if len > DEFAULT_MAX_INLINE_OUTPUT_BYTES {
        return Err(err(
            "fileTooLarge",
            format!(
                "Inline output exceeds the {} MiB limit; provide an output path instead.",
                DEFAULT_MAX_INLINE_OUTPUT_BYTES / (1024 * 1024)
            ),
        ));
    }
    Ok(())
}

fn err(kind: &'static str, message: impl Into<String>) -> SignatureClientError {
    SignatureClientError::FileInput {
        kind,
        message: message.into(),
    }
}

/// A file argument: `{ "path": "C:\\docs\\a.pdf" }` or `{ "data": "<base64>", "name": "a.pdf" }`.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub enum FileInput {
    Path {
        path: String,
        #[serde(default)]
        mime_type: Option<String>,
    },
    Bytes {
        /// Standard base64.
        data: String,
        #[serde(default)]
        name: Option<String>,
        #[serde(default)]
        mime_type: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct LoadedFile {
    pub bytes: Vec<u8>,
    /// File name (from the path, or the `name` of inline data).
    pub name: Option<String>,
    /// Explicit MIME type, else guessed from the extension.
    pub mime_type: Option<String>,
    pub path: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy)]
pub struct LoadLimits {
    pub max_bytes: u64,
    pub allow_empty: bool,
}

impl Default for LoadLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_FILE_BYTES,
            allow_empty: false,
        }
    }
}

/// MIME type from a file extension, for the formats the signature handlers understand.
pub fn mime_from_name(name: &str) -> Option<String> {
    let ext = Path::new(name).extension()?.to_str()?.to_ascii_lowercase();
    let mime = match ext.as_str() {
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "svg" => "image/svg+xml",
        "mp3" => "audio/mpeg",
        "wav" => "audio/wav",
        "ogg" => "audio/ogg",
        "flac" => "audio/flac",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "txt" | "log" => "text/plain",
        "md" => "text/markdown",
        "json" => "application/json",
        "html" | "htm" => "text/html",
        "xml" => "application/xml",
        "csv" => "text/csv",
        "zip" => "application/zip",
        "docx" => "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "xlsx" => "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "pptx" => "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _ => return None,
    };
    Some(mime.to_string())
}

impl FileInput {
    pub fn load(&self) -> Result<LoadedFile> {
        self.load_with(LoadLimits::default())
    }

    pub fn load_with(&self, limits: LoadLimits) -> Result<LoadedFile> {
        match self {
            Self::Path { path, mime_type } => load_path(path, mime_type.clone(), limits),
            Self::Bytes {
                data,
                name,
                mime_type,
            } => {
                validate_metadata(name.as_deref(), mime_type.as_deref())?;
                let encoded = data.trim();
                let inline_limit = limits.max_bytes.min(DEFAULT_MAX_INLINE_FILE_BYTES);
                if encoded.len() > max_base64_encoded_len(inline_limit) {
                    return Err(err(
                        "fileTooLarge",
                        "The encoded inline file exceeds the configured input size limit.",
                    ));
                }
                let bytes = STANDARD.decode(encoded).map_err(|_| {
                    err(
                        "fileInvalid",
                        "The file data is not valid base64. Send a path instead, or encode the \
                         bytes as standard base64.",
                    )
                })?;
                check_size(
                    bytes.len() as u64,
                    "inline data",
                    LoadLimits {
                        max_bytes: inline_limit,
                        allow_empty: limits.allow_empty,
                    },
                )?;
                Ok(LoadedFile {
                    mime_type: mime_type
                        .clone()
                        .or_else(|| name.as_deref().and_then(mime_from_name)),
                    name: name.clone(),
                    bytes,
                    path: None,
                })
            }
        }
    }
}

fn check_size(len: u64, what: &str, limits: LoadLimits) -> Result<()> {
    if len == 0 && !limits.allow_empty {
        return Err(err("fileEmpty", format!("The file is empty: {what}")));
    }
    if len > limits.max_bytes {
        return Err(err(
            "fileTooLarge",
            format!(
                "The file is too large to process in memory ({} MB; the limit is {} MB): {what}",
                len / (1024 * 1024),
                limits.max_bytes / (1024 * 1024)
            ),
        ));
    }
    Ok(())
}

fn load_path(raw: &str, mime_type: Option<String>, limits: LoadLimits) -> Result<LoadedFile> {
    validate_text_field(raw, MAX_PATH_BYTES, "file path")?;
    validate_metadata(None, mime_type.as_deref())?;
    let trimmed = raw.trim();
    let path = PathBuf::from(trimmed);

    // Inspect and read through the same open handle. The bounded read also catches a file that
    // grows after metadata() rather than trusting the earlier size check.
    let file = fs::File::open(&path).map_err(|error| match error.kind() {
        ErrorKind::NotFound => err("fileNotFound", format!("File not found: {trimmed}")),
        ErrorKind::PermissionDenied => err(
            "fileUnreadable",
            format!("Permission denied reading: {trimmed}"),
        ),
        _ => err("fileUnreadable", format!("Cannot open {trimmed}: {error}")),
    })?;
    let meta = file.metadata().map_err(|error| {
        err(
            "fileUnreadable",
            format!("Cannot inspect {trimmed}: {error}"),
        )
    })?;
    if !meta.is_file() {
        return Err(err(
            "fileNotAFile",
            format!("Not a file (is it a folder?): {trimmed}"),
        ));
    }
    check_size(meta.len(), trimmed, limits)?;

    let mut bytes = Vec::new();
    file.take(limits.max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| match error.kind() {
            ErrorKind::NotFound => err("fileNotFound", format!("File not found: {trimmed}")),
            ErrorKind::PermissionDenied => err(
                "fileUnreadable",
                format!("Permission denied reading: {trimmed}"),
            ),
            _ => err(
                "fileUnreadable",
                format!("Could not read {trimmed}: {error}"),
            ),
        })?;
    check_size(bytes.len() as u64, trimmed, limits)?;

    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_string);
    validate_metadata(name.as_deref(), mime_type.as_deref())?;
    Ok(LoadedFile {
        mime_type: mime_type.or_else(|| name.as_deref().and_then(mime_from_name)),
        name,
        bytes,
        path: Some(path),
    })
}

// ─── Output ──────────────────────────────────────────────────────────────────

/// Where a result goes. Omit `path` to get the bytes back inline (base64).
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OutputTarget {
    #[serde(default)]
    pub path: Option<String>,
    /// Replace an existing file (default: fail with `fileExists`).
    #[serde(default)]
    pub overwrite: bool,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct BytesOutput {
    pub size: usize,
    /// Present when written to disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// Present when returned inline (base64).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<String>,
}

/// Write `bytes` to `target.path` (atomically, via a temp file) or return them inline.
pub fn deliver(bytes: Vec<u8>, target: Option<&OutputTarget>) -> Result<BytesOutput> {
    let size = bytes.len();
    match target.and_then(|t| t.path.as_deref().map(|p| (p, t.overwrite))) {
        None => {
            check_inline_output_size(size)?;
            Ok(BytesOutput {
                size,
                path: None,
                data: Some(STANDARD.encode(&bytes)),
            })
        }
        Some((raw, overwrite)) => {
            write_atomic(raw, &bytes, overwrite)?;
            Ok(BytesOutput {
                size,
                path: Some(raw.to_string()),
                data: None,
            })
        }
    }
}

fn write_atomic(raw: &str, bytes: &[u8], overwrite: bool) -> Result<()> {
    validate_text_field(raw, MAX_PATH_BYTES, "output path")?;
    let trimmed = raw.trim();
    let dest = PathBuf::from(trimmed);

    let existing = match fs::symlink_metadata(&dest) {
        Ok(metadata) => Some(metadata),
        Err(error) if error.kind() == ErrorKind::NotFound => None,
        Err(error) => {
            return Err(err(
                "fileWriteFailed",
                format!("Cannot inspect output path {trimmed}: {error}"),
            ))
        }
    };
    if let Some(metadata) = existing {
        if metadata.file_type().is_symlink() {
            return Err(err(
                "fileInvalid",
                "The output path must not be a symbolic link.",
            ));
        }
        if metadata.is_dir() {
            return Err(err(
                "fileInvalid",
                format!("The output path is a folder, not a file: {trimmed}"),
            ));
        }
        if !overwrite {
            return Err(err(
                "fileExists",
                format!("A file already exists at {trimmed}"),
            ));
        }
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."));
    if !parent.is_dir() {
        return Err(err(
            "fileInvalid",
            format!("The output folder does not exist: {}", parent.display()),
        ));
    }

    // The temporary name is independent of caller-controlled path components. create_new()
    // prevents following a pre-created symlink at that name.
    let tmp = parent.join(format!(
        ".majik-output-{}.tmp",
        uuid::Uuid::new_v4().simple()
    ));
    let write = || -> std::io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);

        if overwrite {
            if let Ok(metadata) = fs::symlink_metadata(&dest) {
                if metadata.file_type().is_symlink() || metadata.is_dir() {
                    return Err(std::io::Error::new(
                        ErrorKind::PermissionDenied,
                        "refusing to replace a symlink or directory",
                    ));
                }
            }
            fs::rename(&tmp, &dest)
        } else {
            // Atomically publish the completed file without clobbering a racing destination.
            fs::hard_link(&tmp, &dest)?;
            let _ = fs::remove_file(&tmp);
            Ok(())
        }
    };

    write().map_err(|error| {
        let _ = fs::remove_file(&tmp);
        if error.kind() == ErrorKind::AlreadyExists && !overwrite {
            err("fileExists", format!("A file already exists at {trimmed}"))
        } else {
            err(
                "fileWriteFailed",
                format!("Could not write {trimmed}: {error}"),
            )
        }
    })
}

/// `<dir>/<name>`, validating that `dir` is an existing folder (for batch outputs).
pub fn join_output_dir(dir: &str, name: &str) -> Result<String> {
    validate_text_field(dir, MAX_PATH_BYTES, "output directory")?;
    validate_text_field(name, MAX_FILE_NAME_BYTES, "output file name")?;
    let trimmed = dir.trim();
    if trimmed.is_empty() || !Path::new(trimmed).is_dir() {
        return Err(err(
            "fileInvalid",
            format!("The output folder does not exist: {trimmed}"),
        ));
    }
    let safe = Path::new(name)
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| err("fileInvalid", format!("Invalid file name: {name}")))?;
    Ok(Path::new(trimmed).join(safe).to_string_lossy().into_owned())
}

/// `MajikSignatureEnvelope::to_mjksig_bytes()` returns `Vec<u8>` in `majik-signature` 1.0.x and
/// `Result<Vec<u8>, _>` in 1.1.x. This adapter lets the crate compile against both.
pub(crate) trait IntoMjksig {
    fn into_mjksig(self) -> Result<Vec<u8>>;
}

impl IntoMjksig for Vec<u8> {
    fn into_mjksig(self) -> Result<Vec<u8>> {
        Ok(self)
    }
}

impl IntoMjksig for std::result::Result<Vec<u8>, majik_signature::MajikSignatureError> {
    fn into_mjksig(self) -> Result<Vec<u8>> {
        self.map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workspace() -> PathBuf {
        let path = std::env::temp_dir().join(format!(
            "majik-signature-input-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir(&path).unwrap();
        path
    }

    #[test]
    fn rejects_oversized_base64_before_decoding() {
        let input = FileInput::Bytes {
            data: "A".repeat(100),
            name: None,
            mime_type: None,
        };
        let error = input
            .load_with(LoadLimits {
                max_bytes: 3,
                allow_empty: true,
            })
            .unwrap_err();
        assert!(error.to_string().contains("size limit"));
    }

    #[test]
    fn rejects_control_and_bidi_path_metadata() {
        for path in ["bad\npath", "report\u{202e}fdp"] {
            let input = FileInput::Path {
                path: path.into(),
                mime_type: None,
            };
            assert!(input.load().is_err());
        }
        let input = FileInput::Bytes {
            data: "eA==".into(),
            name: Some("report.txt".into()),
            mime_type: Some("text/plain\r\nInjected: yes".into()),
        };
        assert!(input.load().is_err());
    }

    #[test]
    fn path_read_respects_the_configured_limit() {
        let dir = workspace();
        let path = dir.join("input.bin");
        fs::write(&path, b"12345").unwrap();
        let input = FileInput::Path {
            path: path.to_string_lossy().into_owned(),
            mime_type: None,
        };
        let error = input
            .load_with(LoadLimits {
                max_bytes: 4,
                allow_empty: false,
            })
            .unwrap_err();
        assert!(error.to_string().contains("too large"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn inline_output_requires_a_path_above_the_inline_limit() {
        let error = check_inline_output_size(DEFAULT_MAX_INLINE_OUTPUT_BYTES + 1).unwrap_err();
        assert!(error.to_string().contains("output path"));
    }

    #[test]
    fn no_overwrite_never_replaces_an_existing_destination() {
        let dir = workspace();
        let path = dir.join("result.bin");
        fs::write(&path, b"original").unwrap();
        let error = write_atomic(path.to_str().unwrap(), b"replacement", false).unwrap_err();
        assert!(error.to_string().contains("already exists"));
        assert_eq!(fs::read(&path).unwrap(), b"original");
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn overwrite_atomically_replaces_an_existing_regular_file() {
        let dir = workspace();
        let path = dir.join("result.bin");
        fs::write(&path, b"original").unwrap();
        write_atomic(path.to_str().unwrap(), b"replacement", true).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"replacement");
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn output_symlink_is_rejected_without_touching_its_target() {
        use std::os::unix::fs::symlink;
        let dir = workspace();
        let target = dir.join("target.bin");
        let link = dir.join("link.bin");
        fs::write(&target, b"do-not-touch").unwrap();
        symlink(&target, &link).unwrap();
        assert!(write_atomic(link.to_str().unwrap(), b"attacker", true).is_err());
        assert_eq!(fs::read(&target).unwrap(), b"do-not-touch");
        fs::remove_dir_all(dir).unwrap();
    }
}
