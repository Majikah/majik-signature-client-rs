//! Disk-backed canonicalisation for OOXML and ODF ZIP containers.
//!
//! The core Office handler inflates entries, removes majik-signature.json, then writes a
//! deterministic stored ZIP with a fixed DOS timestamp. This module reproduces that layout
//! while staging entry contents and the central directory on disk.

use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use zip::ZipArchive;

use super::{
    file_error, io_file_error, OpenedStreamFile, Result, RewritePlan, SignatureClientError,
};

const OFFICE_ENTRY: &str = "majik-signature.json";
const MAX_UNZIPPED_BYTES: u64 = 512 * 1024 * 1024;
const MAX_SIGNATURE_ENTRY_BYTES: u64 = 8 * 1024 * 1024;
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 32 * 1024 * 1024;
const MAX_ZIP_ENTRIES: usize = u16::MAX as usize;

fn check_cancelled(cancellation: Option<&AtomicBool>) -> Result<()> {
    if cancellation
        .map(|flag| flag.load(Ordering::Acquire))
        .unwrap_or(false)
    {
        return Err(SignatureClientError::Invalid(
            "Streaming operation was cancelled".into(),
        ));
    }
    Ok(())
}

const OFFICE_MIME_TYPES: &[&str] = &[
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    "application/vnd.ms-word.document.macroEnabled.12",
    "application/vnd.ms-excel.sheet.macroEnabled.12",
    "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
];
const MSIX_PACKAGE_ENTRIES: &[&str] =
    &["AppxManifest.xml", "AppxBlockMap.xml", "AppxSignature.p7x"];
const OOXML_ENTRIES: &[&str] = &[
    "word/document.xml",
    "xl/workbook.xml",
    "ppt/presentation.xml",
];
const ODF_MIME_TYPES: &[&str] = &[
    "application/vnd.oasis.opendocument.text",
    "application/vnd.oasis.opendocument.spreadsheet",
    "application/vnd.oasis.opendocument.presentation",
];

struct TempWorkspace {
    path: PathBuf,
}

impl TempWorkspace {
    fn create() -> Result<Self> {
        let base = std::env::temp_dir();
        for _ in 0..8 {
            let path = base.join(format!(
                "majik-office-stream-{}",
                uuid::Uuid::new_v4().simple()
            ));
            let created = {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::DirBuilderExt;
                    let mut builder = fs::DirBuilder::new();
                    builder.mode(0o700);
                    builder.create(&path)
                }
                #[cfg(not(unix))]
                {
                    fs::create_dir(&path)
                }
            };
            match created {
                Ok(()) => return Ok(Self { path }),
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(io_file_error("fileWriteFailed", &path, error)),
            }
        }
        Err(file_error(
            "fileWriteFailed",
            "Could not create a temporary workspace for Office streaming.",
        ))
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct StagedEntry {
    name: String,
    path: PathBuf,
    size: u64,
    crc32: u32,
}

pub(super) struct OfficeArchivePlan {
    _workspace: TempWorkspace,
    canonical_path: PathBuf,
    canonical_size: u64,
    entries: Vec<StagedEntry>,
    envelope_payload: Option<String>,
}

impl OfficeArchivePlan {
    pub(super) fn canonical_path(&self) -> &Path {
        &self.canonical_path
    }

    pub(super) fn canonical_size(&self) -> u64 {
        self.canonical_size
    }

    pub(super) fn envelope_payload(&self) -> Option<&str> {
        self.envelope_payload.as_deref()
    }
}

fn decode_name(raw: &[u8]) -> String {
    match std::str::from_utf8(raw) {
        Ok(name) => name.to_owned(),
        Err(_) => raw.iter().map(|byte| char::from(*byte)).collect(),
    }
}

fn read_zip_at(source: &OpenedStreamFile, offset: u64, length: usize) -> Result<Vec<u8>> {
    let mut file = source.try_clone_file()?;
    file.seek(SeekFrom::Start(offset))
        .map_err(|error| io_file_error("fileUnreadable", source.path(), error))?;
    let mut bytes = vec![0u8; length];
    file.read_exact(&mut bytes)
        .map_err(|error| io_file_error("fileUnreadable", source.path(), error))?;
    Ok(bytes)
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([bytes[offset], bytes[offset + 1]])
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
    ])
}

fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes([
        bytes[offset],
        bytes[offset + 1],
        bytes[offset + 2],
        bytes[offset + 3],
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
    ])
}

/// Bound central-directory parsing before ZipArchive indexes all directory records in memory.
fn validate_zip_directory(source: &OpenedStreamFile) -> Result<()> {
    const EOCD_LEN: usize = 22;
    const ZIP64_LOCATOR_LEN: usize = 20;
    const ZIP64_EOCD_MIN_LEN: usize = 56;

    let file_len = source.length();
    if file_len < EOCD_LEN as u64 {
        return Err(SignatureClientError::Invalid(
            "ZIP archive is too short to contain an end record".into(),
        ));
    }

    let tail_len =
        usize::try_from(file_len.min((EOCD_LEN + u16::MAX as usize) as u64)).map_err(|_| {
            SignatureClientError::Invalid("ZIP end-record window is unsupported".into())
        })?;
    let tail = read_zip_at(source, file_len - tail_len as u64, tail_len)?;
    let eocd_relative = tail
        .windows(4)
        .rposition(|window| window == b"PK\x05\x06")
        .filter(|offset| {
            *offset + EOCD_LEN <= tail.len()
                && *offset + EOCD_LEN + u16_at(&tail, *offset + 20) as usize <= tail.len()
        })
        .ok_or_else(|| {
            SignatureClientError::Invalid(
                "ZIP end-of-central-directory record is missing or truncated".into(),
            )
        })?;
    let eocd_absolute = file_len - tail_len as u64 + eocd_relative as u64;
    let eocd = &tail[eocd_relative..];

    let disk_number = u16_at(eocd, 4);
    let directory_disk = u16_at(eocd, 6);
    if disk_number != 0 || directory_disk != 0 {
        return Err(SignatureClientError::Invalid(
            "Multi-disk ZIP archives are not supported for streaming Office operations".into(),
        ));
    }

    let entries_on_disk = u16_at(eocd, 8);
    let total_entries = u16_at(eocd, 10);
    let classic_directory_size = u32_at(eocd, 12);
    let classic_directory_offset = u32_at(eocd, 16);
    let is_zip64 = entries_on_disk == u16::MAX
        || total_entries == u16::MAX
        || classic_directory_size == u32::MAX
        || classic_directory_offset == u32::MAX;

    let (entry_count, directory_size, directory_offset) = if is_zip64 {
        if eocd_absolute < ZIP64_LOCATOR_LEN as u64 {
            return Err(SignatureClientError::Invalid(
                "ZIP64 end record locator is missing".into(),
            ));
        }
        let locator = read_zip_at(
            source,
            eocd_absolute - ZIP64_LOCATOR_LEN as u64,
            ZIP64_LOCATOR_LEN,
        )?;
        if &locator[..4] != b"PK\x06\x07" || u32_at(&locator, 4) != 0 || u32_at(&locator, 16) != 1 {
            return Err(SignatureClientError::Invalid(
                "ZIP64 end record locator is invalid or multi-disk".into(),
            ));
        }
        let zip64_offset = u64_at(&locator, 8);
        let zip64 = read_zip_at(source, zip64_offset, ZIP64_EOCD_MIN_LEN)?;
        if &zip64[..4] != b"PK\x06\x06" || u64_at(&zip64, 4) < 44 {
            return Err(SignatureClientError::Invalid(
                "ZIP64 end record is invalid".into(),
            ));
        }
        if u32_at(&zip64, 16) != 0 || u32_at(&zip64, 20) != 0 {
            return Err(SignatureClientError::Invalid(
                "Multi-disk ZIP64 archives are not supported".into(),
            ));
        }
        (u64_at(&zip64, 32), u64_at(&zip64, 40), u64_at(&zip64, 48))
    } else {
        if entries_on_disk != total_entries {
            return Err(SignatureClientError::Invalid(
                "ZIP central-directory entry counts do not match".into(),
            ));
        }
        (
            total_entries as u64,
            classic_directory_size as u64,
            classic_directory_offset as u64,
        )
    };

    if entry_count > MAX_ZIP_ENTRIES as u64 {
        return Err(file_error(
            "fileTooLarge",
            "Office ZIP contains more than 65,535 entries.",
        ));
    }
    if directory_size > MAX_CENTRAL_DIRECTORY_BYTES {
        return Err(file_error(
            "fileTooLarge",
            "Office ZIP central directory exceeds the 32 MiB metadata safety limit.",
        ));
    }
    let directory_end = directory_offset
        .checked_add(directory_size)
        .ok_or_else(|| {
            SignatureClientError::Invalid("ZIP central-directory offset overflowed".into())
        })?;
    if directory_end > file_len || directory_end > eocd_absolute {
        return Err(SignatureClientError::Invalid(
            "ZIP central directory extends beyond the end record".into(),
        ));
    }

    // Scan the raw central-directory records before ZipArchive builds its name index.
    // Some ZIP readers collapse duplicate names during indexing, which would otherwise
    // make a duplicate-entry archive appear canonicalizable when it is not.
    let directory_len = usize::try_from(directory_size).map_err(|_| {
        SignatureClientError::Invalid("ZIP central directory size is unsupported".into())
    })?;
    let directory = read_zip_at(source, directory_offset, directory_len)?;
    let mut seen_names = HashSet::with_capacity(entry_count as usize);
    let mut cursor = 0usize;
    for _ in 0..entry_count {
        let fixed_end = cursor.checked_add(46).ok_or_else(|| {
            SignatureClientError::Invalid("ZIP central-directory offset overflowed".into())
        })?;
        if fixed_end > directory.len() || u32_at(&directory, cursor) != 0x0201_4b50 {
            return Err(SignatureClientError::Invalid(
                "ZIP central directory contains an invalid or truncated entry".into(),
            ));
        }

        let name_len = u16_at(&directory, cursor + 28) as usize;
        let extra_len = u16_at(&directory, cursor + 30) as usize;
        let comment_len = u16_at(&directory, cursor + 32) as usize;
        let entry_len = 46usize
            .checked_add(name_len)
            .and_then(|length| length.checked_add(extra_len))
            .and_then(|length| length.checked_add(comment_len))
            .ok_or_else(|| {
                SignatureClientError::Invalid("ZIP central-directory entry size overflowed".into())
            })?;
        let entry_end = cursor.checked_add(entry_len).ok_or_else(|| {
            SignatureClientError::Invalid("ZIP central-directory offset overflowed".into())
        })?;
        if entry_end > directory.len() {
            return Err(SignatureClientError::Invalid(
                "ZIP central-directory entry is truncated".into(),
            ));
        }

        let name = decode_name(&directory[cursor + 46..cursor + 46 + name_len]);
        if !seen_names.insert(name.clone()) {
            return Err(SignatureClientError::Invalid(format!(
                "Office ZIP archive contains duplicate entry name: {name}"
            )));
        }
        cursor = entry_end;
    }
    Ok(())
}

fn read_entry_bounded(
    entry: &mut impl Read,
    declared_size: u64,
    maximum_size: u64,
    label: &str,
    cancellation: Option<&AtomicBool>,
) -> Result<Vec<u8>> {
    if declared_size > maximum_size {
        return Err(file_error(
            "fileTooLarge",
            format!("{label} exceeds its {maximum_size}-byte safety limit."),
        ));
    }
    let capacity = usize::try_from(declared_size).map_err(|_| {
        file_error(
            "fileTooLarge",
            format!("{label} size cannot be represented."),
        )
    })?;
    let mut bytes = Vec::with_capacity(capacity);
    let mut buffer = [0u8; 8192];
    loop {
        check_cancelled(cancellation)?;
        let count = entry.read(&mut buffer).map_err(|error| {
            SignatureClientError::Invalid(format!("Could not inflate {label}: {error}"))
        })?;
        if count == 0 {
            break;
        }
        if bytes.len().saturating_add(count) > capacity {
            return Err(file_error(
                "fileTooLarge",
                format!("{label} inflated beyond its declared ZIP entry size."),
            ));
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
    if bytes.len() != capacity {
        return Err(SignatureClientError::Invalid(format!(
            "{label} inflated to {} bytes but its ZIP directory declares {declared_size}.",
            bytes.len()
        )));
    }
    Ok(bytes)
}

fn update_crc32(mut crc: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        crc ^= *byte as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb8_8320 & mask);
        }
    }
    crc
}

fn crc32(bytes: &[u8]) -> u32 {
    !update_crc32(!0u32, bytes)
}

fn dos_time_date() -> (u16, u16) {
    // Core CANONICAL_MTIME = 1995-10-26T00:00:00Z.
    let (year, month, day, hour, minute, second) = (1995u16, 10u8, 26u8, 0u8, 0u8, 0u8);
    let time = ((hour as u16) << 11) | ((minute as u16) << 5) | ((second as u16) >> 1);
    let date = ((year - 1980) << 9) | ((month as u16) << 5) | day as u16;
    (time, date)
}

fn write_u16(output: &mut impl Write, value: u16) -> Result<()> {
    output.write_all(&value.to_le_bytes()).map_err(|error| {
        SignatureClientError::Invalid(format!("Could not write canonical Office ZIP: {error}"))
    })
}

fn write_u32(output: &mut impl Write, value: u32) -> Result<()> {
    output.write_all(&value.to_le_bytes()).map_err(|error| {
        SignatureClientError::Invalid(format!("Could not write canonical Office ZIP: {error}"))
    })
}

fn copy_staged_entry(
    source: &Path,
    output: &mut File,
    expected_size: u64,
    expected_crc32: u32,
    cancellation: Option<&AtomicBool>,
) -> Result<()> {
    let mut input =
        File::open(source).map_err(|error| io_file_error("fileUnreadable", source, error))?;
    let mut buffer = [0u8; 64 * 1024];
    let mut copied = 0u64;
    let mut crc_state = !0u32;
    loop {
        check_cancelled(cancellation)?;
        let count = input
            .read(&mut buffer)
            .map_err(|error| io_file_error("fileUnreadable", source, error))?;
        if count == 0 {
            break;
        }
        copied = copied.checked_add(count as u64).ok_or_else(|| {
            file_error(
                "fileChanged",
                "A staged Office ZIP entry size overflowed while copying.",
            )
        })?;
        if copied > expected_size {
            return Err(file_error(
                "fileChanged",
                format!(
                    "A staged Office ZIP entry grew while being written (expected {expected_size}, copied at least {copied})."
                ),
            ));
        }
        crc_state = update_crc32(crc_state, &buffer[..count]);
        output
            .write_all(&buffer[..count])
            .map_err(|error| io_file_error("fileWriteFailed", source, error))?;
    }
    let actual_crc32 = !crc_state;
    if copied != expected_size || actual_crc32 != expected_crc32 {
        return Err(file_error(
            "fileChanged",
            format!(
                "A staged Office ZIP entry changed while being written (expected {expected_size} bytes / CRC {expected_crc32:08x}, copied {copied} bytes / CRC {actual_crc32:08x})."
            ),
        ));
    }
    Ok(())
}

struct ZipArchiveWriter<'a> {
    output: &'a mut File,
    central: &'a mut File,
    output_position: u64,
    central_size: u64,
    dos_time: u16,
    dos_date: u16,
}

impl ZipArchiveWriter<'_> {
    fn write_entry(
        &mut self,
        name: &str,
        path: Option<&Path>,
        bytes: Option<&[u8]>,
        size: u64,
        crc: u32,
        cancellation: Option<&AtomicBool>,
    ) -> Result<()> {
        let name_bytes = name.as_bytes();
        if name_bytes.len() > u16::MAX as usize {
            return Err(file_error(
                "fileTooLarge",
                "Office ZIP entry name exceeds 65,535 bytes.",
            ));
        }
        let utf16_len = name.encode_utf16().count();
        let flags_hi: u8 = if name_bytes.len() != utf16_len { 8 } else { 0 };
        let local_offset = u32::try_from(self.output_position).map_err(|_| {
            file_error(
                "fileTooLarge",
                "Canonical Office ZIP exceeds the 32-bit local-header offset limit.",
            )
        })?;
        let size32 = u32::try_from(size).map_err(|_| {
            file_error(
                "fileTooLarge",
                "An Office ZIP entry exceeds the 32-bit stored-size limit.",
            )
        })?;

        write_u32(self.output, 0x0403_4b50)?;
        write_u16(self.output, 20)?;
        self.output.write_all(&[0, flags_hi]).map_err(|error| {
            SignatureClientError::Invalid(format!("Could not write canonical Office ZIP: {error}"))
        })?;
        write_u16(self.output, 0)?;
        write_u16(self.output, self.dos_time)?;
        write_u16(self.output, self.dos_date)?;
        write_u32(self.output, crc)?;
        write_u32(self.output, size32)?;
        write_u32(self.output, size32)?;
        write_u16(self.output, name_bytes.len() as u16)?;
        write_u16(self.output, 0)?;
        self.output.write_all(name_bytes).map_err(|error| {
            SignatureClientError::Invalid(format!("Could not write canonical Office ZIP: {error}"))
        })?;

        self.output_position = self
            .output_position
            .checked_add(30 + name_bytes.len() as u64)
            .ok_or_else(|| file_error("fileTooLarge", "Canonical Office ZIP size overflowed."))?;
        if let Some(path) = path {
            copy_staged_entry(path, self.output, size, crc, cancellation)?;
        } else if let Some(data) = bytes {
            self.output.write_all(data).map_err(|error| {
                SignatureClientError::Invalid(format!(
                    "Could not write canonical Office ZIP: {error}"
                ))
            })?;
        }
        self.output_position = self
            .output_position
            .checked_add(size)
            .ok_or_else(|| file_error("fileTooLarge", "Canonical Office ZIP size overflowed."))?;

        write_u32(self.central, 0x0201_4b50)?;
        self.central.write_all(&[20, 0]).map_err(|error| {
            SignatureClientError::Invalid(format!(
                "Could not write Office ZIP central directory: {error}"
            ))
        })?;
        write_u16(self.central, 20)?;
        self.central.write_all(&[0, flags_hi]).map_err(|error| {
            SignatureClientError::Invalid(format!(
                "Could not write Office ZIP central directory: {error}"
            ))
        })?;
        write_u16(self.central, 0)?;
        write_u16(self.central, self.dos_time)?;
        write_u16(self.central, self.dos_date)?;
        write_u32(self.central, crc)?;
        write_u32(self.central, size32)?;
        write_u32(self.central, size32)?;
        write_u16(self.central, name_bytes.len() as u16)?;
        write_u16(self.central, 0)?;
        write_u16(self.central, 0)?;
        write_u16(self.central, 0)?;
        write_u16(self.central, 0)?;
        write_u32(self.central, 0)?;
        write_u32(self.central, local_offset)?;
        self.central.write_all(name_bytes).map_err(|error| {
            SignatureClientError::Invalid(format!(
                "Could not write Office ZIP central directory: {error}"
            ))
        })?;

        self.central_size = self
            .central_size
            .checked_add(46 + name_bytes.len() as u64)
            .ok_or_else(|| {
                file_error(
                    "fileTooLarge",
                    "Office ZIP central directory size overflowed.",
                )
            })?;
        if self.central_size > MAX_CENTRAL_DIRECTORY_BYTES {
            return Err(file_error(
                "fileTooLarge",
                "Office ZIP central directory exceeds the 32 MiB metadata safety limit.",
            ));
        }
        Ok(())
    }
}

fn write_stored_archive(
    entries: &[StagedEntry],
    signature: Option<&[u8]>,
    output: &mut File,
    workspace: &TempWorkspace,
    cancellation: Option<&AtomicBool>,
) -> Result<u64> {
    let entry_count = entries.len() + if signature.is_some() { 1 } else { 0 };
    if entry_count > MAX_ZIP_ENTRIES {
        return Err(file_error(
            "fileTooLarge",
            "Office ZIP has too many entries for the canonical non-ZIP64 representation.",
        ));
    }

    // Match the core Office handler's bounded unzip contract for the final signed archive too.
    // The signature entry counts toward the same limit, otherwise a source at the boundary could
    // be signed successfully but rejected by the next streaming verification pass.
    let mut uncompressed_size = 0u64;
    for entry in entries {
        check_cancelled(cancellation)?;
        uncompressed_size = uncompressed_size.checked_add(entry.size).ok_or_else(|| {
            file_error("fileTooLarge", "Office ZIP uncompressed size overflowed.")
        })?;
    }
    if let Some(signature) = signature {
        uncompressed_size = uncompressed_size
            .checked_add(signature.len() as u64)
            .ok_or_else(|| {
                file_error("fileTooLarge", "Office ZIP uncompressed size overflowed.")
            })?;
    }
    if uncompressed_size > MAX_UNZIPPED_BYTES {
        return Err(file_error(
            "fileTooLarge",
            "Office ZIP content plus its embedded signature exceeds the core 512 MiB safety limit.",
        ));
    }

    let central_path = workspace.path().join(format!(
        "central-directory-{}.bin",
        uuid::Uuid::new_v4().simple()
    ));
    let mut central = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&central_path)
        .map_err(|error| io_file_error("fileWriteFailed", &central_path, error))?;
    let (dos_time, dos_date) = dos_time_date();
    output
        .seek(SeekFrom::Start(0))
        .map_err(|error| io_file_error("fileWriteFailed", Path::new("<output>"), error))?;

    let mut writer = ZipArchiveWriter {
        output,
        central: &mut central,
        output_position: 0,
        central_size: 0,
        dos_time,
        dos_date,
    };
    for entry in entries {
        check_cancelled(cancellation)?;
        writer.write_entry(
            &entry.name,
            Some(&entry.path),
            None,
            entry.size,
            entry.crc32,
            cancellation,
        )?;
    }

    if let Some(signature) = signature {
        if signature.len() as u64 > MAX_SIGNATURE_ENTRY_BYTES {
            return Err(file_error(
                "fileTooLarge",
                "Majik Signature JSON entry exceeds the 8 MiB Office extraction limit.",
            ));
        }
        writer.write_entry(
            OFFICE_ENTRY,
            None,
            Some(signature),
            signature.len() as u64,
            crc32(signature),
            cancellation,
        )?;
    }

    if writer.output_position > u32::MAX as u64 || writer.central_size > u32::MAX as u64 {
        return Err(file_error(
            "fileTooLarge",
            "Canonical Office ZIP exceeds the classic ZIP 32-bit size limit.",
        ));
    }

    writer
        .central
        .flush()
        .map_err(|error| io_file_error("fileWriteFailed", &central_path, error))?;
    writer
        .central
        .seek(SeekFrom::Start(0))
        .map_err(|error| io_file_error("fileUnreadable", &central_path, error))?;

    let central_offset = writer.output_position;
    let mut copied = 0u64;
    let mut central_buffer = [0u8; 64 * 1024];
    loop {
        check_cancelled(cancellation)?;
        let count = writer
            .central
            .read(&mut central_buffer)
            .map_err(|error| io_file_error("fileUnreadable", &central_path, error))?;
        if count == 0 {
            break;
        }
        writer
            .output
            .write_all(&central_buffer[..count])
            .map_err(|error| io_file_error("fileWriteFailed", Path::new("<output>"), error))?;
        copied = copied.checked_add(count as u64).ok_or_else(|| {
            file_error(
                "fileTooLarge",
                "Office ZIP central-directory copy overflowed.",
            )
        })?;
    }
    if copied != writer.central_size {
        return Err(file_error(
            "fileWriteFailed",
            "Office ZIP central directory was truncated while copying.",
        ));
    }
    writer.output_position = writer
        .output_position
        .checked_add(copied)
        .ok_or_else(|| file_error("fileTooLarge", "Canonical Office ZIP size overflowed."))?;

    let count = u16::try_from(entry_count).map_err(|_| {
        file_error(
            "fileTooLarge",
            "Office ZIP has too many entries for its end record.",
        )
    })?;
    write_u32(writer.output, 0x0605_4b50)?;
    write_u16(writer.output, 0)?;
    write_u16(writer.output, 0)?;
    write_u16(writer.output, count)?;
    write_u16(writer.output, count)?;
    write_u32(writer.output, writer.central_size as u32)?;
    write_u32(writer.output, central_offset as u32)?;
    write_u16(writer.output, 0)?;
    writer.output_position = writer
        .output_position
        .checked_add(22)
        .ok_or_else(|| file_error("fileTooLarge", "Canonical Office ZIP size overflowed."))?;
    Ok(writer.output_position)
}

fn stage_archive(
    source: &OpenedStreamFile,
    workspace: &TempWorkspace,
    cancellation: Option<&AtomicBool>,
) -> Result<(Vec<StagedEntry>, Option<String>)> {
    check_cancelled(cancellation)?;
    validate_zip_directory(source)?;
    let mut archive = ZipArchive::new(source.try_clone_file()?).map_err(|error| {
        SignatureClientError::Invalid(format!("Invalid Office ZIP archive: {error}"))
    })?;
    if archive.len() > MAX_ZIP_ENTRIES {
        return Err(file_error(
            "fileTooLarge",
            "Office ZIP has too many entries.",
        ));
    }

    let mut declared_total = 0u64;
    for index in 0..archive.len() {
        check_cancelled(cancellation)?;
        let entry = archive.by_index_raw(index).map_err(|error| {
            SignatureClientError::Invalid(format!("Invalid Office ZIP directory: {error}"))
        })?;
        declared_total = declared_total.checked_add(entry.size()).ok_or_else(|| {
            file_error("fileTooLarge", "Office ZIP uncompressed size overflowed.")
        })?;
        if declared_total > MAX_UNZIPPED_BYTES {
            return Err(file_error(
                "fileTooLarge",
                "Office ZIP uncompressed content exceeds the core 512 MiB safety limit.",
            ));
        }
    }

    let mut entries: Vec<StagedEntry> = Vec::new();
    let mut seen_names: HashSet<String> = HashSet::new();
    let mut signature_payload = None;
    let mut actual_total = 0u64;
    let mut buffer = vec![0u8; 64 * 1024];

    for index in 0..archive.len() {
        check_cancelled(cancellation)?;
        let (name, declared_size) = {
            let entry = archive.by_index_raw(index).map_err(|error| {
                SignatureClientError::Invalid(format!("Invalid Office ZIP directory: {error}"))
            })?;
            (decode_name(entry.name_raw()), entry.size())
        };

        if !seen_names.insert(name.clone()) {
            return Err(SignatureClientError::Invalid(format!(
                "Office ZIP archive contains duplicate entry name: {name}"
            )));
        }

        if name == OFFICE_ENTRY {
            if declared_size <= MAX_SIGNATURE_ENTRY_BYTES {
                let mut entry = archive.by_index(index).map_err(|error| {
                    SignatureClientError::Invalid(format!(
                        "Could not open Office signature entry: {error}"
                    ))
                })?;
                let payload = read_entry_bounded(
                    &mut entry,
                    declared_size,
                    MAX_SIGNATURE_ENTRY_BYTES,
                    "Office signature entry",
                    cancellation,
                )?;
                signature_payload = Some(String::from_utf8_lossy(&payload).into_owned());
            }
            continue;
        }

        let staged_path = workspace.path().join(format!("entry-{index:05}.bin"));
        let mut staged = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&staged_path)
            .map_err(|error| io_file_error("fileWriteFailed", &staged_path, error))?;
        let mut entry = archive.by_index(index).map_err(|error| {
            SignatureClientError::Invalid(format!(
                "Could not open Office ZIP entry {name}: {error}"
            ))
        })?;
        let mut size = 0u64;
        let mut crc_state = !0u32;
        loop {
            check_cancelled(cancellation)?;
            let count = entry.read(&mut buffer).map_err(|error| {
                SignatureClientError::Invalid(format!(
                    "Could not inflate Office ZIP entry {name}: {error}"
                ))
            })?;
            if count == 0 {
                break;
            }
            size = size
                .checked_add(count as u64)
                .ok_or_else(|| file_error("fileTooLarge", "Office ZIP entry size overflowed."))?;
            actual_total = actual_total.checked_add(count as u64).ok_or_else(|| {
                file_error("fileTooLarge", "Office ZIP uncompressed size overflowed.")
            })?;
            if actual_total > MAX_UNZIPPED_BYTES || size > declared_size {
                return Err(file_error(
                    "fileTooLarge",
                    "Inflated Office ZIP content exceeded its declared or configured size limit.",
                ));
            }
            crc_state = update_crc32(crc_state, &buffer[..count]);
            staged
                .write_all(&buffer[..count])
                .map_err(|error| io_file_error("fileWriteFailed", &staged_path, error))?;
        }
        if size != declared_size {
            return Err(file_error(
                "fileInvalid",
                format!("Office ZIP entry {name} did not inflate to its declared size."),
            ));
        }
        staged
            .sync_all()
            .map_err(|error| io_file_error("fileWriteFailed", &staged_path, error))?;
        drop(staged);

        let staged_entry = StagedEntry {
            name: name.clone(),
            path: staged_path,
            size,
            crc32: !crc_state,
        };
        entries.push(staged_entry);
    }
    Ok((entries, signature_payload))
}

/// Returns true only for containers recognised by the core Office handler.
pub(super) fn detect_office_input(
    source: &OpenedStreamFile,
    head: &[u8],
    cancellation: Option<&AtomicBool>,
) -> Result<bool> {
    check_cancelled(cancellation)?;
    let mime = source.mime_type().unwrap_or_default();
    if OFFICE_MIME_TYPES.contains(&mime) {
        return Ok(true);
    }
    if !head.starts_with(b"PK\x03\x04") {
        return Ok(false);
    }

    validate_zip_directory(source)?;
    let mut archive = ZipArchive::new(source.try_clone_file()?).map_err(|error| {
        SignatureClientError::Invalid(format!("Invalid ZIP-based file: {error}"))
    })?;
    let mut odf_mimetype = None;
    let mut has_msix_marker = false;
    let mut has_ooxml_marker = false;

    for index in 0..archive.len() {
        check_cancelled(cancellation)?;
        let (name, size) = {
            let entry = archive.by_index_raw(index).map_err(|error| {
                SignatureClientError::Invalid(format!("Invalid ZIP directory: {error}"))
            })?;
            (decode_name(entry.name_raw()), entry.size())
        };
        has_msix_marker |= MSIX_PACKAGE_ENTRIES.contains(&name.as_str());
        has_ooxml_marker |= OOXML_ENTRIES.contains(&name.as_str());

        if name == "mimetype" && size <= MAX_SIGNATURE_ENTRY_BYTES {
            let mut entry = archive.by_index(index).map_err(|error| {
                SignatureClientError::Invalid(format!("Could not open ODF mimetype entry: {error}"))
            })?;
            let bytes = read_entry_bounded(
                &mut entry,
                size,
                MAX_SIGNATURE_ENTRY_BYTES,
                "ODF mimetype entry",
                cancellation,
            )?;
            odf_mimetype = Some(String::from_utf8_lossy(&bytes).trim().to_owned());
        }
    }

    if has_msix_marker {
        return Ok(false);
    }
    if has_ooxml_marker {
        return Ok(true);
    }
    Ok(odf_mimetype
        .as_deref()
        .map(|value| ODF_MIME_TYPES.contains(&value))
        .unwrap_or(false))
}

/// Build the canonical unsigned Office archive on disk.
pub(super) fn build_plan(
    source: &OpenedStreamFile,
    cancellation: Option<&AtomicBool>,
) -> Result<RewritePlan> {
    check_cancelled(cancellation)?;
    let workspace = TempWorkspace::create()?;
    let (entries, envelope_payload) = stage_archive(source, &workspace, cancellation)?;
    let canonical_path = workspace.path().join("canonical-unsigned.zip");
    let mut canonical = OpenOptions::new()
        .write(true)
        .read(true)
        .create_new(true)
        .open(&canonical_path)
        .map_err(|error| io_file_error("fileWriteFailed", &canonical_path, error))?;
    let canonical_size =
        write_stored_archive(&entries, None, &mut canonical, &workspace, cancellation)?;
    canonical
        .sync_all()
        .map_err(|error| io_file_error("fileWriteFailed", &canonical_path, error))?;

    let archive = OfficeArchivePlan {
        _workspace: workspace,
        canonical_path,
        canonical_size,
        entries,
        envelope_payload,
    };
    let source_len = source.length();
    Ok(RewritePlan {
        source_len,
        replace_start: 0,
        replace_end: source_len,
        canonical_replacement: Vec::new(),
        envelope_payload: archive.envelope_payload().map(str::to_owned),
        handler: "Office (DOCX/XLSX/PPTX/ODF)",
        mime_type: source.mime_type().unwrap_or("application/zip").to_owned(),
        has_mp4_moov: false,
        mp4_moov_after_mdat: false,
        riff_size_patch: None,
        office_archive: Some(std::sync::Arc::new(archive)),
    })
}

/// Write a signed canonical archive with the Majik entry appended last.
pub(super) fn write_signed_archive(
    plan: &OfficeArchivePlan,
    signature_payload: &str,
    output: &mut File,
    cancellation: Option<&AtomicBool>,
) -> Result<u64> {
    if signature_payload.len() as u64 > MAX_SIGNATURE_ENTRY_BYTES {
        return Err(file_error(
            "fileTooLarge",
            "Majik Signature JSON entry exceeds the 8 MiB Office extraction limit.",
        ));
    }
    write_stored_archive(
        &plan.entries,
        Some(signature_payload.as_bytes()),
        output,
        &plan._workspace,
        cancellation,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn office_streaming_rejects_duplicate_entry_names_like_the_core_handler() {
        let workspace = TempWorkspace::create().unwrap();
        let mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let make_entry = |name: &str, bytes: &[u8], index: usize| {
            let path = workspace
                .path()
                .join(format!("duplicate-entry-{index}.bin"));
            fs::write(&path, bytes).unwrap();
            StagedEntry {
                name: name.to_owned(),
                path,
                size: bytes.len() as u64,
                crc32: crc32(bytes),
            }
        };
        let entries = vec![
            make_entry("[Content_Types].xml", b"<types/>", 0),
            make_entry("word/document.xml", b"<first/>", 1),
            make_entry("word/document.xml", b"<second/>", 2),
        ];
        let source_path = workspace.path().join("duplicate.docx");
        let mut output = File::create(&source_path).unwrap();
        write_stored_archive(&entries, None, &mut output, &workspace, None).unwrap();
        output.sync_all().unwrap();
        drop(output);

        let source = OpenedStreamFile::open(&source_path, Some(mime)).unwrap();
        assert!(matches!(
            build_plan(&source, None),
            Err(SignatureClientError::Invalid(message))
                if message.contains("duplicate entry name")
        ));
    }

    #[test]
    fn office_streaming_canonical_archive_matches_the_core_handler() {
        use super::super::MajikSignature;

        let workspace = TempWorkspace::create().unwrap();
        let mime = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
        let make_entry = |name: &str, bytes: &[u8], index: usize| {
            let path = workspace.path().join(format!("input-entry-{index}.bin"));
            fs::write(&path, bytes).unwrap();
            StagedEntry {
                name: name.to_owned(),
                path,
                size: bytes.len() as u64,
                crc32: crc32(bytes),
            }
        };

        let entries = vec![
            make_entry("[Content_Types].xml", b"<types/>", 0),
            make_entry("word/document.xml", b"<document/>", 1),
            make_entry("docProps/core.xml", b"<core/>", 2),
        ];
        let source_path = workspace.path().join("sample.docx");
        let mut source_zip = File::create(&source_path).unwrap();
        write_stored_archive(
            &entries,
            Some(b"old-signature"),
            &mut source_zip,
            &workspace,
            None,
        )
        .unwrap();
        source_zip.sync_all().unwrap();
        drop(source_zip);

        let source_bytes = fs::read(&source_path).unwrap();
        let source = OpenedStreamFile::open(&source_path, Some(mime)).unwrap();
        let plan = build_plan(&source, None).unwrap();
        assert_eq!(
            plan.office_archive.as_ref().unwrap().envelope_payload(),
            Some("old-signature")
        );
        let canonical = fs::read(plan.office_archive.as_ref().unwrap().canonical_path()).unwrap();
        let expected = MajikSignature::strip_from(&source_bytes, Some(mime)).unwrap();
        assert_eq!(canonical, expected);

        let signed_path = workspace.path().join("signed.docx");
        let mut signed_zip = File::create(&signed_path).unwrap();
        write_signed_archive(
            plan.office_archive.as_ref().unwrap(),
            "new-signature",
            &mut signed_zip,
            None,
        )
        .unwrap();
        signed_zip.sync_all().unwrap();
        drop(signed_zip);

        let signed_bytes = fs::read(&signed_path).unwrap();
        let stripped = MajikSignature::strip_from(&signed_bytes, Some(mime)).unwrap();
        assert_eq!(stripped, expected);

        let signed_source = OpenedStreamFile::open(&signed_path, Some(mime)).unwrap();
        let signed_plan = build_plan(&signed_source, None).unwrap();
        assert_eq!(
            signed_plan
                .office_archive
                .as_ref()
                .unwrap()
                .envelope_payload(),
            Some("new-signature")
        );
        assert_eq!(
            fs::read(
                signed_plan
                    .office_archive
                    .as_ref()
                    .unwrap()
                    .canonical_path()
            )
            .unwrap(),
            expected
        );
    }

    #[test]
    fn office_archive_staging_observes_preexisting_cancellation() {
        let workspace = TempWorkspace::create().unwrap();
        let path = workspace.path().join("cancelled.docx");
        let entry_path = workspace.path().join("entry.xml");
        fs::write(&entry_path, b"<document/>").unwrap();
        let entries = vec![StagedEntry {
            name: "word/document.xml".to_owned(),
            path: entry_path,
            size: b"<document/>".len() as u64,
            crc32: crc32(b"<document/>"),
        }];
        let mut archive = File::create(&path).unwrap();
        write_stored_archive(&entries, None, &mut archive, &workspace, None).unwrap();
        archive.sync_all().unwrap();
        drop(archive);

        let source = OpenedStreamFile::open(
            &path,
            Some("application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
        )
        .unwrap();
        let cancelled = AtomicBool::new(true);
        let result = build_plan(&source, Some(&cancelled));
        assert!(matches!(
            result,
            Err(SignatureClientError::Invalid(message))
                if message == "Streaming operation was cancelled"
        ));
    }

    #[test]
    fn office_writer_rejects_staged_entry_mutations_before_publication() {
        let workspace = TempWorkspace::create().unwrap();
        let path = workspace.path().join("entry.bin");
        fs::write(&path, b"original").unwrap();
        let entry = StagedEntry {
            name: "word/document.xml".to_owned(),
            path: path.clone(),
            size: b"original".len() as u64,
            crc32: crc32(b"original"),
        };

        // Same-size replacement must be caught by CRC validation, not just file length.
        fs::write(&path, b"tampered").unwrap();
        let output_path = workspace.path().join("output.docx");
        let mut output = File::create(&output_path).unwrap();
        let result = write_stored_archive(&[entry], None, &mut output, &workspace, None);
        assert!(matches!(
            result,
            Err(SignatureClientError::FileInput {
                kind: "fileChanged",
                ..
            })
        ));
    }

    #[test]
    fn invalid_zip_with_oversized_directory_is_rejected_before_indexing() {
        // A deliberately truncated file is rejected by the preflight before ZipArchive runs.
        let path = std::env::temp_dir().join(format!(
            "majik-office-invalid-{}.docx",
            uuid::Uuid::new_v4()
        ));
        fs::write(&path, b"PK\x03\x04invalid").unwrap();
        let source = OpenedStreamFile::open(&path, Some("application/zip")).unwrap();
        assert!(validate_zip_directory(&source).is_err());
        let _ = fs::remove_file(path);
    }
}
