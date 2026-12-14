//! Bridges Majik Key accounts to Majik File identities and creates encrypted application envelopes.
//!
//! Newly created V4 containers carry a separate, complete schema-v1
//! `MajikFileRecordJson` record, matching the TypeScript Majik File contract.
//! The JSON schema version is independent of the MJKB binary version. Legacy
//! V1–V3 records are converted without dropping their metadata.

use std::collections::HashSet;

use majik_file::{
    array_to_base64, base64_to_array, deduplicate_recipients, MajikFile, MajikFileCreateOptions,
    MajikFileCreationResult, MajikFileDecryptIdentity, MajikFileIdentity, MajikFileJson,
    MajikFileV4, MjkbV4DistributionMode, DEFAULT_CIPHER_ALG, DEFAULT_COMPRESSION_ALG,
    DEFAULT_KEM_ALG, FILE_KIND, FILE_SCHEMA_VERSION,
};
use majik_key::MajikKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{Result, SignatureClientError};

/// Full persisted Majik File metadata record, matching TypeScript `MajikFileJSON`.
///
/// This record describes the application-level file row; it is not the MJKB
/// wire header. In particular, `schema_version` versions this JSON shape while
/// the binary's fourth byte independently identifies MJKB V4. V4's authenticated
/// CBOR metadata and encrypted binary remain separate from this JSON record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MajikFileRecordJson {
    pub id: String,
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub kind: String,
    pub user_id: String,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
    pub size_original: u64,
    pub size_stored: u64,
    pub file_hash: String,
    pub encryption_iv: String,
    #[serde(default)]
    pub participants: Vec<String>,
    #[serde(default = "default_kem_alg")]
    pub kem_alg: String,
    #[serde(default = "default_cipher_alg")]
    pub cipher_alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_level: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_alg: Option<String>,
    pub timestamp: Option<String>,
    pub last_update: Option<String>,
    pub signature: Option<String>,
}

fn default_kem_alg() -> String {
    DEFAULT_KEM_ALG.to_string()
}

fn default_cipher_alg() -> String {
    DEFAULT_CIPHER_ALG.to_string()
}

impl From<MajikFileJson> for MajikFileRecordJson {
    fn from(json: MajikFileJson) -> Self {
        Self {
            id: json.id,
            schema_version: json.schema_version,
            kind: json.kind,
            user_id: json.user_id,
            original_name: json.original_name,
            mime_type: json.mime_type,
            size_original: json.size_original,
            size_stored: json.size_stored,
            file_hash: json.file_hash,
            encryption_iv: json.encryption_iv,
            participants: json.participants,
            kem_alg: json.kem_alg,
            cipher_alg: json.cipher_alg,
            compression_level: json.compression_level,
            compression_alg: json.compression_alg,
            timestamp: json.timestamp,
            last_update: json.last_update,
            signature: json.signature,
        }
    }
}

impl From<MajikFileRecordJson> for MajikFileJson {
    fn from(json: MajikFileRecordJson) -> Self {
        Self {
            id: json.id,
            schema_version: json.schema_version,
            kind: json.kind,
            user_id: json.user_id,
            original_name: json.original_name,
            mime_type: json.mime_type,
            size_original: json.size_original,
            size_stored: json.size_stored,
            file_hash: json.file_hash,
            encryption_iv: json.encryption_iv,
            participants: json.participants,
            kem_alg: json.kem_alg,
            cipher_alg: json.cipher_alg,
            compression_level: json.compression_level,
            compression_alg: json.compression_alg,
            timestamp: json.timestamp,
            last_update: json.last_update,
            signature: json.signature,
        }
    }
}

/// Metadata from the creation request needed to build the TypeScript-compatible
/// JSON record after the V4 binary has been produced.
#[derive(Debug, Clone)]
pub(crate) struct V4RecordContext {
    original_name: Option<String>,
    size_original: u64,
    file_hash: String,
    participants: Vec<String>,
    compression_level: Option<i32>,
}

impl V4RecordContext {
    /// Capture the raw-input metadata before `MajikFile::create` consumes its options.
    pub(crate) fn from_options(options: &MajikFileCreateOptions) -> Self {
        let recipients = deduplicate_recipients(
            &options.recipients,
            &options.identity.fingerprint,
        );
        let mut participants = Vec::with_capacity(recipients.len() + 1);
        participants.push(options.identity.public_key.clone());
        participants.extend(recipients.into_iter().map(|recipient| recipient.public_key));

        Self {
            original_name: options.original_name.clone(),
            size_original: options.data.len() as u64,
            file_hash: sha256_hex(&options.data),
            participants,
            compression_level: options.compression_level,
        }
    }
}

fn sha256_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let digest = Sha256::digest(data);
    let mut encoded = String::with_capacity(digest.len() * 2);
    for byte in digest {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

fn bytes_to_hex(data: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(data.len() * 2);
    for byte in data {
        encoded.push(HEX[(byte >> 4) as usize] as char);
        encoded.push(HEX[(byte & 0x0f) as usize] as char);
    }
    encoded
}

/// Requires an unlocked Majik Key account with ML-KEM-768 decryption material.
pub fn identity_from_key(key: &MajikKey) -> Result<MajikFileIdentity> {
    if key.is_locked() {
        return Err(SignatureClientError::Key(
            majik_key_client::KeyClientError::UnlockRequired(key.id().to_string()),
        ));
    }

    majik_file::majik_key_to_decryption_identity(key).map_err(|error| {
        SignatureClientError::Invalid(format!(
            "Account \"{}\" has no usable ML-KEM-768 keys ({error}). Re-import via \
             importAccountFromMnemonicBackup() to enable encrypted stamps and log envelopes.",
            key.id()
        ))
    })
}

/// One shared encrypted container plus its complete application-level JSON metadata.
#[derive(Debug, Clone)]
pub(crate) struct CreatedMjkb {
    pub record_id: String,
    pub format_version: u8,
    pub binary: Vec<u8>,
    pub file_json: MajikFileRecordJson,
}

/// Extract the single shared container used by stamps, log envelopes, and SignRoom.
///
/// These application features intentionally use one shared container. A per-recipient
/// V4 result must be handled explicitly by the caller rather than silently discarding
/// any of its recipient-specific containers.
pub(crate) fn extract_primary_created_container(
    created: MajikFileCreationResult,
    v4_context: V4RecordContext,
) -> Result<CreatedMjkb> {
    let format_version = created.wire_version();

    match created {
        MajikFileCreationResult::V4(file) => {
            if file.distribution != MjkbV4DistributionMode::Shared {
                return Err(SignatureClientError::Invalid(
                    "Expected shared MJKB V4 distribution for this application envelope"
                        .to_string(),
                ));
            }
            if file.containers.len() != 1 {
                return Err(SignatureClientError::Invalid(format!(
                    "Expected exactly one shared MJKB V4 container, received {}",
                    file.containers.len()
                )));
            }
            let container = file.containers.into_iter().next().ok_or_else(|| {
                SignatureClientError::Invalid(
                    "MJKB V4 creation returned no encrypted container".to_string(),
                )
            })?;
            let binary = container.encrypted.binary;
            let parsed = MajikFileV4::inspect(&binary)?;
            if parsed.payload.file.original_size != v4_context.size_original {
                return Err(SignatureClientError::Invalid(
                    "MJKB V4 authenticated original size does not match the source record"
                        .to_string(),
                ));
            }

            let record_id = file.record_id;
            let timestamp = crate::logs::types::now_iso();
            let file_json = MajikFileRecordJson {
                id: record_id.clone(),
                schema_version: FILE_SCHEMA_VERSION,
                kind: FILE_KIND.to_string(),
                user_id: file.user_id,
                original_name: parsed.payload.file.name,
                mime_type: parsed.payload.file.mime_type,
                size_original: v4_context.size_original,
                size_stored: binary.len() as u64,
                file_hash: v4_context.file_hash,
                encryption_iv: bytes_to_hex(&parsed.encoded.header.nonce_base),
                participants: v4_context.participants,
                kem_alg: DEFAULT_KEM_ALG.to_string(),
                cipher_alg: DEFAULT_CIPHER_ALG.to_string(),
                compression_level: v4_context.compression_level,
                compression_alg: parsed
                    .payload
                    .stream
                    .compression_applied
                    .then(|| DEFAULT_COMPRESSION_ALG.to_string()),
                timestamp: Some(timestamp.clone()),
                last_update: Some(timestamp),
                signature: None,
            };

            Ok(CreatedMjkb {
                record_id,
                format_version,
                binary,
                file_json,
            })
        }
        MajikFileCreationResult::Legacy { file, .. } => {
            let file_json = MajikFileRecordJson::from(file.to_json()?);
            let binary = file.to_mjkb()?.to_vec();
            Ok(CreatedMjkb {
                record_id: file_json.id.clone(),
                format_version,
                binary,
                file_json,
            })
        }
    }
}

/// A sealed `.mjkb` envelope with complete TypeScript-compatible file metadata.
#[derive(Debug, Clone)]
pub struct EncryptedEnvelope {
    /// Base64-encoded MJKB container bytes.
    pub data_base64: String,
    /// Stable application record identifier returned by Majik File.
    pub record_id: String,
    /// MJKB wire-format version (currently V4 for new envelopes).
    pub format_version: u8,
    /// Complete schema-v1 Majik File JSON record, including for MJKB V4.
    pub file_json: MajikFileRecordJson,
}

/// Encrypt application data to the supplied account using the default MJKB V4 format.
pub fn encrypt_envelope(
    data: &[u8],
    identity: &MajikFileIdentity,
    original_name: Option<&str>,
    mime_type: Option<&str>,
) -> Result<EncryptedEnvelope> {
    let mut options =
        MajikFileCreateOptions::new(data.to_vec(), identity.fingerprint.clone(), identity);
    options.original_name = original_name.map(str::to_string);
    options.mime_type = mime_type.map(str::to_string);
    let v4_context = V4RecordContext::from_options(&options);

    let created =
        extract_primary_created_container(MajikFile::create(options)?, v4_context)?;
    Ok(EncryptedEnvelope {
        data_base64: array_to_base64(&created.binary),
        record_id: created.record_id,
        format_version: created.format_version,
        file_json: created.file_json,
    })
}

/// Decrypt an envelope, automatically dispatching between supported MJKB versions.
pub fn decrypt_envelope(data_base64: &str, identity: &MajikFileIdentity) -> Result<Vec<u8>> {
    let binary = base64_to_array(data_base64)?;
    Ok(MajikFile::decrypt(
        &binary,
        MajikFileDecryptIdentity::from(identity),
        None,
    )?)
}
