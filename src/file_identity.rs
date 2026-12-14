//! Bridges Majik Key accounts to Majik File identities and creates encrypted application envelopes.
//!
//! New envelopes use MJKB V4. Legacy JSON metadata is retained only when an explicitly
//! selected V1–V3 compatibility writer returns it; V4 record identifiers are persisted
//! separately because the V4 wire metadata is deterministic CBOR.

use majik_file::{
    array_to_base64, base64_to_array, MajikFile, MajikFileCreateOptions,
    MajikFileCreationResult, MajikFileDecryptIdentity, MajikFileIdentity, MajikFileJson,
    MjkbV4DistributionMode,
};
use majik_key::MajikKey;

use crate::error::{Result, SignatureClientError};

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

/// One shared encrypted container plus its out-of-band application metadata.
#[derive(Debug, Clone)]
pub(crate) struct CreatedMjkb {
    pub record_id: String,
    pub format_version: u8,
    pub binary: Vec<u8>,
    /// Present only for the legacy JSON-backed V1–V3 record formats.
    pub file_json: Option<MajikFileJson>,
}

/// Extract the single shared container used by stamps, log envelopes, and SignRoom.
///
/// These application features intentionally use one shared container. A per-recipient
/// V4 result must be handled explicitly by the caller rather than silently discarding
/// any of its recipient-specific containers.
pub(crate) fn extract_primary_created_container(
    created: MajikFileCreationResult,
) -> Result<CreatedMjkb> {
    let format_version = created.wire_version();

    match created {
        MajikFileCreationResult::V4(file) => {
            if file.distribution != MjkbV4DistributionMode::Shared {
                return Err(SignatureClientError::Invalid(
                    "Expected shared MJKB V4 distribution for this application envelope".to_string(),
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

            Ok(CreatedMjkb {
                record_id: file.record_id,
                format_version,
                binary: container.encrypted.binary,
                file_json: None,
            })
        }
        MajikFileCreationResult::Legacy { file, .. } => {
            let file_json = file.to_json()?;
            let binary = file.to_mjkb()?.to_vec();
            Ok(CreatedMjkb {
                record_id: file_json.id.clone(),
                format_version,
                binary,
                file_json: Some(file_json),
            })
        }
    }
}

/// A sealed `.mjkb` envelope: base64 binary and version-aware application metadata.
#[derive(Debug, Clone)]
pub struct EncryptedEnvelope {
    /// Base64-encoded MJKB container bytes.
    pub data_base64: String,
    /// Stable application record identifier returned by Majik File.
    pub record_id: String,
    /// MJKB wire-format version (currently V4 for new envelopes).
    pub format_version: u8,
    /// Legacy JSON metadata, absent for native V4 CBOR containers.
    pub file_json: Option<MajikFileJson>,
}

/// Encrypt application data to the supplied account using the default MJKB V4 format.
pub fn encrypt_envelope(
    data: &[u8],
    identity: &MajikFileIdentity,
    original_name: Option<&str>,
    mime_type: Option<&str>,
) -> Result<EncryptedEnvelope> {
    let mut options = MajikFileCreateOptions::new(
        data.to_vec(),
        identity.fingerprint.clone(),
        identity,
    );
    options.original_name = original_name.map(str::to_string);
    options.mime_type = mime_type.map(str::to_string);

    let created = extract_primary_created_container(MajikFile::create(options)?)?;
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
