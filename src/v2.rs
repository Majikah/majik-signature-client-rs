//! V2-first client operations for the algorithm-agile Majik Signature protocol.
//!
//! The unsuffixed content, buffered-file, batch and SignRoom session signing
//! methods are implemented here and default to V2. The explicit `*_v1` methods remain available for
//! legacy records. This module also exposes version-dispatched verification
//! and lower-level V2 record, trusted-signer, file-envelope and integrity
//! operations without flattening algorithm IDs or tagged hashes into V1 shapes.

use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use majik_signature::core::signature::SignatureHandlerRegistry;
use majik_signature::protocol::v1::signature::MajikSignature as MajikSignatureV1;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::types::{
    IntegrityResultV2, MajikTimestampV2, MultiSigEnvelopeV2JSON,
};
use majik_signature::{
    CanSignResultV2, CommitmentVerificationOutput, DigestVerificationOutput, EnvelopeInfoV2,
    EnvelopeInput, EnvelopeInputV2, ExpectedSignerInput, ExpectedSignerV2, FileVerificationV2,
    MajikSignature as SignatureCore, MajikSignatureRecordInput, MajikSignatureRecordV2,
    MajikSignatureV2JSON, MajikSignerPublicKeys, SealInfoV2, SignAndEmbedResult,
    SignDetachedResult, SignFileDetachedV2Result, SignFileV2Options, SignFileV2Result,
    SignOptions, SignOptionsV2, SignatoriesFilterV2, SignatoriesResultV2, SignatureDigestInput,
    SignerKeyEntry, VerificationOutput, VerificationResultV2, VerifyFileV2Options,
    SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
};
use serde::Serialize;
use serde_json::Value;

use crate::client::SignatureClient;
use crate::contacts::majik_contact::MajikContact;
use crate::error::{Result, SignatureClientError};
use crate::events::{SigOnlyEvent, VerifyEventPayload};
use crate::files::{SignDetachedFileOptions, SignFileOptions};
use crate::logs::{HistoryStatus, HistoryType, LogEnvelope};
use crate::signing::{
    ContentSignOptions, OpContext, OpNote, SigInput, SignEventPayload, VerifyResult, VerifyTarget,
};

/// The default current V2 profile. KEM and key-agreement keys are not signing
/// keys and are never selected implicitly.
const DEFAULT_V2_ALGORITHMS: [&str; 2] = SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS;

/// Maximum number of independent files accepted by the client-level batch APIs.
const MAX_CLIENT_FILE_BATCH: usize = 10_000;

struct ResolvedVersionedSigner<'a> {
    signer_id: &'a str,
    expected_v1: &'a MajikSignerPublicKeys,
    expected_v2: Option<ExpectedSignerV2>,
}

/// A signer reference accepted by V2 allowlist and verification helpers.
#[derive(Clone)]
pub enum SignerRefV2<'a> {
    /// An already constructed, algorithm-tagged signer descriptor.
    Expected(ExpectedSignerV2),
    /// A caller-held Majik Key. Only the requested signature algorithms are used.
    Key(&'a MajikKey),
    /// A locally stored contact; the requested signature keys are projected explicitly.
    Contact(&'a str),
}

/// One file in the client-level V2 batch fan-out.
#[derive(Debug, Clone, Default)]
pub struct BatchSignFileInputV2 {
    /// Raw file bytes.
    pub file: Vec<u8>,
    /// Complete V2 file-signing options for this item.
    pub options: SignFileV2Options,
    /// Whether the signed bytes should be included in history; defaults to true.
    pub save_history: Option<bool>,
}

/// Per-file result returned by the client-level V2 batch fan-out.
#[derive(Debug, Clone)]
pub struct BatchSignFileOutputV2 {
    /// Signed file bytes, absent when this file failed.
    pub blob: Option<Vec<u8>>,
    /// V2 record created for this file, absent on failure.
    pub signature: Option<MajikSignatureRecordV2>,
    /// Canonical serialized signature record, absent on failure.
    pub serialized: Option<String>,
    /// File-format handler used for signing, absent on failure.
    pub handler: Option<String>,
    /// MIME type resolved for the file, absent on failure.
    pub mime_type: Option<String>,
    /// Human-readable per-file failure, absent on success.
    pub error: Option<String>,
}
/// One embedded file to verify in the client-level batch fan-out.
///
/// The MIME type overrides detection for this file only. The batch verifier
/// auto-detects V1 and V2 records independently for every entry.
#[derive(Debug, Clone, Default)]
pub struct BatchVerifyFileInput {
    /// File bytes to verify.
    pub file: Vec<u8>,
    /// Optional MIME type override for this file.
    pub mime_type: Option<String>,
}

/// Result for one item in the client-level batch verification fan-out.
///
/// Exactly one of verification or error is populated. A failed item does
/// not prevent later inputs from being verified.
#[derive(Debug, Clone)]
pub struct BatchVerifyFileOutput {
    /// Version-aware verification result when the input could be processed.
    pub verification: Option<VersionedFileVerifyResult>,
    /// Format handler used for V2 verification; V1 does not expose this value.
    pub handler: Option<String>,
    /// Resolved or caller-supplied MIME type, when available.
    pub mime_type: Option<String>,
    /// Per-file failure. Other batch entries are still processed.
    pub error: Option<String>,
}

/// Result returned when applying an algorithm-agile V2 envelope seal.
#[derive(Debug, Clone)]
pub struct SealV2Result {
    /// File bytes with the updated embedded envelope.
    pub blob: Vec<u8>,
    /// Updated logical V2 envelope.
    pub envelope: MultiSigEnvelopeV2JSON,
    /// File-format handler used for embedding.
    pub handler: String,
    /// Resolved MIME type.
    pub mime_type: String,
}

/// Result of signing content using the current V2 protocol.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignV2Result {
    /// Versioned V2 record, preserving every key ID, signature and tagged hash.
    pub signature: MajikSignatureV2JSON,
    /// Wire protocol version for TypeScript-client parity.
    pub protocol_version: u8,
    pub signer_id: String,
    pub content_hash: majik_signature::MajikHashJSON,
    pub timestamp: String,
    pub content_type: Option<String>,
}

/// Protocol-specific signing options for the version-neutral content-sign API.
///
/// The default is V2. Choose V1 explicitly only for a workflow that must create
/// a legacy fixed-field signature record.
#[derive(Debug, Clone)]
pub enum VersionedSignOptions {
    /// Explicit legacy V1 signing options.
    V1(Option<SignOptions>),
    /// Current algorithm-agile V2 options.
    V2(Option<SignOptionsV2>),
}

impl Default for VersionedSignOptions {
    fn default() -> Self {
        Self::V2(None)
    }
}

/// V2 embedded-file signing options for the version-neutral client facade.
#[derive(Debug, Clone, Default)]
pub struct VersionedFileSignOptionsV2 {
    /// V2 file format, algorithms, signer policy, and revision options.
    pub options: SignFileV2Options,
    /// Whether the encrypted signed-file payload should be retained in history.
    /// Defaults to true; false retains the audit metadata and tagged digest only.
    pub save_history_payload: Option<bool>,
}

/// Embedded-file signing options for the version-neutral client facade.
#[derive(Debug, Clone)]
pub enum VersionedFileSignOptions {
    /// Explicit legacy V1 file-signing options.
    V1(SignFileOptions),
    /// Current V2 options, including history-payload retention.
    V2(Box<VersionedFileSignOptionsV2>),
}

impl Default for VersionedFileSignOptions {
    fn default() -> Self {
        Self::V2(Box::default())
    }
}

/// V2 detached-file signing options, including optional TSA attachment.
#[derive(Debug, Clone, Default)]
pub struct VersionedDetachedFileSignOptionsV2 {
    /// V2 file format, algorithms, signer policy, and revision options.
    pub options: SignFileV2Options,
    /// Optional V2 timestamp token to attach to the new signer record.
    pub tsa: Option<MajikTimestampV2>,
    /// Independently trusted TSA signer used to validate the token before attachment.
    pub trusted_tsa_signer: Option<ExpectedSignerV2>,
}

/// Detached-file signing options for the version-neutral client facade.
#[derive(Debug, Clone)]
pub enum VersionedDetachedFileSignOptions {
    /// Explicit legacy V1 detached-file options.
    V1(Box<SignDetachedFileOptions>),
    /// Current V2 options, with optional timestamp attachment.
    V2(Box<VersionedDetachedFileSignOptionsV2>),
}

impl Default for VersionedDetachedFileSignOptions {
    fn default() -> Self {
        Self::V2(Box::default())
    }
}

/// Version-tagged result of embedded file signing.
#[derive(Debug, Clone)]
pub enum VersionedFileSignResult {
    /// Legacy V1 embedded-file result.
    V1(SignAndEmbedResult),
    /// Algorithm-agile V2 embedded-file result.
    V2(SignFileV2Result),
}

impl VersionedFileSignResult {
    /// Wire protocol version of the produced file.
    pub fn protocol_version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }

    /// File bytes after the selected protocol's signature was embedded.
    pub fn blob(&self) -> &[u8] {
        match self {
            Self::V1(result) => &result.blob,
            Self::V2(result) => &result.blob,
        }
    }
}

/// Version-tagged result of detached-file signing.
#[derive(Debug, Clone)]
pub enum VersionedDetachedFileSignResult {
    /// Legacy V1 detached-file result.
    V1(SignDetachedResult),
    /// Algorithm-agile V2 detached-file result.
    V2(SignFileDetachedV2Result),
}

impl VersionedDetachedFileSignResult {
    /// Wire protocol version of the produced detached evidence.
    pub fn protocol_version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }

    /// Clean file bytes that were signed; the detached envelope is carried separately.
    pub fn blob(&self) -> &[u8] {
        match self {
            Self::V1(result) => &result.blob,
            Self::V2(result) => &result.blob,
        }
    }
}

/// Trusted-signer and verification options for the versioned file facade.
#[derive(Clone)]
pub enum VersionedFileVerifyOptions<'a> {
    /// Legacy V1 signer resolution and expiry options.
    V1(VerifyTarget<'a>),
    /// Algorithm-aware V2 verification options.
    V2(VerifyFileV2Options),
}

/// Detached envelope input with an explicit wire version.
#[derive(Debug, Clone)]
pub enum VersionedFileEnvelopeInput {
    /// Legacy V1 envelope, JSON, or MJKSIG bytes.
    V1(EnvelopeInput),
    /// Algorithm-aware V2 envelope or MJKSIG bytes.
    V2(EnvelopeInputV2),
}

/// Result of embedded or detached file verification through the versioned facade.
#[derive(Debug, Clone)]
pub enum VersionedFileVerifyResult {
    /// Legacy V1 single-signer verification output.
    V1(VerifyResult),
    /// Algorithm-aware V2 aggregate file-verification output.
    V2(Box<FileVerificationV2>),
}

impl VersionedFileVerifyResult {
    /// Whether the selected protocol's verification result is valid.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::V1(result) => result.result.valid,
            Self::V2(result) => result.valid,
        }
    }

    /// Wire protocol version of the verified record.
    pub fn protocol_version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }
}

/// Result of signing content through the version-neutral client facade.
#[derive(Debug, Clone)]
pub struct VersionedSignResult {
    /// Parsed signature record, retaining its actual wire version.
    pub signature: MajikSignatureRecordInput,
    /// Complete JSON representation of the signature record, preserving its protocol schema.
    pub signature_json: Value,
    /// Selected wire protocol version (1 or 2).
    pub protocol_version: u8,
    pub signer_id: String,
    /// Compatibility digest string; V1 uses its legacy representation, V2 uses lowercase hex.
    pub content_hash: String,
    /// Present only for an algorithm-tagged V2 digest.
    pub content_hash_algorithm: Option<String>,
    /// Complete algorithm-tagged V2 digest, when applicable.
    pub content_hash_entry: Option<majik_signature::MajikHashJSON>,
    pub timestamp: String,
    pub content_type: Option<String>,
}

impl VersionedSignResult {
    /// Return the complete JSON representation of the original V1 or V2 record.
    pub fn to_json_value(&self) -> Value {
        self.signature_json.clone()
    }

    /// Serialize the exact V1 or V2 signature record into its portable Base64 form.
    pub fn serialize(&self) -> Result<String> {
        match &self.signature {
            MajikSignatureRecordInput::V1(signature) => Ok(signature.serialize()?),
            MajikSignatureRecordInput::V2(signature) => Ok(signature.serialize()?),
        }
    }
}

/// Version-specific content-verification result returned by the versioned client facade.
#[derive(Debug, Clone)]
pub enum VersionedVerifyResult {
    /// Legacy V1 verification result.
    V1(VerifyResult),
    /// Algorithm-agile V2 verification result.
    V2(VerificationResultV2),
}

impl VersionedVerifyResult {
    /// Whether the selected protocol's cryptographic verification succeeded.
    pub fn is_valid(&self) -> bool {
        match self {
            Self::V1(result) => result.result.valid,
            Self::V2(result) => result.valid,
        }
    }

    /// Wire protocol version of the verified record.
    pub fn protocol_version(&self) -> u8 {
        match self {
            Self::V1(_) => 1,
            Self::V2(_) => 2,
        }
    }
}

pub(crate) fn selected_algorithms(algorithms: Option<&[String]>) -> Vec<String> {
    algorithms.map(|items| items.to_vec()).unwrap_or_else(|| {
        DEFAULT_V2_ALGORITHMS
            .iter()
            .map(|item| (*item).to_string())
            .collect()
    })
}

pub(crate) fn required_key_ids(algorithms: &[String]) -> Result<Vec<KeyId>> {
    if algorithms.is_empty() {
        return Err(SignatureClientError::Invalid(
            "At least one V2 signature algorithm must be selected.".into(),
        ));
    }
    algorithms
        .iter()
        .map(|algorithm| {
            SignatureHandlerRegistry::require(algorithm)?;
            KeyId::parse(algorithm).ok_or_else(|| {
                SignatureClientError::Invalid(format!(
                    "No Majik Key identifier is registered for signature algorithm {algorithm}."
                ))
            })
        })
        .collect()
}

fn contact_expected_signer(
    contact: &MajikContact,
    algorithms: Option<&[String]>,
) -> Result<ExpectedSignerV2> {
    // Match the TypeScript client: when the caller does not specify an
    // algorithm subset, include every registered signature key present on the
    // contact. KEM, key-agreement and wallet keys are absent from this registry.
    let selected_algorithms = if let Some(algorithms) = algorithms {
        required_key_ids(algorithms)?;
        algorithms.to_vec()
    } else {
        let mut selected = Vec::new();
        for handler in SignatureHandlerRegistry::list() {
            let has_key = contact
                .has_public_key(handler.id)
                .map_err(|error| SignatureClientError::Invalid(error.to_string()))?;
            if has_key {
                selected.push(handler.id.to_owned());
            }
        }
        selected
    };

    if selected_algorithms.is_empty() {
        return Err(SignatureClientError::Invalid(format!(
            "Contact \"{}\" has no registered signature public keys.",
            contact.id()
        )));
    }

    let projection = contact
        .to_expected_signer_v2(&selected_algorithms)
        .map_err(|error| SignatureClientError::Invalid(error.to_string()))?;
    Ok(ExpectedSignerV2 {
        signer_id: projection.signer_id,
        keys: projection
            .keys
            .into_iter()
            .map(|entry| SignerKeyEntry {
                id: entry.id,
                public_key: entry.public_key,
            })
            .collect(),
    })
}

fn v2_file_algorithms_for_signer(
    file: &[u8],
    signer_id: &str,
    mime_type: Option<&str>,
    force_fallback: bool,
) -> Result<Option<Vec<String>>> {
    let is_v1 = MajikSignatureV1::extract_from(file, mime_type)
        .map(|records| !records.is_empty())
        .unwrap_or(false);
    if is_v1 {
        return Ok(None);
    }

    let Some((envelope, _, _)) = SignatureCore::extract_envelope(file, mime_type, force_fallback)?
    else {
        return Ok(None);
    };
    Ok(envelope
        .signatures
        .iter()
        .find(|signature| signature.signer_id == signer_id)
        .map(|signature| {
            signature
                .signatures
                .iter()
                .map(|entry| entry.alg.clone())
                .collect()
        }))
}

fn v2_detached_algorithms_for_signer(
    envelope: &EnvelopeInputV2,
    signer_id: &str,
) -> Result<Option<Vec<String>>> {
    let envelope = match envelope {
        EnvelopeInputV2::Json(value) => value.as_ref().clone(),
        EnvelopeInputV2::Envelope(value) => value.to_json(),
        EnvelopeInputV2::Mjksig(bytes) => MajikSignatureEnvelopeV2::from_mjksig(bytes)?.to_json(),
    };
    Ok(envelope
        .signatures
        .iter()
        .find(|signature| signature.signer_id == signer_id)
        .map(|signature| {
            signature
                .signatures
                .iter()
                .map(|entry| entry.alg.clone())
                .collect()
        }))
}

pub(crate) fn record_v2_sign_history(
    client: &mut SignatureClient,
    signature: &MajikSignatureV2JSON,
    fingerprint: &str,
    context: &OpContext,
    signer_count: usize,
    detached: bool,
    envelope: Option<LogEnvelope>,
) -> Result<()> {
    let signer_count = u32::try_from(signer_count).map_err(|_| {
        SignatureClientError::Invalid("V2 signer count exceeds the history format limit.".into())
    })?;
    let hash = &signature.content_hash;
    let history_reference = format!("{}:{}", hash.alg, hash.hash);
    let mut note = OpNote::new(&history_reference, HistoryType::Sign, context.source);
    note.signer_count = Some(signer_count);
    note.detached = detached;
    note.tsa = signature.tsa.is_some();
    note.digest_algorithm = Some(hash.alg.clone());
    note.digest_entry = Some(hash.clone());
    client.note_history(Some(fingerprint), note, &hash.hash, envelope);
    Ok(())
}

pub(crate) fn record_v2_file_verification_history(
    client: &mut SignatureClient,
    verification: &FileVerificationV2,
    context: &OpContext,
    detached: bool,
) {
    let envelope = verification.envelope.as_ref();
    let digest = verification
        .results
        .first()
        .and_then(|entry| entry.verification.content_hash.clone())
        .or_else(|| {
            envelope
                .and_then(|value| value.signatures.first())
                .map(|signature| signature.content_hash.clone())
        });

    let Some(digest) = digest else {
        return;
    };

    let reference = format!("{}:{}", digest.alg, digest.hash);
    let mut note = OpNote::new(&reference, HistoryType::Verify, context.source);
    note.status = if verification.valid {
        HistoryStatus::Success
    } else {
        HistoryStatus::Failed
    };
    note.valid = Some(verification.valid);
    note.detached = detached;
    note.sealed = if detached {
        envelope.is_some_and(|value| value.seal.is_some())
    } else {
        !verification.seal_integrity.valid || envelope.is_some_and(|value| value.seal.is_some())
    };
    note.tsa = envelope.is_some_and(|value| {
        value
            .signatures
            .iter()
            .any(|signature| signature.tsa.is_some())
    });
    note.digest_algorithm = Some(digest.alg.clone());
    note.digest_entry = Some(digest.clone());

    let fingerprint = client.active_fingerprint();
    client.note_history(fingerprint.as_deref(), note, &digest.hash, None);
}

impl SignatureClient {
    /// Sign content using the current signature protocol (V2 by default).
    ///
    /// Pass `VersionedSignOptions::V1(...)` only when a legacy V1 record is
    /// required. The returned result retains its exact protocol version and
    /// complete version-specific JSON record.
    pub fn sign(
        &mut self,
        content: &[u8],
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedSignResult> {
        self.sign_versioned(content, options, context)
    }

    /// Sign content and return its portable Base64 serialization.
    pub fn sign_and_serialize(
        &mut self,
        content: &[u8],
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<String> {
        self.sign(content, options, context)?.serialize()
    }

    /// Sign content and return the complete protocol-specific JSON record.
    pub fn sign_to_json(
        &mut self,
        content: &[u8],
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<Value> {
        Ok(self.sign(content, options, context)?.to_json_value())
    }

    /// Sign UTF-8 text, defaulting to V2 and adding `text/plain` metadata.
    pub fn sign_text(
        &mut self,
        text: &str,
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedSignResult> {
        let options = match options.cloned().unwrap_or_default() {
            VersionedSignOptions::V1(options) => {
                let mut options = options.unwrap_or_default();
                if options.content_type.is_none() {
                    options.content_type = Some("text/plain".to_string());
                }
                VersionedSignOptions::V1(Some(options))
            }
            VersionedSignOptions::V2(options) => {
                let mut options = options.unwrap_or_default();
                if options.content_type.is_none() {
                    options.content_type = Some("text/plain".to_string());
                }
                VersionedSignOptions::V2(Some(options))
            }
        };
        self.sign(text.as_bytes(), Some(&options), context)
    }

    /// Sign text content with explicit content metadata; defaults to V2.
    pub fn sign_content(
        &mut self,
        content: &[u8],
        options: &ContentSignOptions,
        context: &OpContext,
    ) -> Result<VersionedSignResult> {
        let versioned = VersionedSignOptions::V2(Some(SignOptionsV2 {
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            valid_until: options.valid_until.clone(),
            ..Default::default()
        }));
        self.sign(content, Some(&versioned), context)
    }

    /// Sign content and return a detached JSON signature record.
    pub fn sign_and_detach(
        &mut self,
        content: &[u8],
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<String> {
        let result = self.sign(content, options, context)?;
        Ok(serde_json::to_string(&result.to_json_value())?)
    }

    /// Sign a SignRoom document through the V2 session protocol.
    ///
    /// Use `sign_session_file_v1` only to create a legacy V1 session signature.
    pub fn sign_session_file(
        &mut self,
        file: &[u8],
        options: &majik_signature::protocol::v2::types::SessionFileSignOptionsV2,
        context: &OpContext,
    ) -> Result<majik_signature::SessionFileSignResultV2> {
        self.sign_session_file_v2(file, options, context)
    }

    /// Sign multiple files into a V2 MJKSMAP or separate V2 detached sidecars.
    ///
    /// This is the unsuffixed V2-default counterpart to the explicit
    /// `sign_batch_detached_v2` method. Legacy V1 MJKSMAP signing remains
    /// available as `sign_batch_detached_v1`.
    pub fn sign_batch_detached(
        &mut self,
        files: &[majik_signature::BatchFileInputV2],
        options: Option<&majik_signature::BatchSignOptionsV2>,
        context: &OpContext,
    ) -> Result<majik_signature::BatchSignResultV2> {
        self.sign_batch_detached_v2(files, options, context)
    }

    /// Sign a batch of files using V2 by default.
    ///
    /// Each item has independent V2 file-signing options and failures are isolated.
    /// Use `batch_sign_files_v1` only for the legacy V1 batch format.
    pub fn batch_sign_files(
        &mut self,
        files: &[BatchSignFileInputV2],
        context: &OpContext,
    ) -> Result<Vec<BatchSignFileOutputV2>> {
        self.batch_sign_files_v2(files, context)
    }

    /// Sign and embed a file, creating a V2 record unless V1 is explicitly selected.
    pub fn sign_file(
        &mut self,
        file: &[u8],
        options: Option<&VersionedFileSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedFileSignResult> {
        self.sign_file_versioned(file, options, context)
    }

    /// Create detached file evidence, using V2 unless V1 is explicitly selected.
    pub fn sign_file_detached(
        &mut self,
        file: &[u8],
        options: Option<&VersionedDetachedFileSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedDetachedFileSignResult> {
        self.sign_file_detached_versioned(file, options, context)
    }

    /// Sign content using the versioned client facade. Omitting options selects
    /// V2 with the default Ed25519 + ML-DSA-87 hybrid profile. Use
    /// [VersionedSignOptions::V1] only when legacy V1 output is required.
    ///
    /// The unsuffixed [`SignatureClient::sign`] method delegates to this facade.
    pub fn sign_versioned(
        &mut self,
        content: &[u8],
        options: Option<&VersionedSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedSignResult> {
        match options.cloned().unwrap_or_default() {
            VersionedSignOptions::V1(options) => {
                let signed = self.sign_v1(content, options.as_ref(), context)?;
                let serialized = signed.signature.to_json();
                let signature = SignatureCore::from_v1_json(&serialized)?;
                let signature_json = serde_json::to_value(&serialized)?;
                Ok(VersionedSignResult {
                    signature: MajikSignatureRecordInput::V1(signature),
                    signature_json,
                    protocol_version: 1,
                    signer_id: signed.signer_id,
                    content_hash: signed.content_hash,
                    content_hash_algorithm: None,
                    content_hash_entry: None,
                    timestamp: signed.timestamp,
                    content_type: signed.content_type,
                })
            }
            VersionedSignOptions::V2(options) => {
                let signed = self.sign_v2(content, options.as_ref(), context)?;
                let signature = SignatureCore::from_v2_json(signed.signature.clone())?;
                let signature_json = serde_json::to_value(&signed.signature)?;
                Ok(VersionedSignResult {
                    signature: MajikSignatureRecordInput::V2(signature),
                    signature_json,
                    protocol_version: 2,
                    signer_id: signed.signer_id,
                    content_hash: signed.content_hash.hash.clone(),
                    content_hash_algorithm: Some(signed.content_hash.alg.clone()),
                    content_hash_entry: Some(signed.content_hash),
                    timestamp: signed.timestamp,
                    content_type: signed.content_type,
                })
            }
        }
    }

    /// Verify a V1 or V2 content signature using a caller-held Majik Key.
    ///
    /// V2 trusted keys are restricted to the algorithms declared by the
    /// record. The caller remains responsible for authenticating the key's
    /// relationship to the claimed signer identity.
    pub fn verify_versioned_with_key(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        key: &MajikKey,
        now: Option<Timestamp>,
        context: &OpContext,
    ) -> Result<VersionedVerifyResult> {
        let expected = match signature {
            MajikSignatureRecordInput::V1(_) => {
                ExpectedSignerInput::V1(MajikSignatureV1::public_keys_from_majik_key(key)?)
            }
            MajikSignatureRecordInput::V2(record) => {
                let algorithms = record.algorithms();
                required_key_ids(&algorithms)?;
                ExpectedSignerInput::V2(SignatureCore::expected_signer_from_key_with_algorithms(
                    key,
                    &algorithms,
                )?)
            }
        };
        self.verify_versioned(content, signature, Some(&expected), now, context)
    }

    /// Verify a V1 or V2 content signature using a locally stored account.
    ///
    /// When account_id is omitted, the active account is used.
    pub fn verify_versioned_for_account(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        account_id: Option<&str>,
        now: Option<Timestamp>,
        context: &OpContext,
    ) -> Result<VersionedVerifyResult> {
        let id = self.resolve_account_id(account_id)?;
        let expected = {
            let key = self.keys.key_manager().get(&id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Account not found in keystore: {id}"))
            })?;
            match signature {
                MajikSignatureRecordInput::V1(_) => {
                    ExpectedSignerInput::V1(MajikSignatureV1::public_keys_from_majik_key(key)?)
                }
                MajikSignatureRecordInput::V2(record) => {
                    let algorithms = record.algorithms();
                    required_key_ids(&algorithms)?;
                    ExpectedSignerInput::V2(
                        SignatureCore::expected_signer_from_key_with_algorithms(key, &algorithms)?,
                    )
                }
            }
        };
        self.verify_versioned(content, signature, Some(&expected), now, context)
    }

    /// Verify a V1 or V2 content signature using a saved contact.
    ///
    /// For V2, only the contact's public keys corresponding to algorithms
    /// declared by the signature are projected. Legacy V1 uses the fixed
    /// Ed25519 and ML-DSA contact keys.
    pub fn verify_versioned_for_contact(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        contact_id: &str,
        now: Option<Timestamp>,
        context: &OpContext,
    ) -> Result<VersionedVerifyResult> {
        let expected = {
            let contacts = self.shared.lock_contacts()?;
            let contact = contacts.get_contact(contact_id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Contact not found: {contact_id}"))
            })?;
            match signature {
                MajikSignatureRecordInput::V1(_) => {
                    ExpectedSignerInput::V1(Self::contact_to_public_keys(contact)?)
                }
                MajikSignatureRecordInput::V2(record) => {
                    let algorithms = record.algorithms();
                    required_key_ids(&algorithms)?;
                    ExpectedSignerInput::V2(contact_expected_signer(contact, Some(&algorithms))?)
                }
            }
        };
        self.verify_versioned(content, signature, Some(&expected), now, context)
    }

    /// Verify content by the parsed record's declared version. When no trusted
    /// signer is supplied, the verifier uses the record's embedded public keys;
    /// those keys are self-asserted and must not be treated as an identity trust
    /// decision. Pass an independently authenticated `ExpectedSignerInput`
    /// whenever signer identity matters.
    pub fn verify_versioned(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        expected_signer: Option<&ExpectedSignerInput>,
        now: Option<Timestamp>,
        context: &OpContext,
    ) -> Result<VersionedVerifyResult> {
        let embedded_signer = match signature {
            MajikSignatureRecordInput::V1(record) => {
                ExpectedSignerInput::V1(record.extract_public_keys()?)
            }
            MajikSignatureRecordInput::V2(record) => {
                ExpectedSignerInput::V2(record.extract_public_keys())
            }
        };
        let trust = expected_signer.unwrap_or(&embedded_signer);

        match (signature, trust) {
            (MajikSignatureRecordInput::V1(record), ExpectedSignerInput::V1(keys)) => self
                .verify(
                    content,
                    SigInput::Signature(record.clone()),
                    Some(keys),
                    now,
                    context.source,
                )
                .map(VersionedVerifyResult::V1),
            (MajikSignatureRecordInput::V2(record), ExpectedSignerInput::V2(keys)) => self
                .verify_v2_with_context(content, record, keys, now, context)
                .map(VersionedVerifyResult::V2),
            (MajikSignatureRecordInput::V1(_), ExpectedSignerInput::V2(_)) => {
                Err(SignatureClientError::Invalid(
                    "V1 signature records require V1 trusted public keys.".into(),
                ))
            }
            (MajikSignatureRecordInput::V2(_), ExpectedSignerInput::V1(_)) => {
                Err(SignatureClientError::Invalid(
                    "V2 signature records require an algorithm-tagged V2 trusted signer.".into(),
                ))
            }
        }
    }

    /// Sign and embed a file using V2 by default or an explicit legacy V1 override.
    ///
    /// This is the explicit version-dispatch entry point used by the unsuffixed
    /// `sign_file` method. The default is V2; select V1 through the options enum.
    pub fn sign_file_versioned(
        &mut self,
        file: &[u8],
        options: Option<&VersionedFileSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedFileSignResult> {
        match options.cloned().unwrap_or_default() {
            VersionedFileSignOptions::V1(options) => self
                .sign_file_v1(file, &options, context)
                .map(VersionedFileSignResult::V1),
            VersionedFileSignOptions::V2(options) => self
                .sign_file_v2_with_history_payload(
                    file,
                    &options.options,
                    options.save_history_payload.unwrap_or(true),
                    context,
                )
                .map(VersionedFileSignResult::V2),
        }
    }

    /// Create detached file evidence using V2 by default or an explicit V1 override.
    pub fn sign_file_detached_versioned(
        &mut self,
        file: &[u8],
        options: Option<&VersionedDetachedFileSignOptions>,
        context: &OpContext,
    ) -> Result<VersionedDetachedFileSignResult> {
        match options.cloned().unwrap_or_default() {
            VersionedDetachedFileSignOptions::V1(options) => self
                .sign_file_detached_v1(file, &options, context)
                .map(VersionedDetachedFileSignResult::V1),
            VersionedDetachedFileSignOptions::V2(options) => self
                .sign_file_detached_v2_with_tsa(
                    file,
                    &options.options,
                    options.tsa.as_ref(),
                    options.trusted_tsa_signer.as_ref(),
                    context,
                )
                .map(VersionedDetachedFileSignResult::V2),
        }
    }

    /// Verify an embedded file by detecting its wire version.
    ///
    /// V1 records use the existing compatibility verifier. Otherwise the V2
    /// verifier is selected. With no explicit options, both paths verify using
    /// embedded self-asserted keys; supply independent trusted keys when signer
    /// identity must be established.
    pub fn verify_file_versioned(
        &mut self,
        file: &[u8],
        options: Option<&VersionedFileVerifyOptions<'_>>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        self.verify_file_versioned_with_mime_override(file, options, None, context)
    }

    fn verify_file_versioned_with_mime_override(
        &mut self,
        file: &[u8],
        options: Option<&VersionedFileVerifyOptions<'_>>,
        mime_override: Option<&str>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let configured_mime = match options {
            Some(VersionedFileVerifyOptions::V1(target)) => target.mime_type,
            Some(VersionedFileVerifyOptions::V2(options)) => options.mime_type.as_deref(),
            None => None,
        };
        let mime_type = mime_override.or(configured_mime);
        let is_v1 = MajikSignatureV1::extract_from(file, mime_type)
            .map(|records| !records.is_empty())
            .unwrap_or(false);

        match (is_v1, options) {
            (true, None) => {
                let target = VerifyTarget {
                    mime_type,
                    ..Default::default()
                };
                self.verify_file(file, &target, context.source)
                    .map(VersionedFileVerifyResult::V1)
            }
            (true, Some(VersionedFileVerifyOptions::V1(target))) => {
                let mut target = target.clone();
                if mime_override.is_some() {
                    target.mime_type = mime_override;
                }
                self.verify_file(file, &target, context.source)
                    .map(VersionedFileVerifyResult::V1)
            }
            (false, None) => {
                let defaults = VerifyFileV2Options {
                    allow_embedded_signers: true,
                    mime_type: mime_type.map(str::to_owned),
                    ..Default::default()
                };
                self.verify_file_v2_with_context(file, Some(&defaults), context)
                    .map(|result| VersionedFileVerifyResult::V2(Box::new(result)))
            }
            (false, Some(VersionedFileVerifyOptions::V2(options))) => {
                let mut options = options.clone();
                if let Some(mime_type) = mime_override {
                    options.mime_type = Some(mime_type.to_owned());
                }
                self.verify_file_v2_with_context(file, Some(&options), context)
                    .map(|result| VersionedFileVerifyResult::V2(Box::new(result)))
            }
            (true, Some(VersionedFileVerifyOptions::V2(_))) => Err(SignatureClientError::Invalid(
                "Embedded V1 file requires V1 verification options.".into(),
            )),
            (false, Some(VersionedFileVerifyOptions::V1(_))) => Err(SignatureClientError::Invalid(
                "Embedded V2 file requires V2 verification options.".into(),
            )),
        }
    }

    /// Verify detached V1 or V2 evidence using a caller-held Majik Key.
    pub fn verify_file_detached_versioned_with_key(
        &mut self,
        file: &[u8],
        envelope: &VersionedFileEnvelopeInput,
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let signer_id = key.fingerprint().to_string();
        let expected_v1 = MajikSignatureV1::public_keys_from_majik_key(key)?;
        let expected_v2 = match envelope {
            VersionedFileEnvelopeInput::V1(_) => None,
            VersionedFileEnvelopeInput::V2(envelope) => {
                let algorithms = v2_detached_algorithms_for_signer(envelope, &signer_id)?;
                Some(Self::expected_signer_v2_from_key(
                    key,
                    algorithms.as_deref(),
                )?)
            }
        };
        let trusted_signer = ResolvedVersionedSigner {
            signer_id: &signer_id,
            expected_v1: &expected_v1,
            expected_v2,
        };
        self.verify_file_detached_versioned_with_resolved_signer(
            file,
            envelope,
            &trusted_signer,
            options,
            context,
        )
    }

    /// Verify detached V1 or V2 evidence using one locally stored account.
    ///
    /// When account_id is omitted, the active account is used.
    pub fn verify_file_detached_versioned_for_account(
        &mut self,
        file: &[u8],
        envelope: &VersionedFileEnvelopeInput,
        account_id: Option<&str>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let id = self.resolve_account_id(account_id)?;
        let (signer_id, expected_v1, expected_v2) = {
            let key = self.keys.key_manager().get(&id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Account not found in keystore: {id}"))
            })?;
            let signer_id = key.fingerprint().to_string();
            let expected_v2 = match envelope {
                VersionedFileEnvelopeInput::V1(_) => None,
                VersionedFileEnvelopeInput::V2(envelope) => {
                    let algorithms = v2_detached_algorithms_for_signer(envelope, &signer_id)?;
                    Some(Self::expected_signer_v2_from_key(
                        key,
                        algorithms.as_deref(),
                    )?)
                }
            };
            (
                signer_id,
                MajikSignatureV1::public_keys_from_majik_key(key)?,
                expected_v2,
            )
        };
        let trusted_signer = ResolvedVersionedSigner {
            signer_id: &signer_id,
            expected_v1: &expected_v1,
            expected_v2,
        };
        self.verify_file_detached_versioned_with_resolved_signer(
            file,
            envelope,
            &trusted_signer,
            options,
            context,
        )
    }

    /// Verify detached V1 or V2 evidence using one saved contact.
    pub fn verify_file_detached_versioned_for_contact(
        &mut self,
        file: &[u8],
        envelope: &VersionedFileEnvelopeInput,
        contact_id: &str,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let (signer_id, expected_v1, expected_v2) = {
            let contacts = self.shared.lock_contacts()?;
            let contact = contacts.get_contact(contact_id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Contact not found: {contact_id}"))
            })?;
            let signer_id = contact.fingerprint().to_string();
            let expected_v2 = match envelope {
                VersionedFileEnvelopeInput::V1(_) => None,
                VersionedFileEnvelopeInput::V2(envelope) => {
                    let algorithms = v2_detached_algorithms_for_signer(envelope, &signer_id)?;
                    Some(contact_expected_signer(contact, algorithms.as_deref())?)
                }
            };
            (
                signer_id,
                Self::contact_to_public_keys(contact)?,
                expected_v2,
            )
        };
        let trusted_signer = ResolvedVersionedSigner {
            signer_id: &signer_id,
            expected_v1: &expected_v1,
            expected_v2,
        };
        self.verify_file_detached_versioned_with_resolved_signer(
            file,
            envelope,
            &trusted_signer,
            options,
            context,
        )
    }

    fn verify_file_detached_versioned_with_resolved_signer(
        &mut self,
        file: &[u8],
        envelope: &VersionedFileEnvelopeInput,
        trusted_signer: &ResolvedVersionedSigner<'_>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let mime_type = options.and_then(|value| value.mime_type.as_deref());
        match envelope {
            VersionedFileEnvelopeInput::V1(envelope) => {
                let target = VerifyTarget {
                    public_keys: Some(trusted_signer.expected_v1),
                    expected_signer_id: Some(trusted_signer.signer_id),
                    mime_type,
                    now: options.and_then(|value| value.now),
                    ..Default::default()
                };
                self.verify_file_detached(file, envelope.clone(), &target, context.source)
                    .map(VersionedFileVerifyResult::V1)
            }
            VersionedFileEnvelopeInput::V2(envelope) => {
                let expected_v2 = trusted_signer.expected_v2.clone().ok_or_else(|| {
                    SignatureClientError::Invalid(
                        "A V2 trusted signer descriptor is required for V2 detached verification."
                            .into(),
                    )
                })?;
                let mut verify_options = options.cloned().unwrap_or_else(|| VerifyFileV2Options {
                    allow_embedded_signers: true,
                    ..Default::default()
                });
                let signers = verify_options.expected_signers.get_or_insert_with(Vec::new);
                if let Some(existing) = signers
                    .iter_mut()
                    .find(|entry| entry.signer_id == expected_v2.signer_id)
                {
                    *existing = expected_v2;
                } else {
                    signers.push(expected_v2);
                }
                self.verify_file_detached_v2_with_context(
                    file,
                    envelope,
                    Some(&verify_options),
                    context,
                )
                .map(|result| VersionedFileVerifyResult::V2(Box::new(result)))
            }
        }
    }

    /// Verify detached evidence using an explicitly versioned envelope input.
    ///
    /// The envelope's version selects the verifier. When options are omitted,
    /// embedded signer keys are used as self-asserted verification inputs.
    pub fn verify_file_detached_versioned(
        &mut self,
        file: &[u8],
        envelope: &VersionedFileEnvelopeInput,
        options: Option<&VersionedFileVerifyOptions<'_>>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        match (envelope, options) {
            (VersionedFileEnvelopeInput::V1(envelope), None) => self
                .verify_file_detached(
                    file,
                    envelope.clone(),
                    &VerifyTarget::default(),
                    context.source,
                )
                .map(VersionedFileVerifyResult::V1),
            (
                VersionedFileEnvelopeInput::V1(envelope),
                Some(VersionedFileVerifyOptions::V1(target)),
            ) => self
                .verify_file_detached(file, envelope.clone(), target, context.source)
                .map(VersionedFileVerifyResult::V1),
            (VersionedFileEnvelopeInput::V2(envelope), None) => {
                let defaults = VerifyFileV2Options {
                    allow_embedded_signers: true,
                    ..Default::default()
                };
                self.verify_file_detached_v2_with_context(file, envelope, Some(&defaults), context)
                    .map(|result| VersionedFileVerifyResult::V2(Box::new(result)))
            }
            (
                VersionedFileEnvelopeInput::V2(envelope),
                Some(VersionedFileVerifyOptions::V2(options)),
            ) => self
                .verify_file_detached_v2_with_context(file, envelope, Some(options), context)
                .map(|result| VersionedFileVerifyResult::V2(Box::new(result))),
            (VersionedFileEnvelopeInput::V1(_), Some(VersionedFileVerifyOptions::V2(_))) => {
                Err(SignatureClientError::Invalid(
                    "V1 detached evidence requires V1 verification options.".into(),
                ))
            }
            (VersionedFileEnvelopeInput::V2(_), Some(VersionedFileVerifyOptions::V1(_))) => {
                Err(SignatureClientError::Invalid(
                    "V2 detached evidence requires V2 verification options.".into(),
                ))
            }
        }
    }

    /// Derive a V2 trusted-signer descriptor from a caller-held Majik Key.
    ///
    /// The result is a verification input, not proof that the identity is
    /// trusted. Establish the key-to-identity binding independently.
    pub fn expected_signer_v2_from_key(
        key: &MajikKey,
        algorithms: Option<&[String]>,
    ) -> Result<ExpectedSignerV2> {
        let algorithms = selected_algorithms(algorithms);
        Ok(SignatureCore::expected_signer_from_key_with_algorithms(
            key,
            &algorithms,
        )?)
    }

    /// Resolve the selected V2 public signing keys from one locally stored account.
    pub fn expected_signer_v2_for_account(
        &self,
        account_id: Option<&str>,
        algorithms: Option<&[String]>,
    ) -> Result<ExpectedSignerV2> {
        let id = self.resolve_account_id(account_id)?;
        let key = self.keys.key_manager().get(&id).ok_or_else(|| {
            SignatureClientError::Invalid(format!("Account not found in keystore: \"{id}\""))
        })?;
        Self::expected_signer_v2_from_key(key, algorithms)
    }

    /// Build V2 algorithm-aware signer descriptors from keys, contacts and
    /// already resolved signers. Contact projection never selects KEM or
    /// key-agreement keys implicitly.
    pub fn build_expected_signers_v2(
        &self,
        refs: &[SignerRefV2<'_>],
        algorithms: Option<&[String]>,
    ) -> Result<Vec<ExpectedSignerV2>> {
        // Key-derived signers retain the core V2 default profile when no
        // explicit algorithm subset is supplied. Contacts instead project
        // every registered signing key they actually contain.
        let key_algorithms = selected_algorithms(algorithms);
        let mut output = Vec::with_capacity(refs.len());
        for signer in refs {
            let expected = match signer {
                SignerRefV2::Expected(value) => value.clone(),
                SignerRefV2::Key(key) => {
                    SignatureCore::expected_signer_from_key_with_algorithms(key, &key_algorithms)?
                }
                SignerRefV2::Contact(id) => {
                    let contacts = self.shared.lock_contacts()?;
                    let contact = contacts.get_contact(id).ok_or_else(|| {
                        SignatureClientError::Invalid(format!("Contact not found: \"{id}\""))
                    })?;
                    contact_expected_signer(contact, algorithms)?
                }
            };
            output.push(expected);
        }
        Ok(output)
    }

    /// Verify a versioned embedded file using a caller-held Majik Key.
    ///
    /// The key is used as an independent trust source for both V1 and V2
    /// records. For V2, the key projection is narrowed to the algorithms used
    /// by this signer in the envelope when that record is present.
    pub fn verify_file_versioned_with_key(
        &mut self,
        file: &[u8],
        key: &MajikKey,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let signer_id = key.fingerprint().to_string();
        let mime_type = options.and_then(|value| value.mime_type.as_deref());
        let force_fallback = options.is_some_and(|value| value.force_fallback);
        let algorithms =
            v2_file_algorithms_for_signer(file, &signer_id, mime_type, force_fallback)?;
        let expected_v2 = Self::expected_signer_v2_from_key(key, algorithms.as_deref())?;
        let expected_v1 = MajikSignatureV1::public_keys_from_majik_key(key)?;
        self.verify_file_versioned_with_resolved_signer(
            file,
            &signer_id,
            &expected_v1,
            expected_v2,
            options,
            context,
        )
    }

    /// Verify a versioned embedded file against one locally stored account.
    ///
    /// When account_id is omitted, the active account is used. The account's
    /// public keys remain local and are projected to the algorithms carried
    /// by its V2 record where available.
    pub fn verify_file_versioned_for_account(
        &mut self,
        file: &[u8],
        account_id: Option<&str>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let id = self.resolve_account_id(account_id)?;
        let (signer_id, expected_v1, expected_v2) = {
            let key = self.keys.key_manager().get(&id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Account not found in keystore: {id}"))
            })?;
            let signer_id = key.fingerprint().to_string();
            let mime_type = options.and_then(|value| value.mime_type.as_deref());
            let force_fallback = options.is_some_and(|value| value.force_fallback);
            let algorithms =
                v2_file_algorithms_for_signer(file, &signer_id, mime_type, force_fallback)?;
            (
                signer_id,
                MajikSignatureV1::public_keys_from_majik_key(key)?,
                Self::expected_signer_v2_from_key(key, algorithms.as_deref())?,
            )
        };
        self.verify_file_versioned_with_resolved_signer(
            file,
            &signer_id,
            &expected_v1,
            expected_v2,
            options,
            context,
        )
    }

    /// Verify a versioned embedded file against one saved contact.
    ///
    /// For V2, only the signature algorithms used by this contact's record
    /// are projected from the contact card. The V1 compatibility key pair is
    /// retained for legacy records. Authenticate the contact out of band
    /// before relying on this verification result.
    pub fn verify_file_versioned_for_contact(
        &mut self,
        file: &[u8],
        contact_id: &str,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let mime_type = options.and_then(|value| value.mime_type.as_deref());
        let force_fallback = options.is_some_and(|value| value.force_fallback);
        let (signer_id, expected_v1, expected_v2) = {
            let contacts = self.shared.lock_contacts()?;
            let contact = contacts.get_contact(contact_id).ok_or_else(|| {
                SignatureClientError::Invalid(format!("Contact not found: {contact_id}"))
            })?;
            let signer_id = contact.fingerprint().to_string();
            let algorithms =
                v2_file_algorithms_for_signer(file, &signer_id, mime_type, force_fallback)?;
            (
                signer_id,
                Self::contact_to_public_keys(contact)?,
                contact_expected_signer(contact, algorithms.as_deref())?,
            )
        };
        self.verify_file_versioned_with_resolved_signer(
            file,
            &signer_id,
            &expected_v1,
            expected_v2,
            options,
            context,
        )
    }

    fn verify_file_versioned_with_resolved_signer(
        &mut self,
        file: &[u8],
        signer_id: &str,
        expected_v1: &MajikSignerPublicKeys,
        expected_v2: ExpectedSignerV2,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
    ) -> Result<VersionedFileVerifyResult> {
        let mime_type = options.and_then(|value| value.mime_type.as_deref());
        let is_v1 = MajikSignatureV1::extract_from(file, mime_type)
            .map(|records| !records.is_empty())
            .unwrap_or(false);

        if is_v1 {
            let target = VerifyTarget {
                public_keys: Some(expected_v1),
                expected_signer_id: Some(signer_id),
                mime_type,
                now: options.and_then(|value| value.now),
                ..Default::default()
            };
            return self
                .verify_file(file, &target, context.source)
                .map(VersionedFileVerifyResult::V1);
        }

        let mut verify_options = options.cloned().unwrap_or_else(|| VerifyFileV2Options {
            allow_embedded_signers: true,
            ..Default::default()
        });
        let signers = verify_options.expected_signers.get_or_insert_with(Vec::new);
        if let Some(existing) = signers
            .iter_mut()
            .find(|entry| entry.signer_id == expected_v2.signer_id)
        {
            *existing = expected_v2;
        } else {
            signers.push(expected_v2);
        }
        let verified = self.verify_file_v2_with_context(file, Some(&verify_options), context)?;
        Ok(VersionedFileVerifyResult::V2(Box::new(verified)))
    }

    /// Sign content with the current V2 protocol. The caller may select a
    /// registered signature-algorithm subset; when omitted, Ed25519 +
    /// ML-DSA-87 is used.
    pub fn sign_v2(
        &mut self,
        content: &[u8],
        options: Option<&SignOptionsV2>,
        ctx: &OpContext,
    ) -> Result<SignV2Result> {
        let algorithms = selected_algorithms(options.and_then(|value| value.algorithms.as_deref()));
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            false,
            &required_keys,
            |key| Ok(SignatureCore::sign(content, key, options)?),
        );
        let (record, signing_ctx) = self.report("signV2", signed)?;
        let signature = record.to_json();
        let result = SignV2Result {
            signature: signature.clone(),
            protocol_version: 2,
            signer_id: signature.signer_id.clone(),
            content_hash: signature.content_hash.clone(),
            timestamp: signature.timestamp.clone(),
            content_type: signature.content_type.clone(),
        };

        record_v2_sign_history(
            self,
            &result.signature,
            &signing_ctx.fingerprint,
            ctx,
            1,
            false,
            None,
        )?;

        self.emit(SigOnlyEvent::Sign(Box::new(SignEventPayload::from(
            &result,
        ))));
        Ok(result)
    }

    /// Verify a V2 record with an independently trusted, algorithm-tagged signer.
    /// Records history and emits the version-neutral verify event.
    pub fn verify_v2(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> Result<VerificationResultV2> {
        self.verify_v2_with_context(
            content,
            signature,
            expected_signer,
            now,
            &OpContext::default(),
        )
    }

    /// Verify V2 content and select the history source/account context explicitly.
    pub fn verify_v2_with_context(
        &mut self,
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
        ctx: &OpContext,
    ) -> Result<VerificationResultV2> {
        let verified = signature
            .verify(content, expected_signer, now)
            .map_err(SignatureClientError::from);
        let result = self.report("verifyV2", verified)?;
        let record = signature.to_json();
        let hash = result
            .content_hash
            .as_ref()
            .unwrap_or(&record.content_hash)
            .clone();
        let reference = format!("{}:{}", hash.alg, hash.hash);
        let mut note = OpNote::new(&reference, HistoryType::Verify, ctx.source);
        note.status = if result.valid {
            HistoryStatus::Success
        } else {
            HistoryStatus::Failed
        };
        note.valid = Some(result.valid);
        note.signer_count = Some(1);
        note.tsa = record.tsa.is_some();
        note.digest_algorithm = Some(hash.alg.clone());
        note.digest_entry = Some(hash.clone());
        let fingerprint = self.active_fingerprint();
        self.note_history(fingerprint.as_deref(), note, &hash.hash, None);

        let event = serde_json::json!({
            "valid": result.valid,
            "signerId": result.signer_id.as_deref().unwrap_or(&record.signer_id),
            "contentHash": &hash.hash,
            "contentHashAlgorithm": &hash.alg,
            "contentHashEntry": &hash,
            "algorithms": &result.algorithms,
            "timestamp": &result.timestamp,
            "contentType": &result.content_type,
            "reason": &result.reason,
            "keySource": "caller",
            "protocolVersion": 2,
        });
        self.emit(SigOnlyEvent::Verify(VerifyEventPayload::V2(event)));
        Ok(result)
    }

    /// Parse a JSON value by its declared protocol version.
    ///
    /// Schema validation and V1/V2 dispatch are performed by the core crate.
    /// A malformed V2 record is never retried as V1.
    pub fn parse_versioned_signature(&self, value: &Value) -> Result<MajikSignatureRecordInput> {
        Ok(SignatureCore::from_json_value(value)?)
    }

    /// Deserialize the canonical Base64 JSON representation of a V1 or V2 record.
    ///
    /// This delegates size checks, canonical Base64 validation, UTF-8 validation,
    /// schema dispatch, and structural validation to the core crate.
    pub fn deserialize_versioned_signature(
        &self,
        serialized: &str,
    ) -> Result<MajikSignatureRecordInput> {
        let serialized = serialized.trim();
        if serialized.is_empty() {
            return Err(SignatureClientError::Invalid(
                "Serialized signature must not be empty.".into(),
            ));
        }
        Ok(SignatureCore::deserialize(serialized)?)
    }

    /// Parse either a raw JSON string or canonical Base64 serialized record.
    ///
    /// Raw JSON is selected only by its JSON object/array opening delimiter.
    /// All other non-empty strings are treated as the core's Base64 transport
    /// representation. Neither path falls back to the other after a parse error.
    pub fn parse_versioned_signature_str(
        &self,
        input: &str,
    ) -> Result<MajikSignatureRecordInput> {
        let input = input.trim();
        if input.is_empty() {
            return Err(SignatureClientError::Invalid(
                "Signature input must not be empty.".into(),
            ));
        }
        if input.starts_with('{') || input.starts_with('[') {
            return Ok(SignatureCore::from_json_str(input)?);
        }
        self.deserialize_versioned_signature(input)
    }

    /// Parse a CBOR-encoded V1 or V2 signature record.
    ///
    /// The core decodes the CBOR value once, dispatches from its declared
    /// schema version, and rejects malformed or unsupported versions without
    /// retrying the payload through another protocol parser.
    pub fn parse_versioned_signature_cbor(
        &self,
        input: &[u8],
    ) -> Result<MajikSignatureRecordInput> {
        Ok(SignatureCore::from_cbor(input)?)
    }

    /// Return the protocol version declared by an already parsed record.
    pub fn get_signature_protocol_version(
        &self,
        signature: &MajikSignatureRecordInput,
    ) -> u8 {
        SignatureCore::get_protocol_version(signature)
    }

    /// Verify a parsed V1 or V2 record against the matching trust-input type.
    /// The core rejects mismatched V1/V2 trust models.
    pub fn verify_versioned_signature(
        &self,
        content: &[u8],
        signature: &MajikSignatureRecordInput,
        expected_signer: &majik_signature::ExpectedSignerInput,
        now: Option<Timestamp>,
    ) -> Result<VerificationOutput> {
        Ok(SignatureCore::verify(
            content,
            signature,
            expected_signer,
            now,
        )?)
    }

    /// Verify the signed commitment of a V1 or V2 record without the original content.
    ///
    /// The expected signer must come from an independently trusted source.
    /// This verifies the signature over its canonical commitment; it does not
    /// prove that the original content bytes are available or intact.
    pub fn verify_versioned_commitment(
        &self,
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        now: Option<Timestamp>,
    ) -> Result<CommitmentVerificationOutput> {
        Ok(SignatureCore::verify_commitment(
            signature,
            expected_signer,
            now,
        )?)
    }

    /// Verify a version-matched digest commitment for a V1 or V2 record.
    ///
    /// V1 requires a Base64 SHA-256 digest and can additionally bind a
    /// SignRoom session-context hash. V2 requires an algorithm-tagged
    /// MajikHash. The caller must independently establish the digest and
    /// trusted signer keys. V2 results are marked commitment-only.
    pub fn verify_versioned_digest(
        &self,
        expected_digest: &SignatureDigestInput,
        signature: &MajikSignatureRecordInput,
        expected_signer: &ExpectedSignerInput,
        expected_session_context_hash: Option<&str>,
        now: Option<Timestamp>,
    ) -> Result<DigestVerificationOutput> {
        Ok(SignatureCore::verify_digest_versioned(
            expected_digest,
            signature,
            expected_signer,
            expected_session_context_hash,
            now,
        )?)
    }

    /// Sign a file and embed a V2 CBOR envelope. Format selection and optional
    /// signer/policy allowlists are handled by Majik Signature core.
    pub fn sign_file_v2(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
        ctx: &OpContext,
    ) -> Result<SignFileV2Result> {
        self.sign_file_v2_with_history_payload(file, options, true, ctx)
    }

    /// Sign an embedded V2 file and record its history metadata.
    ///
    /// Set `save_history_payload` to false to retain the digest/audit record
    /// without storing an encrypted copy of the signed file in the history log.
    pub fn sign_file_v2_with_history_payload(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
        save_history_payload: bool,
        ctx: &OpContext,
    ) -> Result<SignFileV2Result> {
        let algorithms = selected_algorithms(options.algorithms.as_deref());
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            true,
            &required_keys,
            |key| Ok(SignatureCore::sign_file(file, key, Some(options))?),
        );
        let (result, signing_ctx) = self.report("signFileV2", signed)?;
        let signature = result.signature.to_json();
        let envelope = if save_history_payload {
            signing_ctx.identity.map(|identity| LogEnvelope {
                data: result.blob.clone(),
                identity,
            })
        } else {
            None
        };
        record_v2_sign_history(
            self,
            &signature,
            &signing_ctx.fingerprint,
            ctx,
            result.envelope.signatures.len(),
            false,
            envelope,
        )?;
        Ok(result)
    }

    /// Create a detached V2 MJKSIG sidecar without mutating the source file.
    pub fn sign_file_detached_v2(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
        ctx: &OpContext,
    ) -> Result<SignFileDetachedV2Result> {
        self.sign_file_detached_v2_with_tsa(file, options, None, None, ctx)
    }

    /// Create detached V2 evidence and optionally attach a trusted V2 TSA token.
    ///
    /// The TSA-bearing signature replaces this signer's earlier record in the
    /// envelope, and the returned detached container and encrypted history payload
    /// both contain the updated envelope.
    pub fn sign_file_detached_v2_with_tsa(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
        tsa: Option<&MajikTimestampV2>,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
        ctx: &OpContext,
    ) -> Result<SignFileDetachedV2Result> {
        let algorithms = selected_algorithms(options.algorithms.as_deref());
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            true,
            &required_keys,
            |key| {
                let mut result = SignatureCore::sign_file_detached(file, key, Some(options))?;
                if let Some(timestamp) = tsa {
                    let signature = result
                        .signature
                        .with_tsa(timestamp.clone(), trusted_tsa_signer)?;
                    let envelope = MajikSignatureEnvelopeV2::from_json(result.envelope.clone())?
                        .with_signature(&signature)?;
                    result.mjksig = envelope.to_mjksig_bytes()?;
                    result.signature = signature;
                    result.envelope = envelope.to_json();
                }
                Ok(result)
            },
        );
        let (result, signing_ctx) = self.report("signFileDetachedV2", signed)?;
        let signature = result.signature.to_json();
        let history_envelope = signing_ctx.identity.map(|identity| LogEnvelope {
            data: result.mjksig.clone(),
            identity,
        });
        record_v2_sign_history(
            self,
            &signature,
            &signing_ctx.fingerprint,
            ctx,
            result.envelope.signatures.len(),
            true,
            history_envelope,
        )?;
        Ok(result)
    }

    /// Verify detached V2 evidence against independently trusted signers.
    pub fn verify_file_detached_v2(
        &mut self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> Result<FileVerificationV2> {
        self.verify_file_detached_v2_with_context(file, envelope, options, &OpContext::default())
    }

    /// Verify detached V2 evidence and record the aggregate verification outcome.
    pub fn verify_file_detached_v2_with_context(
        &mut self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
        ctx: &OpContext,
    ) -> Result<FileVerificationV2> {
        let verified = SignatureCore::verify_file_detached(file, envelope, options)
            .map_err(SignatureClientError::from);
        let result = self.report("verifyFileDetachedV2", verified)?;
        record_v2_file_verification_history(self, &result, ctx, true);
        Ok(result)
    }

    /// Verify an embedded V2 file. Supply trusted expected signers wherever
    /// identity must be independently established; enabling embedded signer
    /// keys only verifies against self-asserted keys.
    pub fn verify_file_v2(
        &mut self,
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
    ) -> Result<FileVerificationV2> {
        self.verify_file_v2_with_context(file, options, &OpContext::default())
    }

    /// Verify an embedded V2 file and record its algorithm-tagged verification history.
    pub fn verify_file_v2_with_context(
        &mut self,
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
        ctx: &OpContext,
    ) -> Result<FileVerificationV2> {
        let verified =
            SignatureCore::verify_file(file, options).map_err(SignatureClientError::from);
        let result = self.report("verifyFileV2", verified)?;
        record_v2_file_verification_history(self, &result, ctx, false);
        Ok(result)
    }

    /// Read a V2 envelope without verifying its signatures or establishing signer trust.
    pub fn get_v2_envelope(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<MultiSigEnvelopeV2JSON>> {
        Ok(
            SignatureCore::extract_envelope(file, mime_type, force_fallback)?
                .map(|(envelope, _, _)| envelope),
        )
    }

    /// Read V2 policy, algorithm, signer, revision and integrity metadata.
    pub fn get_v2_envelope_info(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<EnvelopeInfoV2>> {
        Ok(SignatureCore::get_envelope_info(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Read the algorithm-aware V2 signer allowlist.
    pub fn get_v2_allowlist(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<Vec<ExpectedSignerV2>>> {
        Ok(SignatureCore::get_allowlist(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Read signed and pending V2 signatory state while preserving key IDs.
    pub fn get_v2_signatories(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
        filter: Option<SignatoriesFilterV2>,
    ) -> Result<Option<SignatoriesResultV2>> {
        Ok(SignatureCore::get_signatories(
            file,
            mime_type,
            force_fallback,
            filter,
        )?)
    }

    /// Read the complete V2 signer view, including signers of open envelopes,
    /// while preserving each participant's registered key IDs.
    pub fn get_v2_all_signatories(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<SignatoriesResultV2>> {
        Ok(SignatureCore::get_all_signatories(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Check whether the supplied V2 signer is permitted by the envelope policy.
    pub fn can_sign_v2(
        &self,
        file: &[u8],
        signer: &ExpectedSignerV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<CanSignResultV2> {
        Ok(SignatureCore::can_sign(
            file,
            signer,
            mime_type,
            force_fallback,
        )?)
    }

    /// Verify V2 envelope-seal integrity independently of signer verification.
    pub fn verify_seal_v2(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<IntegrityResultV2> {
        Ok(SignatureCore::verify_seal(file, mime_type, force_fallback)?)
    }

    /// Read V2 seal metadata, if a seal is present.
    pub fn get_seal_info_v2(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<SealInfoV2>> {
        Ok(SignatureCore::get_seal_info(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Check V2 seal presence without treating presence as cryptographic integrity.
    pub fn is_sealed_v2(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<bool> {
        Ok(SignatureCore::is_sealed(file, mime_type, force_fallback)?)
    }

    /// Read the V2 issuer record while preserving algorithm-indexed public keys.
    pub fn get_v2_issuer(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Option<majik_signature::protocol::v2::types::SignatoryInfoV2>> {
        Ok(SignatureCore::get_issuer(file, mime_type, force_fallback)?)
    }

    /// Check V2 envelope multisignature or allowlist policy state.
    pub fn is_v2_multi_sig(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<bool> {
        Ok(SignatureCore::is_multi_sig(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Detect whether the file contains a V2 signature envelope.
    pub fn has_v2_signature(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<bool> {
        Ok(SignatureCore::has_signature(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Detect a V2-signed file. This checks presence, not trust or validity.
    pub fn is_v2_signed(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<bool> {
        Ok(SignatureCore::is_signed(file, mime_type, force_fallback)?)
    }

    /// Verify the embedded V2 file-revision chain.
    pub fn verify_v2_file_chain(
        &self,
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::FileChainVerificationV2> {
        Ok(SignatureCore::verify_file_chain(file, options)?)
    }

    /// Verify a detached V2 file-revision chain.
    pub fn verify_v2_detached_chain(
        &self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::FileChainVerificationV2> {
        Ok(SignatureCore::verify_detached_chain(
            file, envelope, options,
        )?)
    }

    /// Verify an archive of prior file revisions against an embedded V2 chain.
    pub fn verify_v2_file_revisions(
        &self,
        final_file: &[u8],
        revisions: &[&[u8]],
        options: Option<&majik_signature::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::RevisionSetVerificationV2> {
        Ok(SignatureCore::verify_file_revisions(
            final_file, revisions, options,
        )?)
    }

    /// Verify an archive of prior file revisions against detached V2 evidence.
    pub fn verify_v2_detached_revisions(
        &self,
        final_file: &[u8],
        revisions: &[&[u8]],
        envelope: &EnvelopeInputV2,
        options: Option<&majik_signature::protocol::v2::embed::VerifyFileRevisionsV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::RevisionSetVerificationV2> {
        Ok(SignatureCore::verify_detached_revisions(
            final_file, revisions, envelope, options,
        )?)
    }

    /// Verify chronological signing order for an embedded V2 file.
    pub fn verify_v2_file_order(
        &self,
        file: &[u8],
        expected_order: &[ExpectedSignerV2],
        options: Option<&majik_signature::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::SignatureOrderResultV2> {
        Ok(SignatureCore::verify_file_order(
            file,
            expected_order,
            options,
        )?)
    }

    /// Verify chronological signing order for detached V2 evidence.
    pub fn verify_v2_detached_order(
        &self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        expected_order: &[ExpectedSignerV2],
        options: Option<&majik_signature::protocol::v2::embed::VerifyFileOrderV2Options>,
    ) -> Result<majik_signature::protocol::v2::types::SignatureOrderResultV2> {
        Ok(SignatureCore::verify_detached_order(
            file,
            envelope,
            expected_order,
            options,
        )?)
    }

    /// Seal an existing V2 envelope. The caller supplies the sealer identifier;
    /// sealing records envelope integrity and does not create a signer record.
    pub fn seal_v2_file(
        &self,
        file: &[u8],
        sealed_by: &str,
        timestamp: Option<&str>,
        mime_type: Option<&str>,
        force_fallback: bool,
        hash_algorithm: Option<majik_signature::HashAlgorithmId>,
    ) -> Result<SealV2Result> {
        let (blob, envelope, handler, mime_type) = SignatureCore::seal_file(
            file,
            sealed_by,
            timestamp,
            mime_type,
            force_fallback,
            hash_algorithm,
        )?;
        Ok(SealV2Result {
            blob,
            envelope,
            handler,
            mime_type,
        })
    }

    /// Check whether a V2 envelope may be externally anchored.
    pub fn can_anchor_v2_file(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<CanSignResultV2> {
        Ok(SignatureCore::can_anchor(file, mime_type, force_fallback)?)
    }

    /// Register a previously confirmed external chain anchor in a V2 envelope.
    pub fn register_v2_chain_anchor(
        &self,
        file: &[u8],
        anchor: majik_signature::ChainAnchorV2,
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<(Vec<u8>, String, String)> {
        Ok(SignatureCore::register_chain_anchor(
            file,
            anchor,
            mime_type,
            force_fallback,
        )?)
    }

    /// Read external chain-anchor metadata from a V2 envelope.
    pub fn get_v2_chain_anchors(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Vec<majik_signature::ChainAnchorV2>> {
        Ok(SignatureCore::get_chain_anchors(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Extract typed V2 signature records from a signed file.
    pub fn extract_v2_signatures(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Vec<MajikSignatureRecordV2>> {
        Ok(SignatureCore::extract_from(
            file,
            mime_type,
            force_fallback,
        )?)
    }

    /// Strip V2 signature metadata from a file while preserving its payload.
    pub fn strip_v2_signature(
        &self,
        file: &[u8],
        mime_type: Option<&str>,
        force_fallback: bool,
    ) -> Result<Vec<u8>> {
        Ok(SignatureCore::strip_from(file, mime_type, force_fallback)?)
    }

    /// Build the canonical on-chain memo for a V2 seal commitment.
    pub fn build_v2_chain_anchor_memo(
        &self,
        seal_hash: &majik_signature::MajikHashJSON,
    ) -> Result<String> {
        Ok(SignatureCore::build_chain_anchor_memo(seal_hash)?)
    }

    /// List registered file-format handlers available to the V2 embed layer.
    pub fn v2_file_handlers(&self) -> Vec<String> {
        SignatureCore::list_handlers()
    }

    /// Sign several independent files under one account unlock.
    ///
    /// This mirrors the TypeScript client's client-level fan-out; it is
    /// intentionally distinct from sign_batch_detached_v2, which produces
    /// a core-native MJKSMAP or separate sidecars. A failure for one file is
    /// returned on that item and does not prevent later files from being tried.
    pub fn batch_sign_files_v2(
        &mut self,
        files: &[BatchSignFileInputV2],
        ctx: &OpContext,
    ) -> Result<Vec<BatchSignFileOutputV2>> {
        if files.len() > MAX_CLIENT_FILE_BATCH {
            return Err(SignatureClientError::Invalid(format!(
                "Batch signing accepts at most {MAX_CLIENT_FILE_BATCH} files."
            )));
        }
        if files.is_empty() {
            return Ok(Vec::new());
        }

        // Unlock once for the union of all selected signature-key families.
        let mut required_keys = Vec::new();
        for entry in files {
            let algorithms = selected_algorithms(entry.options.algorithms.as_deref());
            for key_id in required_key_ids(&algorithms)? {
                if !required_keys.contains(&key_id) {
                    required_keys.push(key_id);
                }
            }
        }

        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            true,
            &required_keys,
            |key| {
                let mut outcomes = Vec::with_capacity(files.len());
                for entry in files {
                    let outcome = SignatureCore::sign_file(&entry.file, key, Some(&entry.options))
                        .and_then(|result| {
                            let serialized = result.signature.serialize()?;
                            Ok((result, serialized))
                        })
                        .map_err(|error| error.to_string());
                    outcomes.push(outcome);
                }
                Ok(outcomes)
            },
        );
        let (outcomes, signing_ctx) = self.report("batchSignFilesV2", signed)?;
        let fingerprint = signing_ctx.fingerprint.clone();

        let mut results = Vec::with_capacity(outcomes.len());
        for (entry, outcome) in files.iter().zip(outcomes) {
            match outcome {
                Ok((signed, serialized)) => {
                    let signature = signed.signature.to_json();
                    let history_envelope = if entry.save_history == Some(false) {
                        None
                    } else {
                        signing_ctx.identity.as_ref().map(|identity| LogEnvelope {
                            data: signed.blob.clone(),
                            identity: identity.clone(),
                        })
                    };
                    record_v2_sign_history(
                        self,
                        &signature,
                        &fingerprint,
                        ctx,
                        signed.envelope.signatures.len(),
                        false,
                        history_envelope,
                    )?;
                    results.push(BatchSignFileOutputV2 {
                        blob: Some(signed.blob),
                        signature: Some(signed.signature),
                        serialized: Some(serialized),
                        handler: Some(signed.handler),
                        mime_type: Some(signed.mime_type),
                        error: None,
                    });
                }
                Err(error) => {
                    self.emit_error(
                        "batchSignFilesV2",
                        &SignatureClientError::Invalid(error.clone()),
                    );
                    results.push(BatchSignFileOutputV2 {
                        blob: None,
                        signature: None,
                        serialized: None,
                        handler: None,
                        mime_type: None,
                        error: Some(error),
                    });
                }
            }
        }
        Ok(results)
    }
    /// Verify multiple embedded V1/V2 files independently, preserving input order.
    ///
    /// A shared trust configuration is applied to each file; mime_type on an
    /// input overrides the shared MIME setting for that item. V2 results keep
    /// the complete per-signer, policy, revision-chain, seal, and key-source
    /// details. One failed file is returned as an item error and does not abort
    /// the remaining batch.
    ///
    /// The batch is capped at 10,000 entries. Each item still passes through
    /// the normal bounded file parser and version-dispatch path.
    pub fn batch_verify_files(
        &mut self,
        files: &[BatchVerifyFileInput],
        options: Option<&VersionedFileVerifyOptions<'_>>,
        context: &OpContext,
    ) -> Result<Vec<BatchVerifyFileOutput>> {
        if files.len() > MAX_CLIENT_FILE_BATCH {
            return Err(SignatureClientError::Invalid(format!(
                "Batch verification accepts at most {MAX_CLIENT_FILE_BATCH} files."
            )));
        }
        if files.is_empty() {
            return Ok(Vec::new());
        }

        let mut results = Vec::with_capacity(files.len());
        for input in files {
            match self.verify_file_versioned_with_mime_override(
                &input.file,
                options,
                input.mime_type.as_deref(),
                context,
            ) {
                Ok(verification) => {
                    let (handler, mime_type) = match &verification {
                        VersionedFileVerifyResult::V1(_) => {
                            let configured_mime = match options {
                                Some(VersionedFileVerifyOptions::V1(target)) => {
                                    target.mime_type.map(str::to_owned)
                                }
                                Some(VersionedFileVerifyOptions::V2(_)) | None => None,
                            };
                            (None, input.mime_type.clone().or(configured_mime))
                        }
                        VersionedFileVerifyResult::V2(result) => {
                            (Some(result.handler.clone()), Some(result.mime_type.clone()))
                        }
                    };
                    results.push(BatchVerifyFileOutput {
                        verification: Some(verification),
                        handler,
                        mime_type,
                        error: None,
                    });
                }
                Err(error) => {
                    let message = error.to_string();
                    self.emit_error(
                        "batchVerifyFiles",
                        &SignatureClientError::Invalid(message.clone()),
                    );
                    results.push(BatchVerifyFileOutput {
                        verification: None,
                        handler: None,
                        mime_type: input.mime_type.clone(),
                        error: Some(message),
                    });
                }
            }
        }
        Ok(results)
    }

    /// Sign an in-memory batch as one V2 MJKSMAP or separate MJKSIG sidecars.
    pub fn sign_batch_detached_v2(
        &mut self,
        files: &[majik_signature::BatchFileInputV2],
        options: Option<&majik_signature::BatchSignOptionsV2>,
        ctx: &OpContext,
    ) -> Result<majik_signature::BatchSignResultV2> {
        let algorithms = selected_algorithms(options.and_then(|value| value.algorithms.as_deref()));
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            false,
            &required_keys,
            |key| Ok(SignatureCore::sign_batch_detached(files, key, options)?),
        );
        self.report("signBatchDetachedV2", signed)
            .map(|(result, _)| result)
    }

    /// Sign pathless reader inputs into a V2 batch without materializing the sources.
    pub fn sign_batch_detached_v2_stream(
        &mut self,
        files: &mut [majik_signature::StreamingBatchFileInputV2<'_>],
        options: Option<&majik_signature::BatchSignOptionsV2>,
        streaming: &mut majik_signature::BatchStreamingOptionsV2<'_>,
        ctx: &OpContext,
    ) -> Result<majik_signature::BatchSignResultV2> {
        let algorithms = selected_algorithms(options.and_then(|value| value.algorithms.as_deref()));
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            false,
            &required_keys,
            |key| {
                Ok(SignatureCore::sign_batch_detached_stream(
                    files, key, options, streaming,
                )?)
            },
        );
        self.report("signBatchDetachedV2Stream", signed)
            .map(|(result, _)| result)
    }

    /// Verify buffered files against an algorithm-aware V2 MJKSMAP.
    pub fn verify_files_from_v2_mjksmap(
        &self,
        map: &majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &[majik_signature::BatchVerifyInputV2],
        options: Option<&majik_signature::BatchVerifyOptionsV2>,
    ) -> Result<Vec<majik_signature::FileVerifyResultV2>> {
        Ok(SignatureCore::verify_files_from_mjksmap(
            map, files, options,
        )?)
    }

    /// Verify reader inputs against a V2 MJKSMAP with bounded memory.
    pub fn verify_files_from_v2_mjksmap_stream(
        &self,
        map: &majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2,
        files: &mut [majik_signature::StreamingBatchVerifyInputV2<'_>],
        options: Option<&majik_signature::BatchStreamingVerifyOptionsV2>,
        streaming: &mut majik_signature::BatchStreamingOptionsV2<'_>,
    ) -> Result<Vec<majik_signature::FileVerifyResultV2>> {
        Ok(SignatureCore::verify_files_from_mjksmap_stream(
            map, files, options, streaming,
        )?)
    }

    /// Summarize V2 MJKSMAP verification outcomes.
    pub fn summarize_v2_batch_verification(
        &self,
        results: &[majik_signature::FileVerifyResultV2],
    ) -> majik_signature::BatchVerifySummaryV2 {
        SignatureCore::summarize_batch_verification(results)
    }

    /// Sign a detached V2 SignRoom file using the selected participant key profile.
    pub fn sign_session_file_v2(
        &mut self,
        file: &[u8],
        options: &majik_signature::protocol::v2::types::SessionFileSignOptionsV2,
        ctx: &OpContext,
    ) -> Result<majik_signature::SessionFileSignResultV2> {
        let algorithms = selected_algorithms(options.algorithms.as_deref());
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            true,
            &required_keys,
            |key| Ok(SignatureCore::sign_session_file(file, key, options)?),
        );
        let (result, signing_ctx) = self.report("signSessionFileV2", signed)?;
        let fingerprint = signing_ctx.fingerprint.clone();
        record_v2_sign_history(
            self,
            &result.signature,
            &fingerprint,
            ctx,
            result.envelope.signatures.len(),
            true,
            signing_ctx.identity.map(|identity| LogEnvelope {
                data: result.mjksig.clone(),
                identity,
            }),
        )?;
        let event_result = SignV2Result {
            signature: result.signature.clone(),
            protocol_version: 2,
            signer_id: result.signature.signer_id.clone(),
            content_hash: result.signature.content_hash.clone(),
            timestamp: result.signature.timestamp.clone(),
            content_type: result.signature.content_type.clone(),
        };
        self.emit(SigOnlyEvent::Sign(Box::new(SignEventPayload::from(
            &event_result,
        ))));
        Ok(result)
    }

    /// Verify detached V2 SignRoom evidence against trusted keys and authoritative contexts.
    /// History and the existing verify event are emitted after verification.
    pub fn verify_session_file_v2(
        &mut self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: &majik_signature::protocol::v2::types::SessionFileVerifyOptionsV2,
        ctx: &OpContext,
    ) -> Result<majik_signature::protocol::v2::types::SessionFileVerificationResultV2> {
        let result = SignatureCore::verify_session_file(file, envelope, options)?;
        if let Some(first) = result.results.first() {
            if let Some(hash) = first.content_hash.as_ref() {
                let reference = format!("{}:{}", hash.alg, hash.hash);
                let mut note = OpNote::new(&reference, HistoryType::Verify, ctx.source);
                note.status = if result.valid {
                    HistoryStatus::Success
                } else {
                    HistoryStatus::Failed
                };
                note.valid = Some(result.valid);
                note.detached = true;
                note.tsa = result.tsa_results.iter().any(|entry| entry.present);
                note.digest_algorithm = Some(hash.alg.clone());
                note.digest_entry = Some(hash.clone());
                let fingerprint = self.active_fingerprint();
                self.note_history(fingerprint.as_deref(), note, &hash.hash, None);
            }
        }

        let event = serde_json::json!({
            "valid": result.valid,
            "results": &result.results,
            "tsaResults": result.tsa_results.iter().map(|entry| {
                serde_json::json!({
                    "signerId": &entry.signer_id,
                    "present": entry.present,
                    "valid": entry.valid,
                    "trusted": entry.trusted,
                    "reason": &entry.reason,
                })
            }).collect::<Vec<_>>(),
            "policyIntegrity": &result.policy_integrity,
            "versionChainIntegrity": &result.version_chain_integrity,
            "sealIntegrity": &result.seal_integrity,
            "reason": &result.reason,
        });
        self.emit(SigOnlyEvent::Verify(VerifyEventPayload::V2(event)));
        Ok(result)
    }

    /// Issue a V2 timestamp token using a selected TSA signing-key profile.
    pub fn sign_tsa_v2(
        &mut self,
        request: &majik_signature::protocol::v2::types::MajikTsaRequestV2,
        tsa: majik_signature::protocol::v2::types::TsaIdentityV2,
        options: Option<&majik_signature::protocol::v2::types::SignTsaOptionsV2>,
        ctx: &OpContext,
    ) -> Result<majik_signature::protocol::v2::types::MajikTimestampV2> {
        let algorithms = selected_algorithms(options.and_then(|value| value.algorithms.as_deref()));
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            false,
            &required_keys,
            |key| {
                if tsa.signer_fingerprint != key.fingerprint() {
                    return Err(SignatureClientError::Invalid(
                        "TSA signerFingerprint must match the selected account.".into(),
                    ));
                }
                Ok(SignatureCore::sign_tsa(request, key, tsa, options)?)
            },
        );
        self.report("signTsaV2", signed).map(|(result, _)| result)
    }

    /// Verify a V2 TSA token, optionally against an independently trusted TSA signer.
    pub fn verify_tsa_v2(
        &self,
        signature: &MajikSignatureRecordV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
    ) -> Result<majik_signature::protocol::v2::types::TsaVerificationResultV2> {
        Ok(SignatureCore::verify_tsa(signature, trusted_tsa_signer)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_v2_profile_selects_only_ed25519_and_ml_dsa() {
        let algorithms = selected_algorithms(None);
        let expected = SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS
            .iter()
            .map(|algorithm| (*algorithm).to_string())
            .collect::<Vec<_>>();
        assert_eq!(algorithms, expected);

        let key_ids = required_key_ids(&algorithms).expect("default algorithms are registered");
        assert_eq!(key_ids, vec![KeyId::Ed25519, KeyId::MlDsa87]);
    }

    #[test]
    fn contact_signer_projection_defaults_to_all_registered_contact_signing_keys() {
        use crate::contacts::majik_contact::{MajikContactData, X25519RawKey};

        let mut contact = MajikContact::new(MajikContactData {
            id: "falcon-only-contact".into(),
            public_key: X25519RawKey::new(vec![0x11; 32]),
            fingerprint: "falcon-only-fingerprint".into(),
            ml_key: "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=".into(),
            meta: None,
            majikah_registered: None,
            ed_public_key_base64: None,
            ml_dsa_public_key_base64: None,
        })
        .expect("contact fixture should be valid");
        contact
            .set_public_key("pq:falcon-512", vec![0x22; 897])
            .expect("Falcon public key should be stored");

        let mut client = SignatureClient::in_memory();
        client
            .add_contact(contact)
            .expect("contact should be stored in the client");

        let expected = client
            .build_expected_signers_v2(&[SignerRefV2::Contact("falcon-only-contact")], None)
            .expect("contact projection should select its registered signature algorithm");
        assert_eq!(expected.len(), 1);
        assert_eq!(expected[0].keys.len(), 1);
        assert_eq!(expected[0].keys[0].id, "pq:falcon-512");
    }

    #[test]
    fn v2_profile_rejects_empty_or_unregistered_algorithms() {
        assert!(required_key_ids(&[]).is_err());
        assert!(required_key_ids(&["not-a-registered-algorithm".to_string()]).is_err());
        assert!(required_key_ids(&["pq:ml-kem-768".to_string()]).is_err());
    }

    #[test]
    fn empty_client_batch_returns_without_unlocking_an_account() {
        let mut client = SignatureClient::in_memory();
        let results = client
            .batch_sign_files(&[], &OpContext::default())
            .expect("an empty batch requires no account");
        assert!(results.is_empty());
    }

    #[test]
    fn unsuffixed_detached_batch_signing_defaults_to_v2() {
        use majik_key::MnemonicLanguage;
        use majik_signature::{BatchFileInputV2, BatchSignResultV2};

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("V2 detached batch signing"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let files = [BatchFileInputV2 {
            path: "evidence.txt".into(),
            blob: b"V2 detached batch signing".to_vec(),
            mime_type: Some("text/plain".into()),
        }];
        let result = client
            .sign_batch_detached(&files, None, &OpContext::default())
            .expect("unsuffixed detached batch signing should default to V2");
        match result {
            BatchSignResultV2::Map { map_blob, .. } => assert!(!map_blob.is_empty()),
            BatchSignResultV2::Separate { signatures, .. } => {
                assert_eq!(signatures.len(), 1);
                assert!(!signatures[0].blob.is_empty());
            }
        }
    }

    #[test]
    fn batch_file_verification_dispatches_versions_and_isolates_failures() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let context = OpContext::default();
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Batch verification"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let v2_options = VersionedFileSignOptions::V2(Box::new(VersionedFileSignOptionsV2 {
            options: SignFileV2Options {
                mime_type: Some("text/plain".into()),
                ..Default::default()
            },
            ..Default::default()
        }));
        let v2_file = client
            .sign_file_versioned(b"V2 batch verification", Some(&v2_options), &context)
            .expect("V2 file should be signed")
            .blob()
            .to_vec();

        let v1_options = VersionedFileSignOptions::V1(SignFileOptions {
            mime_type: Some("text/plain".into()),
            ..Default::default()
        });
        let v1_file = client
            .sign_file_versioned(b"V1 batch verification", Some(&v1_options), &context)
            .expect("V1 file should be signed")
            .blob()
            .to_vec();

        let inputs = vec![
            BatchVerifyFileInput {
                file: v2_file,
                mime_type: Some("text/plain".into()),
            },
            BatchVerifyFileInput {
                file: b"unsigned content".to_vec(),
                mime_type: Some("text/plain".into()),
            },
            BatchVerifyFileInput {
                file: v1_file,
                mime_type: Some("text/plain".into()),
            },
        ];
        let results = client
            .batch_verify_files(&inputs, None, &context)
            .expect("a valid batch should return per-file outcomes");

        assert_eq!(results.len(), 3);
        assert_eq!(
            results[0]
                .verification
                .as_ref()
                .expect("first item should verify")
                .protocol_version(),
            2
        );
        assert!(results[0]
            .verification
            .as_ref()
            .expect("first item should verify")
            .is_valid());
        assert!(
            results[1].error.is_some()
                || results[1]
                    .verification
                    .as_ref()
                    .is_some_and(|verification| !verification.is_valid())
        );
        assert_eq!(
            results[2]
                .verification
                .as_ref()
                .expect("third item should verify")
                .protocol_version(),
            1
        );
        assert!(results[2]
            .verification
            .as_ref()
            .expect("third item should verify")
            .is_valid());
    }

    #[test]
    fn versioned_content_api_defaults_to_v2_and_supports_explicit_v1() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let content = b"Versioned API dispatch integration test";
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Versioned API"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");
        let context = OpContext::default();

        let v2 = client
            .sign(content, None, &context)
            .expect("the unsuffixed signing API should default to V2");
        assert_eq!(v2.protocol_version, 2);
        assert!(matches!(&v2.signature, MajikSignatureRecordInput::V2(_)));
        assert!(v2.content_hash_algorithm.is_some());
        assert!(!v2
            .serialize()
            .expect("V2 record should serialize")
            .is_empty());
        let verified_v2 = client
            .verify_versioned(content, &v2.signature, None, None, &context)
            .expect("V2 record should dispatch to V2 verification");
        assert_eq!(verified_v2.protocol_version(), 2);
        assert!(verified_v2.is_valid());

        let v1 = client
            .sign(content, Some(&VersionedSignOptions::V1(None)), &context)
            .expect("explicit V1 selection should preserve legacy signing");
        assert_eq!(v1.protocol_version, 1);
        assert!(matches!(&v1.signature, MajikSignatureRecordInput::V1(_)));
        assert!(v1.content_hash_algorithm.is_none());
        assert!(!v1
            .serialize()
            .expect("V1 record should serialize")
            .is_empty());
        let verified_v1 = client
            .verify_versioned(content, &v1.signature, None, None, &context)
            .expect("V1 record should dispatch to V1 verification");
        assert_eq!(verified_v1.protocol_version(), 1);
        assert!(verified_v1.is_valid());

        // The older versioned entry point remains an equivalent dispatch alias.
        let aliased = client
            .sign_versioned(content, None, &context)
            .expect("versioned facade remains available");
        assert_eq!(aliased.protocol_version, 2);
        assert!(matches!(
            aliased.signature,
            MajikSignatureRecordInput::V2(_)
        ));

        let json = client
            .sign_to_json(content, None, &context)
            .expect("V2 JSON");
        assert_eq!(json["version"], 2);
        let serialized = client
            .sign_and_serialize(content, None, &context)
            .expect("V2 portable serialization");
        assert!(!serialized.is_empty());
        let detached = client
            .sign_and_detach(content, None, &context)
            .expect("V2 detached JSON");
        let detached_json: Value = serde_json::from_str(&detached).expect("detached JSON");
        assert_eq!(detached_json["version"], 2);
    }

    #[test]
    fn unsuffixed_file_signing_defaults_to_v2_and_allows_explicit_v1() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Default file signing"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");
        let context = OpContext::default();

        let v2 = client
            .sign_file(b"V2 default file signing", None, &context)
            .expect("unsuffixed file signing should default to V2");
        assert_eq!(v2.protocol_version(), 2);
        let verified_v2 = client
            .verify_file_versioned(v2.blob(), None, &context)
            .expect("V2 file should verify through version dispatch");
        assert_eq!(verified_v2.protocol_version(), 2);
        assert!(verified_v2.is_valid());

        let v1_options = VersionedFileSignOptions::V1(SignFileOptions {
            mime_type: Some("text/plain".into()),
            ..Default::default()
        });
        let v1 = client
            .sign_file(b"V1 explicit file signing", Some(&v1_options), &context)
            .expect("explicit V1 file signing should remain available");
        assert_eq!(v1.protocol_version(), 1);
    }

    #[test]
    fn v2_sign_and_verify_record_algorithm_tagged_history() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let content = b"V2 SignatureClient integration test";

        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("V2 integration"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let key = client
            .keys()
            .get_active_account_key()
            .expect("test account should be active");
        let expected = SignatureClient::expected_signer_v2_from_key(key, None)
            .expect("default V2 signer keys should be available");

        let signed = client
            .sign_v2(content, None, &OpContext::default())
            .expect("V2 signing should succeed");
        assert_eq!(signed.protocol_version, 2);
        assert_eq!(signed.signature.keys.len(), 2);
        assert_eq!(signed.signature.content_hash, signed.content_hash);

        let record = MajikSignatureRecordV2::from_json(signed.signature.clone())
            .expect("signed JSON should parse as a V2 record");
        let verified = client
            .verify_v2(content, &record, &expected, None)
            .expect("V2 verification should complete");
        assert!(verified.valid);

        let history = client.list_history_for_active_account();
        let sign = history
            .iter()
            .find(|entry| entry.history_type == HistoryType::Sign)
            .expect("successful V2 signing should be recorded");
        let verify = history
            .iter()
            .find(|entry| entry.history_type == HistoryType::Verify)
            .expect("V2 verification should be recorded");
        for entry in [sign, verify] {
            assert_eq!(
                entry.operation.digest_algorithm.as_deref(),
                Some(signed.content_hash.alg.as_str())
            );
            assert_eq!(
                entry.operation.digest_entry.as_ref(),
                Some(&signed.content_hash)
            );
            assert_eq!(entry.operation.digest, signed.content_hash.hash);
        }

        let file_content = b"V2 embedded file verification history test";
        let file_options = SignFileV2Options {
            mime_type: Some("text/plain".into()),
            ..Default::default()
        };
        let file_signed = client
            .sign_file_v2(file_content, &file_options, &OpContext::default())
            .expect("embedded V2 file signing should succeed");
        let verify_options = VerifyFileV2Options {
            expected_signers: Some(vec![expected.clone()]),
            ..Default::default()
        };
        let file_verified = client
            .verify_file_v2(&file_signed.blob, Some(&verify_options))
            .expect("embedded V2 file verification should complete");
        assert!(file_verified.valid);

        let file_hash = file_signed.signature.to_json().content_hash;
        let file_reference = format!("{}:{}", file_hash.alg, file_hash.hash);
        let history = client.list_history_for_active_account();
        for history_type in [HistoryType::Sign, HistoryType::Verify] {
            let entry = history
                .iter()
                .find(|entry| {
                    entry.reference_id == file_reference && entry.history_type == history_type
                })
                .expect("embedded V2 file operation should be recorded");
            assert_eq!(
                entry.operation.digest_algorithm.as_deref(),
                Some(file_hash.alg.as_str())
            );
            assert_eq!(entry.operation.digest_entry.as_ref(), Some(&file_hash));
            assert_eq!(entry.operation.digest, file_hash.hash);
        }

        let no_payload_content = b"V2 file history metadata only";
        let no_payload_signed = client
            .sign_file_v2_with_history_payload(
                no_payload_content,
                &file_options,
                false,
                &OpContext::default(),
            )
            .expect("V2 signing without a history payload should succeed");
        let no_payload_hash = no_payload_signed.signature.to_json().content_hash;
        let no_payload_reference = format!("{}:{}", no_payload_hash.alg, no_payload_hash.hash);
        let history = client.list_history_for_active_account();
        let metadata_only = history
            .iter()
            .find(|entry| {
                entry.reference_id == no_payload_reference
                    && entry.history_type == HistoryType::Sign
            })
            .expect("V2 file signing history metadata should still be recorded");
        assert!(metadata_only.data.is_none());
        assert!(metadata_only.file_json.is_none());
        assert_eq!(
            metadata_only.operation.digest_entry.as_ref(),
            Some(&no_payload_hash)
        );

        let detached_content = b"V2 detached file verification history test";
        let detached_signed = client
            .sign_file_detached_v2(detached_content, &file_options, &OpContext::default())
            .expect("detached V2 file signing should succeed");
        let detached_input = EnvelopeInputV2::Json(Box::new(detached_signed.envelope.clone()));
        let detached_verified = client
            .verify_file_detached_v2(
                &detached_signed.blob,
                &detached_input,
                Some(&verify_options),
            )
            .expect("detached V2 file verification should complete");
        assert!(detached_verified.valid);

        let detached_hash = detached_signed.signature.to_json().content_hash;
        let detached_reference = format!("{}:{}", detached_hash.alg, detached_hash.hash);
        let history = client.list_history_for_active_account();
        for history_type in [HistoryType::Sign, HistoryType::Verify] {
            let entry = history
                .iter()
                .find(|entry| {
                    entry.reference_id == detached_reference && entry.history_type == history_type
                })
                .expect("detached V2 file operation should be recorded");
            assert!(entry.operation.detached);
            assert_eq!(
                entry.operation.digest_algorithm.as_deref(),
                Some(detached_hash.alg.as_str())
            );
            assert_eq!(entry.operation.digest_entry.as_ref(), Some(&detached_hash));
            assert_eq!(entry.operation.digest, detached_hash.hash);
        }
    }

    #[test]
    fn versioned_file_verification_resolves_account_key_and_contact() {
        use crate::contacts::majik_contact::{MajikContactData, X25519RawKey};
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine as _;
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let context = OpContext::default();
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("V2 local verification"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");
        let file = b"V2 local signer verification";
        let signed_v2 = client
            .sign_file_versioned(file, None, &context)
            .expect("V2 file signing should succeed");

        let account_result = client
            .verify_file_versioned_for_account(signed_v2.blob(), None, None, &context)
            .expect("V2 account verification should succeed");
        assert_eq!(account_result.protocol_version(), 2);
        assert!(account_result.is_valid());

        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_file_versioned_with_key(signed_v2.blob(), key, None, &context)
                .expect("V2 caller-key verification should succeed");
            assert_eq!(key_result.protocol_version(), 2);
            assert!(key_result.is_valid());
        }

        let contact = {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            MajikContact::new(MajikContactData {
                id: "local-v2-contact".into(),
                public_key: X25519RawKey::new(
                    key.get_public_key(KeyId::X25519)
                        .expect("X25519 public key should exist"),
                ),
                fingerprint: key.fingerprint().to_string(),
                ml_key: STANDARD.encode(
                    key.get_public_key(KeyId::MlKem768)
                        .expect("ML-KEM public key should exist"),
                ),
                meta: None,
                majikah_registered: None,
                ed_public_key_base64: Some(
                    STANDARD.encode(
                        key.get_public_key(KeyId::Ed25519)
                            .expect("Ed25519 public key should exist"),
                    ),
                ),
                ml_dsa_public_key_base64: Some(
                    STANDARD.encode(
                        key.get_public_key(KeyId::MlDsa87)
                            .expect("ML-DSA public key should exist"),
                    ),
                ),
            })
            .expect("test contact should be valid")
        };
        client
            .add_contact(contact)
            .expect("test contact should be stored");

        let content = b"V2 local content signer verification";
        let signed_content_v2 = client
            .sign_versioned(content, None, &context)
            .expect("V2 content signing should succeed");
        let content_account_result = client
            .verify_versioned_for_account(
                content,
                &signed_content_v2.signature,
                None,
                None,
                &context,
            )
            .expect("V2 account content verification should succeed");
        assert_eq!(content_account_result.protocol_version(), 2);
        assert!(content_account_result.is_valid());
        let content_contact_result = client
            .verify_versioned_for_contact(
                content,
                &signed_content_v2.signature,
                "local-v2-contact",
                None,
                &context,
            )
            .expect("V2 contact content verification should succeed");
        assert_eq!(content_contact_result.protocol_version(), 2);
        assert!(content_contact_result.is_valid());
        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_versioned_with_key(
                    content,
                    &signed_content_v2.signature,
                    key,
                    None,
                    &context,
                )
                .expect("V2 caller-key content verification should succeed");
            assert_eq!(key_result.protocol_version(), 2);
            assert!(key_result.is_valid());
        }

        let signed_content_v1 = client
            .sign_versioned(content, Some(&VersionedSignOptions::V1(None)), &context)
            .expect("V1 content signing should succeed");
        let content_account_v1 = client
            .verify_versioned_for_account(
                content,
                &signed_content_v1.signature,
                None,
                None,
                &context,
            )
            .expect("V1 account content verification should succeed");
        assert_eq!(content_account_v1.protocol_version(), 1);
        assert!(content_account_v1.is_valid());
        let content_contact_v1 = client
            .verify_versioned_for_contact(
                content,
                &signed_content_v1.signature,
                "local-v2-contact",
                None,
                &context,
            )
            .expect("V1 contact content verification should succeed");
        assert_eq!(content_contact_v1.protocol_version(), 1);
        assert!(content_contact_v1.is_valid());
        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_versioned_with_key(
                    content,
                    &signed_content_v1.signature,
                    key,
                    None,
                    &context,
                )
                .expect("V1 caller-key content verification should succeed");
            assert_eq!(key_result.protocol_version(), 1);
            assert!(key_result.is_valid());
        }

        let contact_result = client
            .verify_file_versioned_for_contact(signed_v2.blob(), "local-v2-contact", None, &context)
            .expect("V2 contact verification should succeed");
        assert_eq!(contact_result.protocol_version(), 2);
        assert!(contact_result.is_valid());

        let detached_v2 = client
            .sign_file_detached_versioned(file, None, &context)
            .expect("V2 detached file signing should succeed");
        let detached_envelope = match &detached_v2 {
            VersionedDetachedFileSignResult::V2(result) => VersionedFileEnvelopeInput::V2(
                EnvelopeInputV2::Json(Box::new(result.envelope.clone())),
            ),
            VersionedDetachedFileSignResult::V1(_) => {
                unreachable!("default detached signing should select V2")
            }
        };
        let detached_account = client
            .verify_file_detached_versioned_for_account(
                detached_v2.blob(),
                &detached_envelope,
                None,
                None,
                &context,
            )
            .expect("V2 detached account verification should succeed");
        assert_eq!(detached_account.protocol_version(), 2);
        assert!(detached_account.is_valid());
        let detached_contact = client
            .verify_file_detached_versioned_for_contact(
                detached_v2.blob(),
                &detached_envelope,
                "local-v2-contact",
                None,
                &context,
            )
            .expect("V2 detached contact verification should succeed");
        assert_eq!(detached_contact.protocol_version(), 2);
        assert!(detached_contact.is_valid());
        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_file_detached_versioned_with_key(
                    detached_v2.blob(),
                    &detached_envelope,
                    key,
                    None,
                    &context,
                )
                .expect("V2 detached caller-key verification should succeed");
            assert_eq!(key_result.protocol_version(), 2);
            assert!(key_result.is_valid());
        }

        let detached_v1_options = VersionedDetachedFileSignOptions::V1(Box::default());
        let detached_v1 = client
            .sign_file_detached_versioned(file, Some(&detached_v1_options), &context)
            .expect("explicit V1 detached signing should succeed");
        let detached_v1_envelope = match &detached_v1 {
            VersionedDetachedFileSignResult::V1(result) => {
                VersionedFileEnvelopeInput::V1(EnvelopeInput::Envelope(result.envelope.clone()))
            }
            VersionedDetachedFileSignResult::V2(_) => {
                unreachable!("explicit V1 detached options must select V1")
            }
        };
        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_file_detached_versioned_with_key(
                    detached_v1.blob(),
                    &detached_v1_envelope,
                    key,
                    None,
                    &context,
                )
                .expect("V1 detached caller-key verification should succeed");
            assert_eq!(key_result.protocol_version(), 1);
            assert!(key_result.is_valid());
        }
        let detached_v1_account = client
            .verify_file_detached_versioned_for_account(
                detached_v1.blob(),
                &detached_v1_envelope,
                None,
                None,
                &context,
            )
            .expect("V1 detached account verification should succeed");
        assert_eq!(detached_v1_account.protocol_version(), 1);
        assert!(detached_v1_account.is_valid());
        let detached_v1_contact = client
            .verify_file_detached_versioned_for_contact(
                detached_v1.blob(),
                &detached_v1_envelope,
                "local-v2-contact",
                None,
                &context,
            )
            .expect("V1 detached contact verification should succeed");
        assert_eq!(detached_v1_contact.protocol_version(), 1);
        assert!(detached_v1_contact.is_valid());

        let v1_options = VersionedFileSignOptions::V1(SignFileOptions {
            mime_type: Some("text/plain".into()),
            ..Default::default()
        });
        let signed_v1 = client
            .sign_file_versioned(file, Some(&v1_options), &context)
            .expect("legacy V1 file signing should succeed");
        {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("test account should be active");
            let mut external_verifier = SignatureClient::in_memory();
            let key_result = external_verifier
                .verify_file_versioned_with_key(signed_v1.blob(), key, None, &context)
                .expect("V1 caller-key file verification should succeed");
            assert_eq!(key_result.protocol_version(), 1);
            assert!(key_result.is_valid());
        }
        let account_v1 = client
            .verify_file_versioned_for_account(signed_v1.blob(), None, None, &context)
            .expect("V1 account verification should succeed");
        assert_eq!(account_v1.protocol_version(), 1);
        assert!(account_v1.is_valid());
        let contact_v1 = client
            .verify_file_versioned_for_contact(signed_v1.blob(), "local-v2-contact", None, &context)
            .expect("V1 contact verification should succeed");
        assert_eq!(contact_v1.protocol_version(), 1);
        assert!(contact_v1.is_valid());
    }

    #[test]
    fn versioned_file_facade_defaults_to_v2_and_dispatches_explicit_v1() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let file = b"Versioned file facade integration test";
        let context = OpContext::default();
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Versioned file facade"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let signed_v2 = client
            .sign_file_versioned(file, None, &context)
            .expect("omitted file protocol should default to V2");
        assert_eq!(signed_v2.protocol_version(), 2);
        let verified_v2 = client
            .verify_file_versioned(signed_v2.blob(), None, &context)
            .expect("embedded V2 file should be detected");
        assert_eq!(verified_v2.protocol_version(), 2);
        assert!(verified_v2.is_valid());
        let metadata_only_options =
            VersionedFileSignOptions::V2(Box::new(VersionedFileSignOptionsV2 {
                options: SignFileV2Options::default(),
                save_history_payload: Some(false),
            }));
        let metadata_only_signed = client
            .sign_file_versioned(file, Some(&metadata_only_options), &context)
            .expect("versioned V2 signing should support metadata-only history");
        let metadata_only_hash = match &metadata_only_signed {
            VersionedFileSignResult::V2(result) => result.signature.to_json().content_hash,
            VersionedFileSignResult::V1(_) => unreachable!("V2 options must select V2"),
        };
        let metadata_only_reference =
            format!("{}:{}", metadata_only_hash.alg, metadata_only_hash.hash);
        let metadata_only_entry = client
            .list_history_for_active_account()
            .into_iter()
            .rev()
            .find(|entry| {
                entry.reference_id == metadata_only_reference
                    && entry.history_type == HistoryType::Sign
            })
            .expect("metadata-only V2 file history entry should exist");
        assert!(metadata_only_entry.data.is_none());
        assert!(metadata_only_entry.file_json.is_none());
        assert_eq!(
            metadata_only_entry.operation.digest_entry.as_ref(),
            Some(&metadata_only_hash)
        );

        let v1_options = VersionedFileSignOptions::V1(SignFileOptions {
            mime_type: Some("text/plain".into()),
            ..Default::default()
        });
        let signed_v1 = client
            .sign_file_versioned(file, Some(&v1_options), &context)
            .expect("explicit file V1 override should use the legacy signer");
        assert_eq!(signed_v1.protocol_version(), 1);
        let verified_v1 = client
            .verify_file_versioned(signed_v1.blob(), None, &context)
            .expect("embedded V1 file should be detected");
        assert_eq!(verified_v1.protocol_version(), 1);
        assert!(verified_v1.is_valid());

        let detached_v2 = client
            .sign_file_detached_versioned(file, None, &context)
            .expect("detached signing should default to V2");
        assert_eq!(detached_v2.protocol_version(), 2);
        let detached_v2_envelope = match &detached_v2 {
            VersionedDetachedFileSignResult::V2(result) => VersionedFileEnvelopeInput::V2(
                EnvelopeInputV2::Json(Box::new(result.envelope.clone())),
            ),
            VersionedDetachedFileSignResult::V1(_) => unreachable!("V2 default is asserted above"),
        };
        let verified_detached_v2 = client
            .verify_file_detached_versioned(
                detached_v2.blob(),
                &detached_v2_envelope,
                None,
                &context,
            )
            .expect("V2 detached envelope should select V2 verification");
        assert_eq!(verified_detached_v2.protocol_version(), 2);
        assert!(verified_detached_v2.is_valid());

        let detached_v1_options = VersionedDetachedFileSignOptions::V1(Box::default());
        let detached_v1 = client
            .sign_file_detached_versioned(file, Some(&detached_v1_options), &context)
            .expect("explicit detached V1 override should use the legacy signer");
        assert_eq!(detached_v1.protocol_version(), 1);
        let detached_v1_envelope = match &detached_v1 {
            VersionedDetachedFileSignResult::V1(result) => {
                VersionedFileEnvelopeInput::V1(EnvelopeInput::Envelope(result.envelope.clone()))
            }
            VersionedDetachedFileSignResult::V2(_) => {
                unreachable!("explicit V1 override is asserted above")
            }
        };
        let verified_detached_v1 = client
            .verify_file_detached_versioned(
                detached_v1.blob(),
                &detached_v1_envelope,
                None,
                &context,
            )
            .expect("V1 detached envelope should select V1 verification");
        assert_eq!(verified_detached_v1.protocol_version(), 1);
        assert!(verified_detached_v1.is_valid());
    }
    #[test]
    fn versioned_detached_v2_file_can_attach_and_verify_trusted_tsa() {
        use majik_key::MnemonicLanguage;
        use majik_signature::protocol::v2::types::TsaIdentityV2;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let file = b"Versioned detached V2 TSA integration test";
        let context = OpContext::default();
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Versioned file TSA"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let tsa_signer = {
            let key = client
                .keys()
                .get_active_account_key()
                .expect("active TSA account key should exist");
            SignatureClient::expected_signer_v2_from_key(key, None)
                .expect("TSA signer should expose its V2 signing keys")
        };
        let seed_signature = client
            .sign_file_detached_v2(file, &SignFileV2Options::default(), &context)
            .expect("seed detached V2 signature should succeed");
        let tsa_request = seed_signature
            .signature
            .build_tsa_request_payload(None, None)
            .expect("V2 content-scoped TSA request should be constructed");
        let tsa_token = client
            .sign_tsa_v2(
                &tsa_request,
                TsaIdentityV2 {
                    id: "majik-test-tsa".into(),
                    signer_fingerprint: tsa_signer.signer_id.clone(),
                },
                None,
                &context,
            )
            .expect("V2 TSA token should be issued");

        let options =
            VersionedDetachedFileSignOptions::V2(Box::new(VersionedDetachedFileSignOptionsV2 {
                options: SignFileV2Options::default(),
                tsa: Some(tsa_token),
                trusted_tsa_signer: Some(tsa_signer.clone()),
            }));
        let signed = client
            .sign_file_detached_versioned(file, Some(&options), &context)
            .expect("versioned V2 detached signing with TSA should succeed");
        let result = match signed {
            VersionedDetachedFileSignResult::V2(result) => result,
            VersionedDetachedFileSignResult::V1(_) => {
                panic!("V2 options must not dispatch to the V1 signer")
            }
        };

        assert!(result.signature.has_tsa());
        assert!(result
            .envelope
            .signatures
            .iter()
            .any(|entry| entry.signer_id == result.signature.signer_id() && entry.tsa.is_some()));
        let tsa_verification = client
            .verify_tsa_v2(&result.signature, Some(&tsa_signer))
            .expect("attached TSA token should be verifiable");
        assert!(tsa_verification.valid);
        assert!(tsa_verification.trusted);

        let content_hash = result.signature.to_json().content_hash;
        let history_reference = format!("{}:{}", content_hash.alg, content_hash.hash);
        let history = client.list_history_for_active_account();
        let history_entry = history
            .iter()
            .rev()
            .find(|entry| {
                entry.reference_id == history_reference
                    && entry.history_type == HistoryType::Sign
                    && entry.operation.detached
            })
            .expect("detached TSA signing should be recorded in history");
        assert!(history_entry.operation.detached);
        assert!(history_entry.operation.tsa);
    }
    #[test]
    fn client_batch_file_history_retains_metadata_when_payload_is_suppressed() {
        use majik_key::MnemonicLanguage;

        const MNEMONIC: &str =
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
        const PASSPHRASE: &str = "correct horse battery staple";
        let mut client = SignatureClient::in_memory();
        client
            .keys_mut()
            .create_account(
                MNEMONIC,
                PASSPHRASE,
                Some("Batch history metadata"),
                None,
                MnemonicLanguage::En,
            )
            .expect("test account should be created");

        let files = [BatchSignFileInputV2 {
            file: b"Client batch history metadata test".to_vec(),
            options: SignFileV2Options::default(),
            save_history: Some(false),
        }];
        let outputs = client
            .batch_sign_files(&files, &OpContext::default())
            .expect("client batch signing should succeed");
        assert_eq!(outputs.len(), 1);
        let signature = outputs[0]
            .signature
            .as_ref()
            .expect("successful batch item should return a signature");
        let hash = signature.to_json().content_hash;
        let reference = format!("{}:{}", hash.alg, hash.hash);
        let history = client.list_history_for_active_account();
        let entry = history
            .iter()
            .rev()
            .find(|entry| {
                entry.reference_id == reference && entry.history_type == HistoryType::Sign
            })
            .expect("batch sign audit metadata should be retained");
        assert!(entry.data.is_none());
        assert!(entry.file_json.is_none());
        assert_eq!(entry.operation.digest_entry.as_ref(), Some(&hash));
    }
}
