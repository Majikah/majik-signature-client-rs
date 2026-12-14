//! Version-aware IPC operations for current V2 signing and V1 compatibility.
//!
//! This module is transport-agnostic. Tauri command wrappers should expose
//! these as additive commands and leave the established V1 DTOs unchanged.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use jiff::Timestamp;
use majik_signature::core::hash::HashAlgorithmId;
use majik_signature::protocol::v2::types::FileVersionV2Input;
use majik_signature::{
    EnvelopeInput, EnvelopeInputV2, EnvelopePolicyOptionsV2, ExpectedSignerInput, ExpectedSignerV2,
    MajikSignature as ProtocolSignature, MajikSignatureRecordInput, SignFileV2Options,
    VerifyFileV2Options,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::client::SignatureClient;
use crate::error::{Result, SignatureClientError};
use crate::files::{SignDetachedFileOptions, SignFileOptions};
use crate::ipc::dto::{
    resolve_signers, CtxDto, ResolvedTarget, SignDetachedOptionsDto, SignFileOptionsDto,
    SignTextOptionsDto, VerifyTargetDto,
};
use crate::ipc::input::{deliver, BytesOutput, FileInput, IntoMjksig, OutputTarget};
use crate::ipc::ops::MAX_IPC_BATCH_BYTES;
use crate::logs::HistorySource;
use crate::signing::OpContext;
use crate::{
    SignerRefV2, VersionedDetachedFileSignOptions, VersionedDetachedFileSignOptionsV2,
    VersionedFileEnvelopeInput, VersionedFileSignOptions, VersionedFileSignOptionsV2,
    VersionedFileVerifyOptions, VersionedSignOptions,
};

fn invalid(message: impl Into<String>) -> SignatureClientError {
    SignatureClientError::Invalid(message.into())
}

fn validate_protocol_version(version: u8) -> Result<u8> {
    match version {
        1 | 2 => Ok(version),
        other => Err(invalid(format!(
            "Unsupported signature protocol version {other}; expected 1 or 2"
        ))),
    }
}

/// Select a protocol. Signing defaults to V2; verification can leave the
/// version unset so embedded records are detected by the Rust orchestrator.
fn select_protocol(
    requested: Option<u8>,
    has_v1_options: bool,
    has_v2_options: bool,
    default_to_v2: bool,
) -> Result<Option<u8>> {
    if has_v1_options && has_v2_options {
        return Err(invalid(
            "A versioned IPC request cannot contain both V1 and V2 options",
        ));
    }

    let inferred = if has_v1_options {
        Some(1)
    } else if has_v2_options {
        Some(2)
    } else {
        None
    };
    let selected = requested.or(inferred);

    if let Some(version) = selected {
        validate_protocol_version(version)?;
        if has_v1_options && version != 1 {
            return Err(invalid("V1 options require protocolVersion: 1"));
        }
        if has_v2_options && version != 2 {
            return Err(invalid("V2 options require protocolVersion: 2"));
        }
        Ok(Some(version))
    } else if default_to_v2 {
        Ok(Some(2))
    } else {
        Ok(None)
    }
}

/// A trusted signer reference for V2 allowlists and verification requests.
/// Account and contact references are resolved locally; private keys never
/// appear in an IPC DTO or response.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged, rename_all_fields = "camelCase")]
pub enum VersionedSignerRefDto {
    /// Resolve a saved contact's V2 public-key set.
    Contact { contact_id: String },
    /// Resolve a local account's V2 public-key set.
    Account { account_id: String },
    /// An independently supplied, algorithm-tagged trusted signer.
    Expected(ExpectedSignerV2),
}

/// Algorithm-agile options for text signing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignTextV2OptionsDto {
    /// Selected registered signature algorithm IDs. Omission uses the default hybrid profile.
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,
    /// Namespaced hash algorithm ID, such as hash:sha-256.
    #[serde(default)]
    pub hash_algorithm: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
}

/// Protocol selection and options for version-aware text signing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignTextOptionsDto {
    /// 1 for legacy V1 or 2 for current V2. Defaults to V2.
    #[serde(default)]
    pub protocol_version: Option<u8>,
    /// Legacy V1 options. Use only with protocol version 1.
    #[serde(default)]
    pub v1: Option<SignTextOptionsDto>,
    /// Algorithm-agile V2 options. Use only with protocol version 2.
    #[serde(default)]
    pub v2: Option<VersionedSignTextV2OptionsDto>,
}

/// Version-aware text-signing request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignTextArgs {
    pub text: String,
    #[serde(default)]
    pub options: VersionedSignTextOptionsDto,
    #[serde(default)]
    pub ctx: CtxDto,
}

/// Result of version-aware text signing, preserving the exact record schema.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignTextDto {
    pub signature: Value,
    pub serialized: String,
    pub protocol_version: u8,
    pub signer_id: String,
    /// V1 legacy digest or V2 lowercase-hex digest.
    pub content_hash: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash_algorithm: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_hash_entry: Option<Value>,
    pub timestamp: String,
    pub content_type: Option<String>,
}

/// Trusted-key selection for version-aware text verification.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedVerifyTextTargetDto {
    /// Resolve the trusted keys from a local Majik Key account.
    #[serde(default)]
    pub account_id: Option<String>,
    /// Resolve the trusted keys from a saved contact.
    #[serde(default)]
    pub contact_id: Option<String>,
    /// Explicit algorithm-tagged V2 trusted key set.
    #[serde(default)]
    pub expected_signer_v2: Option<ExpectedSignerV2>,
    /// ISO timestamp to verify "as of".
    #[serde(default)]
    pub now: Option<String>,
}

/// Version-aware text-verification request. The signature is either the
/// Base64 serialization returned by text signing or a JSON string.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedVerifyTextArgs {
    pub text: String,
    pub signature: String,
    #[serde(default)]
    pub target: VersionedVerifyTextTargetDto,
    #[serde(default)]
    pub source: Option<HistorySource>,
}

/// Result of version-aware text verification.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedVerifyTextDto {
    pub protocol_version: u8,
    pub valid: bool,
    /// Protocol-specific V1 or V2 verification data.
    pub verification: Value,
}

fn parse_versioned_signature(value: &str) -> Result<MajikSignatureRecordInput> {
    const MAX_SIGNATURE_INPUT_BYTES: usize = 16 * 1024 * 1024;
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_SIGNATURE_INPUT_BYTES {
        return Err(invalid(
            "Signature input is empty or exceeds the 16 MiB IPC limit",
        ));
    }

    let json: Value = match BASE64.decode(trimmed) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|error| invalid(format!("Serialized signature is not valid JSON: {error}")))?,
        Err(_) => serde_json::from_str(trimmed)
            .map_err(|error| invalid(format!("Signature JSON is malformed: {error}")))?,
    };

    ProtocolSignature::from_json_value(&json)
        .map_err(|error| invalid(format!("Signature record is invalid: {error}")))
}

/// Verify text against a V1 or V2 record according to its declared schema.
///
/// Account and contact targets are resolved using the version-aware Rust
/// client. An explicitly supplied V2 signer is accepted as an independent
/// trust input; without a target, embedded record keys remain self-asserted.
pub fn verify_text_versioned(
    client: &mut SignatureClient,
    args: VersionedVerifyTextArgs,
) -> Result<VersionedVerifyTextDto> {
    if args.target.account_id.is_some() && args.target.contact_id.is_some() {
        return Err(invalid("Choose either accountId or contactId, not both"));
    }
    if (args.target.account_id.is_some() || args.target.contact_id.is_some())
        && args.target.expected_signer_v2.is_some()
    {
        return Err(invalid(
            "Choose a local account/contact or expectedSignerV2, not both",
        ));
    }

    let signature = parse_versioned_signature(&args.signature)?;
    let now = args
        .target
        .now
        .as_deref()
        .map(|value| {
            value
                .parse::<Timestamp>()
                .map_err(|_| invalid(format!("Invalid \"now\" timestamp: {value}")))
        })
        .transpose()?;
    let context = OpContext {
        account_id: None,
        source: args.source.unwrap_or(HistorySource::Gui),
    };

    let result = if let Some(account_id) = args.target.account_id.as_deref() {
        client.verify_versioned_for_account(
            args.text.as_bytes(),
            &signature,
            Some(account_id),
            now,
            &context,
        )?
    } else if let Some(contact_id) = args.target.contact_id.as_deref() {
        client.verify_versioned_for_contact(
            args.text.as_bytes(),
            &signature,
            contact_id,
            now,
            &context,
        )?
    } else {
        let expected = args.target.expected_signer_v2.map(ExpectedSignerInput::V2);
        client.verify_versioned(
            args.text.as_bytes(),
            &signature,
            expected.as_ref(),
            now,
            &context,
        )?
    };

    let protocol_version = result.protocol_version();
    let valid = result.is_valid();
    let verification = match result {
        crate::VersionedVerifyResult::V1(result) => serde_json::to_value(result)?,
        crate::VersionedVerifyResult::V2(result) => serde_json::to_value(result)?,
    };

    Ok(VersionedVerifyTextDto {
        protocol_version,
        valid,
        verification,
    })
}

/// V2 buffered file-signing options shared by embedded and detached operations.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedFileSigningV2OptionsDto {
    /// Selected registered signature algorithm IDs. Omission uses Ed25519 + ML-DSA-87.
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,
    /// Namespaced hash algorithm ID, such as hash:sha-256.
    #[serde(default)]
    pub hash_algorithm: Option<String>,
    #[serde(default)]
    pub content_type: Option<String>,
    #[serde(default)]
    pub timestamp: Option<String>,
    #[serde(default)]
    pub valid_until: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub force_fallback: bool,
    /// Existing V2 detached MJKSIG container to extend.
    #[serde(default)]
    pub existing_envelope: Option<FileInput>,
    /// Caller-provided revision metadata, validated against the input bytes.
    #[serde(default)]
    pub file_version: Option<FileVersionV2Input>,
    #[serde(default)]
    pub message: Option<String>,
    #[serde(default)]
    pub policy: Option<EnvelopePolicyOptionsV2>,
    #[serde(default)]
    pub expected_signers: Option<Vec<VersionedSignerRefDto>>,
    /// Whether an encrypted copy of the signed file is retained in history. Defaults to true.
    #[serde(default)]
    pub save_history_payload: Option<bool>,
}

/// Protocol selection and options for embedded file signing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedFileSignOptionsDto {
    #[serde(default)]
    pub protocol_version: Option<u8>,
    #[serde(default)]
    pub v1: Option<SignFileOptionsDto>,
    #[serde(default)]
    pub v2: Option<VersionedFileSigningV2OptionsDto>,
}

/// Protocol selection and options for detached file signing.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedDetachedFileSignOptionsDto {
    #[serde(default)]
    pub protocol_version: Option<u8>,
    #[serde(default)]
    pub v1: Option<SignDetachedOptionsDto>,
    #[serde(default)]
    pub v2: Option<VersionedFileSigningV2OptionsDto>,
}

/// Version-aware embedded file-signing request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignFileArgs {
    pub input: FileInput,
    #[serde(default)]
    pub output: Option<OutputTarget>,
    #[serde(default)]
    pub options: VersionedFileSignOptionsDto,
    #[serde(default)]
    pub ctx: CtxDto,
}

/// Version-aware detached file-signing request.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignDetachedFileArgs {
    pub input: FileInput,
    #[serde(default)]
    pub output: Option<OutputTarget>,
    #[serde(default)]
    pub stripped_output: Option<OutputTarget>,
    #[serde(default)]
    pub options: VersionedDetachedFileSignOptionsDto,
    #[serde(default)]
    pub ctx: CtxDto,
}

/// Result of version-aware embedded file signing.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedSignedFileDto {
    pub file: BytesOutput,
    /// Exact V1 or V2 signature JSON record.
    pub signature: Value,
    pub protocol_version: u8,
    pub handler: String,
    pub mime_type: String,
    /// Parsed V2 envelope metadata; absent for V1.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub envelope: Option<Value>,
}

/// Result of version-aware detached file signing.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedDetachedSignedFileDto {
    pub envelope: BytesOutput,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stripped: Option<BytesOutput>,
    /// Exact V1 or V2 signature JSON record.
    pub signature: Value,
    pub protocol_version: u8,
    pub handler: String,
    pub mime_type: String,
}

/// V2 verification and signer-trust options.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedVerifyFileV2OptionsDto {
    /// Signature algorithm IDs used when projecting account/contact signer keys.
    #[serde(default)]
    pub algorithms: Option<Vec<String>>,
    #[serde(default)]
    pub expected_signers: Option<Vec<VersionedSignerRefDto>>,
    /// Permit self-asserted envelope keys. Defaults to true for compatibility.
    #[serde(default)]
    pub allow_embedded_signers: Option<bool>,
    #[serde(default)]
    pub now: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub force_fallback: bool,
}

/// Protocol selection and trust settings for file verification.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedFileVerifyOptionsDto {
    /// Omit for automatic embedded V1/V2 detection.
    #[serde(default)]
    pub protocol_version: Option<u8>,
    #[serde(default)]
    pub v1: Option<VerifyTargetDto>,
    #[serde(default)]
    pub v2: Option<VersionedVerifyFileV2OptionsDto>,
}

/// Verify an embedded file or a detached V1/V2 MJKSIG envelope.
/// Detached verification requires an explicit protocol version.
#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedVerifyFileArgs {
    pub input: FileInput,
    #[serde(default)]
    pub envelope: Option<FileInput>,
    #[serde(default)]
    pub options: VersionedFileVerifyOptionsDto,
    #[serde(default)]
    pub source: Option<HistorySource>,
}

/// Version-aware embedded or detached file-verification result.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VersionedFileVerifyDto {
    pub protocol_version: u8,
    pub valid: bool,
    /// Complete version-specific result, including V2 per-signer/integrity details.
    pub verification: Value,
}

fn resolve_v2_signers(
    client: &SignatureClient,
    refs: Option<&[VersionedSignerRefDto]>,
    algorithms: Option<&[String]>,
) -> Result<Option<Vec<ExpectedSignerV2>>> {
    let Some(refs) = refs else {
        return Ok(None);
    };
    if refs.is_empty() {
        return Err(invalid("expectedSigners must contain at least one signer"));
    }

    let mut signer_refs = Vec::with_capacity(refs.len());
    for signer in refs {
        signer_refs.push(match signer {
            VersionedSignerRefDto::Contact { contact_id } => SignerRefV2::Contact(contact_id),
            VersionedSignerRefDto::Account { account_id } => {
                let key = client
                    .keys()
                    .key_manager()
                    .get(account_id)
                    .ok_or_else(|| invalid(format!("Account not found: {account_id}")))?;
                SignerRefV2::Key(key)
            }
            VersionedSignerRefDto::Expected(expected) => SignerRefV2::Expected(expected.clone()),
        });
    }

    Ok(Some(
        client.build_expected_signers_v2(&signer_refs, algorithms)?,
    ))
}

fn parse_hash_algorithm(value: Option<&str>) -> Result<Option<HashAlgorithmId>> {
    value
        .map(|value| HashAlgorithmId::parse(value).map_err(|error| invalid(error.to_string())))
        .transpose()
}

fn build_v2_file_sign_options(
    client: &SignatureClient,
    dto: &VersionedFileSigningV2OptionsDto,
    file_mime: Option<&str>,
) -> Result<SignFileV2Options> {
    let existing_envelope = dto
        .existing_envelope
        .as_ref()
        .map(|input| {
            input
                .load()
                .map(|loaded| EnvelopeInputV2::Mjksig(loaded.bytes))
        })
        .transpose()?;

    Ok(SignFileV2Options {
        algorithms: dto.algorithms.clone(),
        hash_algorithm: parse_hash_algorithm(dto.hash_algorithm.as_deref())?,
        content_type: dto.content_type.clone(),
        timestamp: dto.timestamp.clone(),
        valid_until: dto.valid_until.clone(),
        session_context_hash: None,
        existing_envelope,
        file_version: dto.file_version.clone(),
        message: dto.message.clone(),
        mime_type: dto
            .mime_type
            .clone()
            .or_else(|| file_mime.map(str::to_owned)),
        force_fallback: dto.force_fallback,
        policy: dto.policy.clone(),
        expected_signers: resolve_v2_signers(
            client,
            dto.expected_signers.as_deref(),
            dto.algorithms.as_deref(),
        )?,
    })
}

fn build_v1_file_sign_options(
    client: &SignatureClient,
    dto: &SignFileOptionsDto,
    file_mime: Option<&str>,
) -> Result<SignFileOptions> {
    let prior_signed_file = dto
        .prior_signed_file
        .as_ref()
        .map(|input| input.load().map(|loaded| loaded.bytes))
        .transpose()?;
    let expected_signers = dto
        .expected_signers
        .as_deref()
        .map(|refs| resolve_signers(client, refs))
        .transpose()?;

    Ok(SignFileOptions {
        content_type: dto.content_type.clone(),
        timestamp: dto.timestamp.clone(),
        mime_type: dto
            .mime_type
            .clone()
            .or_else(|| file_mime.map(str::to_owned)),
        expected_signers,
        valid_until: dto.valid_until.clone(),
        prior_signed_file,
        message: dto.message.clone(),
        save_history: dto.save_history,
    })
}

fn build_v1_detached_options(
    client: &SignatureClient,
    dto: &SignDetachedOptionsDto,
    file_mime: Option<&str>,
) -> Result<SignDetachedFileOptions> {
    let existing_envelope = dto
        .existing_envelope
        .as_ref()
        .map(|input| {
            input
                .load()
                .map(|loaded| EnvelopeInput::Bytes(loaded.bytes))
        })
        .transpose()?;
    let prior_file = dto
        .prior_file
        .as_ref()
        .map(|input| input.load().map(|loaded| loaded.bytes))
        .transpose()?;
    let expected_signers = dto
        .expected_signers
        .as_deref()
        .map(|refs| resolve_signers(client, refs))
        .transpose()?;

    Ok(SignDetachedFileOptions {
        content_type: dto.content_type.clone(),
        timestamp: dto.timestamp.clone(),
        mime_type: dto
            .mime_type
            .clone()
            .or_else(|| file_mime.map(str::to_owned)),
        expected_signers,
        valid_until: dto.valid_until.clone(),
        existing_envelope,
        prior_file,
        message: dto.message.clone(),
        tsa: dto.tsa.clone(),
        save_history: dto.save_history,
        session_context_hash: dto.session_context_hash.clone(),
    })
}

fn build_versioned_file_sign_options(
    client: &SignatureClient,
    dto: &VersionedFileSignOptionsDto,
    file_mime: Option<&str>,
) -> Result<VersionedFileSignOptions> {
    match select_protocol(
        dto.protocol_version,
        dto.v1.is_some(),
        dto.v2.is_some(),
        true,
    )? {
        Some(1) => {
            let legacy = dto.v1.clone().unwrap_or_default();
            Ok(VersionedFileSignOptions::V1(build_v1_file_sign_options(
                client, &legacy, file_mime,
            )?))
        }
        Some(2) => {
            let v2 = dto.v2.clone().unwrap_or_default();
            Ok(VersionedFileSignOptions::V2(Box::new(
                VersionedFileSignOptionsV2 {
                    options: build_v2_file_sign_options(client, &v2, file_mime)?,
                    save_history_payload: v2.save_history_payload,
                },
            )))
        }
        _ => unreachable!("signing protocol selection defaults to V2"),
    }
}

fn build_versioned_detached_sign_options(
    client: &SignatureClient,
    dto: &VersionedDetachedFileSignOptionsDto,
    file_mime: Option<&str>,
) -> Result<VersionedDetachedFileSignOptions> {
    match select_protocol(
        dto.protocol_version,
        dto.v1.is_some(),
        dto.v2.is_some(),
        true,
    )? {
        Some(1) => {
            let legacy = dto.v1.clone().unwrap_or_default();
            Ok(VersionedDetachedFileSignOptions::V1(Box::new(
                build_v1_detached_options(client, &legacy, file_mime)?,
            )))
        }
        Some(2) => {
            let v2 = dto.v2.clone().unwrap_or_default();
            Ok(VersionedDetachedFileSignOptions::V2(Box::new(
                VersionedDetachedFileSignOptionsV2 {
                    options: build_v2_file_sign_options(client, &v2, file_mime)?,
                    // Timestamp attachment needs an independently trusted TSA signer.
                    tsa: None,
                    trusted_tsa_signer: None,
                },
            )))
        }
        _ => unreachable!("signing protocol selection defaults to V2"),
    }
}

/// Sign text using V2 by default while retaining an explicit V1 override.
/// Existing ops::sign_text remains V1-only and keeps its established DTO.
pub fn sign_text_versioned(
    client: &mut SignatureClient,
    args: VersionedSignTextArgs,
) -> Result<VersionedSignTextDto> {
    let version = select_protocol(
        args.options.protocol_version,
        args.options.v1.is_some(),
        args.options.v2.is_some(),
        true,
    )?
    .expect("signing protocol selection defaults to V2");

    let options = match version {
        1 => {
            let v1 = args.options.v1.unwrap_or_default();
            VersionedSignOptions::V1(Some(majik_signature::SignOptions {
                content_type: v1.content_type,
                timestamp: v1.timestamp,
                valid_until: v1.valid_until,
                ..Default::default()
            }))
        }
        2 => {
            let v2 = args.options.v2.unwrap_or_default();
            VersionedSignOptions::V2(Some(majik_signature::SignOptionsV2 {
                algorithms: v2.algorithms,
                hash_algorithm: parse_hash_algorithm(v2.hash_algorithm.as_deref())?,
                content_type: v2.content_type,
                timestamp: v2.timestamp,
                valid_until: v2.valid_until,
                ..Default::default()
            }))
        }
        _ => unreachable!("protocol version was validated"),
    };

    let result = client.sign_text(&args.text, Some(&options), &args.ctx.to_ctx())?;
    Ok(VersionedSignTextDto {
        signature: result.to_json_value(),
        serialized: result.serialize()?,
        protocol_version: result.protocol_version,
        signer_id: result.signer_id,
        content_hash: result.content_hash,
        content_hash_algorithm: result.content_hash_algorithm,
        content_hash_entry: result
            .content_hash_entry
            .map(serde_json::to_value)
            .transpose()?,
        timestamp: result.timestamp,
        content_type: result.content_type,
    })
}

/// Sign and embed a V1 or V2 signature. The default is V2. The signature field
/// preserves its complete protocol-specific JSON model.
pub fn sign_file_versioned(
    client: &mut SignatureClient,
    args: VersionedSignFileArgs,
) -> Result<VersionedSignedFileDto> {
    let loaded = args.input.load()?;
    if loaded.bytes.len() as u64 > MAX_IPC_BATCH_BYTES {
        return Err(invalid("Versioned IPC file input exceeds the 1 GiB limit"));
    }
    let options =
        build_versioned_file_sign_options(client, &args.options, loaded.mime_type.as_deref())?;
    let result = client.sign_file_versioned(&loaded.bytes, Some(&options), &args.ctx.to_ctx())?;

    let protocol_version = result.protocol_version();
    let file = deliver(result.blob().to_vec(), args.output.as_ref())?;
    let (signature, handler, mime_type, envelope) = match result {
        crate::VersionedFileSignResult::V1(result) => (
            serde_json::to_value(result.signature.to_json())?,
            result.handler,
            result.mime_type,
            None,
        ),
        crate::VersionedFileSignResult::V2(result) => (
            serde_json::to_value(result.signature.to_json())?,
            result.handler,
            result.mime_type,
            Some(serde_json::to_value(result.envelope)?),
        ),
    };

    Ok(VersionedSignedFileDto {
        file,
        signature,
        protocol_version,
        handler,
        mime_type,
        envelope,
    })
}

/// Create detached V1 or V2 evidence. The default is V2.
pub fn sign_file_detached_versioned(
    client: &mut SignatureClient,
    args: VersionedSignDetachedFileArgs,
) -> Result<VersionedDetachedSignedFileDto> {
    let loaded = args.input.load()?;
    if loaded.bytes.len() as u64 > MAX_IPC_BATCH_BYTES {
        return Err(invalid("Versioned IPC file input exceeds the 1 GiB limit"));
    }
    let options =
        build_versioned_detached_sign_options(client, &args.options, loaded.mime_type.as_deref())?;
    let result =
        client.sign_file_detached_versioned(&loaded.bytes, Some(&options), &args.ctx.to_ctx())?;
    let protocol_version = result.protocol_version();

    let (envelope_bytes, clean_file, signature, handler, mime_type) = match result {
        crate::v2::VersionedDetachedFileSignResult::V1(result) => (
            result.envelope.to_mjksig_bytes().into_mjksig()?,
            result.blob,
            serde_json::to_value(result.signature.to_json())?,
            result.handler,
            result.mime_type,
        ),
        crate::v2::VersionedDetachedFileSignResult::V2(result) => (
            result.mjksig,
            result.blob,
            serde_json::to_value(result.signature.to_json())?,
            result.handler,
            result.mime_type,
        ),
    };

    let envelope = deliver(envelope_bytes, args.output.as_ref())?;
    let stripped = args
        .stripped_output
        .as_ref()
        .map(|target| deliver(clean_file, Some(target)))
        .transpose()?;

    Ok(VersionedDetachedSignedFileDto {
        envelope,
        stripped,
        signature,
        protocol_version,
        handler,
        mime_type,
    })
}

fn build_v2_verify_options(
    client: &SignatureClient,
    dto: &VersionedVerifyFileV2OptionsDto,
    file_mime: Option<&str>,
) -> Result<VerifyFileV2Options> {
    let now = dto
        .now
        .as_deref()
        .map(|value| {
            value
                .parse::<Timestamp>()
                .map_err(|_| invalid(format!("Invalid \"now\" timestamp: {value}")))
        })
        .transpose()?;

    Ok(VerifyFileV2Options {
        expected_signers: resolve_v2_signers(
            client,
            dto.expected_signers.as_deref(),
            dto.algorithms.as_deref(),
        )?,
        allow_embedded_signers: dto.allow_embedded_signers.unwrap_or(true),
        now,
        mime_type: dto
            .mime_type
            .clone()
            .or_else(|| file_mime.map(str::to_owned)),
        force_fallback: dto.force_fallback,
    })
}

fn versioned_file_verify_result(
    result: crate::VersionedFileVerifyResult,
) -> Result<VersionedFileVerifyDto> {
    let protocol_version = result.protocol_version();
    let valid = result.is_valid();

    let verification = match result {
        crate::VersionedFileVerifyResult::V1(result) => serde_json::to_value(result)?,
        crate::VersionedFileVerifyResult::V2(result) => {
            let signer_results = result
                .results
                .iter()
                .map(|item| {
                    Ok(json!({
                        "verification": serde_json::to_value(&item.verification)?,
                        "keySource": match item.key_source {
                            majik_signature::VerificationKeySourceV2::Caller => "caller",
                            majik_signature::VerificationKeySourceV2::Embedded => "embedded",
                        },
                        "handler": item.handler,
                        "commitmentOnly": item.commitment_only,
                        "revisionVersion": item.revision_version,
                    }))
                })
                .collect::<Result<Vec<Value>>>()?;

            json!({
                "valid": result.valid,
                "revisionAware": result.revision_aware,
                "fileContentValid": result.file_content_valid,
                "results": signer_results,
                "envelope": result.envelope,
                "handler": result.handler,
                "mimeType": result.mime_type,
                "policyIntegrity": result.policy_integrity,
                "versionChainIntegrity": result.version_chain_integrity,
                "sealIntegrity": result.seal_integrity,
                "reason": result.reason,
            })
        }
    };

    Ok(VersionedFileVerifyDto {
        protocol_version,
        valid,
        verification,
    })
}

/// Verify an embedded V1/V2 file or detached V1/V2 MJKSIG envelope.
/// Embedded input is auto-detected when no version-specific options are given.
/// Detached input requires an explicit protocol version.
pub fn verify_file_versioned(
    client: &mut SignatureClient,
    args: VersionedVerifyFileArgs,
) -> Result<VersionedFileVerifyDto> {
    let file = args.input.load()?;
    if file.bytes.len() as u64 > MAX_IPC_BATCH_BYTES {
        return Err(invalid("Versioned IPC file input exceeds the 1 GiB limit"));
    }
    let source = args.source.unwrap_or(HistorySource::Gui);
    let context = OpContext {
        account_id: None,
        source,
    };

    let selected = select_protocol(
        args.options.protocol_version,
        args.options.v1.is_some(),
        args.options.v2.is_some(),
        false,
    )?;

    let result = match args.envelope {
        Some(envelope_input) => {
            let version = selected
                .ok_or_else(|| invalid("Detached verification requires protocolVersion: 1 or 2"))?;
            let envelope_bytes = envelope_input.load()?.bytes;
            if envelope_bytes.len() as u64 > MAX_IPC_BATCH_BYTES {
                return Err(invalid(
                    "Detached envelope exceeds the 1 GiB IPC input limit",
                ));
            }

            match version {
                1 => {
                    let target = args.options.v1.clone().unwrap_or_default();
                    let resolved = ResolvedTarget::new(client, &target)?;
                    let verification_options =
                        VersionedFileVerifyOptions::V1(resolved.target(file.mime_type.as_deref()));
                    let envelope =
                        VersionedFileEnvelopeInput::V1(EnvelopeInput::Bytes(envelope_bytes));
                    client.verify_file_detached_versioned(
                        &file.bytes,
                        &envelope,
                        Some(&verification_options),
                        &context,
                    )?
                }
                2 => {
                    let target = args.options.v2.clone().unwrap_or_default();
                    let options =
                        build_v2_verify_options(client, &target, file.mime_type.as_deref())?;
                    let verification_options = VersionedFileVerifyOptions::V2(options);
                    let envelope =
                        VersionedFileEnvelopeInput::V2(EnvelopeInputV2::Mjksig(envelope_bytes));
                    client.verify_file_detached_versioned(
                        &file.bytes,
                        &envelope,
                        Some(&verification_options),
                        &context,
                    )?
                }
                _ => unreachable!("protocol version was validated"),
            }
        }
        None => match selected {
            None => client.verify_file_versioned(&file.bytes, None, &context)?,
            Some(1) => {
                let target = args.options.v1.clone().unwrap_or_default();
                let resolved = ResolvedTarget::new(client, &target)?;
                let verification_options =
                    VersionedFileVerifyOptions::V1(resolved.target(file.mime_type.as_deref()));
                client.verify_file_versioned(&file.bytes, Some(&verification_options), &context)?
            }
            Some(2) => {
                let target = args.options.v2.clone().unwrap_or_default();
                let options = build_v2_verify_options(client, &target, file.mime_type.as_deref())?;
                let verification_options = VersionedFileVerifyOptions::V2(options);
                client.verify_file_versioned(&file.bytes, Some(&verification_options), &context)?
            }
            _ => unreachable!("protocol version was validated"),
        },
    };

    versioned_file_verify_result(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signing_defaults_to_v2_and_keeps_v1_explicit() {
        assert_eq!(select_protocol(None, false, false, true).unwrap(), Some(2));
        assert_eq!(
            select_protocol(Some(1), false, false, true).unwrap(),
            Some(1)
        );
        assert_eq!(select_protocol(None, true, false, true).unwrap(), Some(1));
    }

    #[test]
    fn embedded_verification_can_auto_detect_the_protocol() {
        assert_eq!(select_protocol(None, false, false, false).unwrap(), None);
        assert_eq!(select_protocol(None, false, true, false).unwrap(), Some(2));
    }

    #[test]
    fn protocol_selection_rejects_conflicting_or_unsupported_versions() {
        assert!(select_protocol(None, true, true, true).is_err());
        assert!(select_protocol(Some(3), false, false, true).is_err());
        assert!(select_protocol(Some(2), true, false, true).is_err());
        assert!(select_protocol(Some(1), false, true, true).is_err());
    }

    #[test]
    fn versioned_file_dto_deserializes_camel_case_v2_options() {
        let value = json!({
            "input": { "data": "eA==", "name": "sample.txt", "mimeType": "text/plain" },
            "options": {
                "protocolVersion": 2,
                "v2": {
                    "algorithms": ["classic:ed25519", "pq:ml-dsa-87"],
                    "hashAlgorithm": "hash:sha-256",
                    "mimeType": "text/plain",
                    "saveHistoryPayload": false
                }
            },
            "ctx": { "accountId": "local-account", "source": "gui" }
        });
        let args: VersionedSignFileArgs = serde_json::from_value(value).unwrap();
        assert_eq!(args.options.protocol_version, Some(2));
        let options = args.options.v2.unwrap();
        assert_eq!(
            options.algorithms.unwrap(),
            vec!["classic:ed25519", "pq:ml-dsa-87"]
        );
        assert_eq!(options.hash_algorithm.as_deref(), Some("hash:sha-256"));
        assert_eq!(options.save_history_payload, Some(false));
        assert_eq!(args.ctx.account_id.as_deref(), Some("local-account"));
    }

    #[test]
    fn text_signature_parser_rejects_unsupported_schema_versions_for_json_and_base64() {
        let json = r#"{"version":3}"#;
        assert!(parse_versioned_signature(json).is_err());
        assert!(parse_versioned_signature(&BASE64.encode(json.as_bytes())).is_err());
    }

    #[test]
    fn detached_verification_requires_an_explicit_protocol() {
        assert!(select_protocol(None, false, false, false)
            .unwrap()
            .is_none());
    }
}
