//! V2 native-path streaming operations.
//!
//! These operations reuse the format-aware canonical readers and atomic writers
//! from the parent module while keeping V2 hashes, records, and envelopes intact.
//! They never route file bytes through the buffered IPC/file DTOs.

use std::collections::HashMap;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use jiff::Timestamp;
use majik_signature::core::hash::streaming::hash_reader_with_algorithm;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::types::{
    FileVersionV2, FileVersionV2Input, IntegrityResultV2, MajikTimestampV2, MultiSigEnvelopeV2JSON,
    VerificationResultV2,
};
use majik_signature::{
    parse_embedded_envelope_payload_v2, serialize_embedded_cbor_payload_v2,
    EmbeddedEnvelopePayloadV2, EnvelopeAlgorithmRuleV2, EnvelopeInputV2, EnvelopePolicyOptionsV2,
    EnvelopeSignerRuleV2, ExpectedSignerV2, FileSignatureVerificationV2, FileVerificationV2,
    HashAlgorithmId, MajikHash, MajikSignatureRecordV2, SignFileV2Options, SignOptionsV2,
    VerificationKeySourceV2, VerifyFileV2Options,
};

use super::*;
use crate::v2::{
    record_v2_file_verification_history, record_v2_sign_history, required_key_ids,
    selected_algorithms, SignV2Result,
};

/// Result of detached V2 signing from a native file path.
///
/// Only the detached MJKSIG output is materialized; the source file remains
/// path-backed and is processed through bounded-memory readers.
#[derive(Debug, Clone)]
pub struct StreamingDetachedSignResultV2 {
    /// V2 algorithm-agile signature record.
    pub signature: MajikSignatureRecordV2,
    /// Complete V2 detached envelope.
    pub envelope: MajikSignatureEnvelopeV2,
    /// Atomically published sidecar metadata.
    pub output: StreamingOutput,
    /// Original native source length in bytes.
    pub source_size_bytes: u64,
    /// Format handler selected for canonicalization.
    pub handler: String,
    /// MIME type used by the selected handler.
    pub mime_type: String,
}

/// Result of embedded V2 signing from a native file path.
///
/// The signed document is published atomically to output; source bytes are
/// never returned as a Vec or encoded as Base64.
#[derive(Debug, Clone)]
pub struct StreamingEmbeddedSignResultV2 {
    /// V2 algorithm-agile signature record.
    pub signature: MajikSignatureRecordV2,
    /// Complete V2 envelope after the new signature was added.
    pub envelope: MajikSignatureEnvelopeV2,
    /// Atomically published signed-document metadata.
    pub output: StreamingOutput,
    /// Original native source length in bytes.
    pub source_size_bytes: u64,
    /// Format handler selected for canonicalization.
    pub handler: String,
    /// MIME type used by the selected handler.
    pub mime_type: String,
}

fn current_v2_timestamp() -> String {
    Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%S%.3fZ")
        .to_string()
}

fn build_fallback_rewrite_plan(source: &OpenedStreamFile) -> Result<RewritePlan> {
    let mut file = source.try_clone_file()?;
    let trailer = read_universal_trailer(&mut file, source.length(), source.path())?;
    let (replace_start, payload) = trailer
        .map(|(start, value)| (start, Some(value)))
        .unwrap_or((source.length(), None));
    Ok(RewritePlan {
        source_len: source.length(),
        replace_start,
        replace_end: source.length(),
        canonical_replacement: Vec::new(),
        envelope_payload: payload,
        handler: "Fallback (Universal Trailer)",
        mime_type: source
            .mime_type()
            .unwrap_or("application/octet-stream")
            .to_string(),
        has_mp4_moov: false,
        mp4_moov_after_mdat: false,
        riff_size_patch: None,
        office_archive: None,
    })
}

pub(super) fn build_rewrite_plan_v2(
    source: &OpenedStreamFile,
    cancellation: Option<&std::sync::atomic::AtomicBool>,
    force_fallback: bool,
) -> Result<RewritePlan> {
    if force_fallback {
        if cancellation
            .map(|flag| flag.load(std::sync::atomic::Ordering::Acquire))
            .unwrap_or(false)
        {
            return Err(SignatureClientError::Invalid(
                "Streaming operation was cancelled".into(),
            ));
        }
        build_fallback_rewrite_plan(source)
    } else {
        build_rewrite_plan(source, cancellation)
    }
}

pub(super) fn ensure_embedded_v2_handler(plan: &RewritePlan) -> Result<()> {
    if matches!(
        plan.handler,
        "PDF"
            | "Office (DOCX/XLSX/PPTX/ODF)"
            | "MP4/MOV"
            | "PNG"
            | "JPEG"
            | "MP3"
            | "FLAC"
            | "WAV"
            | "Fallback (Universal Trailer)"
    ) {
        return Ok(());
    }
    Err(SignatureClientError::Invalid(
        "V2 embedded streaming is supported for PDF, MP4/MOV, PNG, JPEG, MP3, FLAC, WAV, Office/ODF, and universal-trailer formats. This specialised container is not yet supported by the streaming writer.".into(),
    ))
}

fn parse_v2_embedded_payload(payload: &str) -> Result<MajikSignatureEnvelopeV2> {
    match parse_embedded_envelope_payload_v2(payload)? {
        EmbeddedEnvelopePayloadV2::Json {
            logical_version: 2,
            value,
        } => {
            let json: MultiSigEnvelopeV2JSON = serde_json::from_value(value).map_err(|error| {
                SignatureClientError::Invalid(format!(
                    "Embedded V2 envelope JSON is malformed: {error}"
                ))
            })?;
            Ok(MajikSignatureEnvelopeV2::from_json(json)?)
        }
        EmbeddedEnvelopePayloadV2::Cbor {
            logical_version: 2,
            bytes,
            ..
        } => Ok(MajikSignatureEnvelopeV2::from_cbor(&bytes)?),
        EmbeddedEnvelopePayloadV2::Json {
            logical_version: 1, ..
        }
        | EmbeddedEnvelopePayloadV2::Cbor {
            logical_version: 1, ..
        } => {
            let legacy = parse_embedded_envelope(payload)?;
            Ok(MajikSignatureEnvelopeV2::from_legacy_json(
                &legacy.to_json(),
            )?)
        }
        _ => Err(SignatureClientError::Invalid(
            "Unsupported embedded signature envelope version".into(),
        )),
    }
}

pub(super) fn parse_plan_envelope_v2(
    plan: &RewritePlan,
) -> Result<Option<MajikSignatureEnvelopeV2>> {
    plan.envelope_payload
        .as_deref()
        .map(parse_v2_embedded_payload)
        .transpose()
}

pub(super) fn resolve_v2_envelope_input(
    input: &EnvelopeInputV2,
) -> Result<MajikSignatureEnvelopeV2> {
    match input {
        EnvelopeInputV2::Json(value) => Ok(MajikSignatureEnvelopeV2::from_json((**value).clone())?),
        EnvelopeInputV2::Envelope(value) => Ok((**value).clone()),
        EnvelopeInputV2::Mjksig(bytes) => Ok(MajikSignatureEnvelopeV2::from_mjksig(bytes)?),
    }
}

pub(super) fn validate_v2_existing_envelope(envelope: &MajikSignatureEnvelopeV2) -> Result<()> {
    if envelope.is_sealed() {
        return Err(SignatureClientError::Invalid(
            "Cannot append a signature to a sealed V2 envelope".into(),
        ));
    }
    let policy = envelope.verify_policy_integrity();
    if !policy.valid {
        return Err(SignatureClientError::Invalid(format!(
            "V2 envelope policy integrity failed: {}",
            policy.reason.unwrap_or_default()
        )));
    }
    let chain = envelope.verify_version_chain_integrity();
    if !chain.valid {
        return Err(SignatureClientError::Invalid(format!(
            "V2 file-version chain integrity failed: {}",
            chain.reason.unwrap_or_default()
        )));
    }
    let revisions = envelope.verify_signature_revision_integrity();
    if !revisions.valid {
        return Err(SignatureClientError::Invalid(format!(
            "V2 signature revision integrity failed: {}",
            revisions.reason.unwrap_or_default()
        )));
    }
    for record in envelope.signatures() {
        let embedded = ExpectedSignerV2 {
            signer_id: record.signer_id().to_string(),
            keys: record.keys().to_vec(),
        };
        let result = record.verify_commitment(&embedded, None)?;
        if !result.valid {
            return Err(SignatureClientError::Invalid(format!(
                "Existing V2 signature commitment for signer {} is invalid: {}",
                record.signer_id(),
                result
                    .reason
                    .unwrap_or_else(|| "verification failed".into())
            )));
        }
    }
    Ok(())
}

fn build_v2_file_version_input(
    envelope: &MajikSignatureEnvelopeV2,
    content_hash: &MajikHash,
    timestamp: &str,
    signer_id: &str,
    supplied: Option<&FileVersionV2Input>,
    message: Option<&str>,
) -> Result<FileVersionV2Input> {
    let versions = envelope.file_versions();
    let expected_version = match versions.last() {
        Some(last) => last.version.checked_add(1).ok_or_else(|| {
            SignatureClientError::Invalid("V2 file-version counter overflowed".into())
        })?,
        None => 1,
    };
    let expected_previous_hash = versions
        .last()
        .map(|entry| {
            MajikSignatureEnvelopeV2::hash_file_version_entry(entry, Some(content_hash.alg()))
        })
        .transpose()?
        .map(|hash| hash.to_json());

    if let Some(input) = supplied {
        let supplied_hash = MajikHash::from_json(&input.content_hash)?;
        let supplied_previous = input
            .previous_version_hash
            .as_ref()
            .map(MajikHash::from_json)
            .transpose()?;
        let expected_previous = expected_previous_hash
            .as_ref()
            .map(MajikHash::from_json)
            .transpose()?;
        let previous_matches = match (expected_previous.as_ref(), supplied_previous.as_ref()) {
            (Some(expected), Some(actual)) => expected.equals(actual),
            (None, None) => true,
            _ => false,
        };
        if input.version != expected_version
            || input.timestamp != timestamp
            || input.created_by.as_deref() != Some(signer_id)
            || !supplied_hash.equals(content_hash)
            || !previous_matches
        {
            return Err(SignatureClientError::Invalid(
                "The supplied FileVersion must be the next revision, created by the signing key, and match the streamed content and previous revision.".into(),
            ));
        }
        return Ok(FileVersionV2Input {
            version: expected_version,
            timestamp: timestamp.to_string(),
            content_hash: content_hash.to_json(),
            previous_version_hash: expected_previous_hash,
            created_by: Some(signer_id.to_string()),
            message: input.message.clone(),
        });
    }

    Ok(FileVersionV2Input {
        version: expected_version,
        timestamp: timestamp.to_string(),
        content_hash: content_hash.to_json(),
        previous_version_hash: expected_previous_hash,
        created_by: Some(signer_id.to_string()),
        message: message.map(str::to_owned),
    })
}

fn hash_plan_v2(
    source: &OpenedStreamFile,
    plan: &RewritePlan,
    stream: &mut StreamingFileOptions<'_>,
    algorithm: HashAlgorithmId,
    with_progress: bool,
) -> Result<MajikHash> {
    let total = plan.canonical_len()?;
    let mut reader = RewrittenFileReader::new(source.try_clone_file()?, plan)?;
    run_with_hash_options(stream, total, with_progress, |hash_options| {
        Ok(hash_reader_with_algorithm(&mut reader, algorithm, hash_options)?.hash)
    })
}

fn sign_v2_plan(
    client: &mut SignatureClient,
    source: &OpenedStreamFile,
    plan: &RewritePlan,
    options: &SignFileV2Options,
    context: &OpContext,
    stream: &mut StreamingFileOptions<'_>,
    tsa: Option<(&MajikTimestampV2, Option<&ExpectedSignerV2>)>,
) -> Result<(MajikSignatureRecordV2, MajikSignatureEnvelopeV2, String)> {
    let hash_algorithm = options.hash_algorithm.unwrap_or_default();
    let content_hash = hash_plan_v2(source, plan, stream, hash_algorithm, false)?;
    let algorithms = selected_algorithms(options.algorithms.as_deref());
    let required = required_key_ids(&algorithms)?;
    let total = plan.canonical_len()?;
    let mime_type = options
        .mime_type
        .clone()
        .or_else(|| source.mime_type().map(str::to_owned))
        .unwrap_or_else(|| plan.mime_type.clone());

    let original_envelope = match options.existing_envelope.as_ref() {
        Some(input) => resolve_v2_envelope_input(input)?,
        None => parse_plan_envelope_v2(plan)?.unwrap_or_else(MajikSignatureEnvelopeV2::empty),
    };
    validate_v2_existing_envelope(&original_envelope)?;

    let signed = client.with_signing_key_for_key_ids(
        context.account_id.as_deref(),
        false,
        &required,
        |key| {
            if options.policy.is_some()
                && options
                    .expected_signers
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
            {
                return Err(SignatureClientError::Invalid(
                    "Use policy.signers instead of combining policy and expectedSigners.".into(),
                ));
            }

            let mut envelope = original_envelope.clone();
            if envelope.signatures().is_empty() && envelope.policy().is_none() {
                let policy = options
                    .policy
                    .clone()
                    .unwrap_or_else(|| EnvelopePolicyOptionsV2 {
                        signers: options
                            .expected_signers
                            .as_ref()
                            .filter(|entries| !entries.is_empty())
                            .map(|entries| EnvelopeSignerRuleV2::Allowlist {
                                allowed_signers: entries.clone(),
                            })
                            .unwrap_or(EnvelopeSignerRuleV2::Open),
                        algorithms: EnvelopeAlgorithmRuleV2::Issuer,
                    });
                envelope = envelope.with_policy(policy, key.fingerprint())?;
            } else if options.policy.is_some()
                || options
                    .expected_signers
                    .as_ref()
                    .is_some_and(|entries| !entries.is_empty())
            {
                return Err(SignatureClientError::Invalid(
                    "Only the first signer may establish an envelope policy.".into(),
                ));
            }

            let expected = ExpectedSignerV2::from_majik_key(key, &algorithms)?;
            envelope.assert_can_sign(&expected)?;

            let policy_hash = match envelope.policy() {
                // The issuer must repeat the policy commitment on every signature
                // it creates, including a later revision by the same issuer.
                Some(policy)
                    if policy.version == 1 && policy.issuer_signer_id == expected.signer_id =>
                {
                    Some(MajikSignatureEnvelopeV2::hash_policy(
                        policy,
                        &algorithms,
                        Some(hash_algorithm),
                    )?)
                }
                _ => None,
            };
            let allowlist_hash = match envelope.policy() {
                Some(policy)
                    if policy.version == 0 && policy.issuer_signer_id == expected.signer_id =>
                {
                    match &policy.signers {
                        EnvelopeSignerRuleV2::Allowlist { allowed_signers } => {
                            Some(MajikSignatureEnvelopeV2::hash_allowlist(
                                allowed_signers,
                                Some(hash_algorithm),
                            )?)
                        }
                        _ => None,
                    }
                }
                _ => None,
            };

            let timestamp = options
                .file_version
                .as_ref()
                .map(|version| version.timestamp.clone())
                .or_else(|| options.timestamp.clone())
                .unwrap_or_else(current_v2_timestamp);
            let version_input = build_v2_file_version_input(
                &envelope,
                &content_hash,
                &timestamp,
                key.fingerprint(),
                options.file_version.as_ref(),
                options.message.as_deref(),
            )?;
            let mut chain = envelope.file_versions().to_vec();
            chain.push(FileVersionV2 {
                hash_version: 2,
                version: version_input.version,
                timestamp: version_input.timestamp.clone(),
                content_hash: version_input.content_hash.clone(),
                previous_version_hash: version_input.previous_version_hash.clone(),
                created_by: version_input.created_by.clone(),
                message: version_input.message.clone(),
            });
            let version_chain_hash =
                MajikSignatureEnvelopeV2::hash_file_version_chain(&chain, Some(hash_algorithm))?;
            let sign_options = SignOptionsV2 {
                algorithms: Some(algorithms.clone()),
                hash_algorithm: Some(hash_algorithm),
                content_type: options
                    .content_type
                    .clone()
                    .or_else(|| Some(mime_type.clone())),
                timestamp: Some(timestamp),
                valid_until: options.valid_until.clone(),
                allowlist_hash,
                version_chain_hash: Some(version_chain_hash),
                session_context_hash: options.session_context_hash.clone(),
                policy_hash,
            };

            let mut reader = RewrittenFileReader::new(source.try_clone_file()?, plan)?;
            let mut signature = run_with_hash_options(stream, total, true, |hash_options| {
                MajikSignatureRecordV2::sign_reader_with_options(
                    &mut reader,
                    key,
                    Some(&sign_options),
                    hash_options,
                )
            })?;
            if !signature.content_hash()?.equals(&content_hash) {
                return Err(SignatureClientError::Invalid(
                    "The source changed between the V2 pre-hash and signing passes.".into(),
                ));
            }
            if let Some((timestamp, trusted_signer)) = tsa {
                signature = signature.with_tsa(timestamp.clone(), trusted_signer)?;
            }
            envelope = envelope
                .with_file_version(version_input)?
                .with_signature(&signature)?;
            Ok((signature, envelope))
        },
    );
    let ((signature, envelope), signing_context) = client.report("signFileStreamV2", signed)?;
    source.ensure_unchanged()?;
    Ok((signature, envelope, signing_context.fingerprint))
}

pub(super) fn emit_v2_sign_result(
    client: &mut SignatureClient,
    signature: &MajikSignatureRecordV2,
    envelope: &MajikSignatureEnvelopeV2,
    fingerprint: &str,
    context: &OpContext,
    detached: bool,
) -> Result<()> {
    let json = signature.to_json();
    let result = SignV2Result {
        signature: json.clone(),
        protocol_version: 2,
        signer_id: json.signer_id.clone(),
        content_hash: json.content_hash.clone(),
        timestamp: json.timestamp.clone(),
        content_type: json.content_type.clone(),
    };
    record_v2_sign_history(
        client,
        &result.signature,
        fingerprint,
        context,
        envelope.signatures().len(),
        detached,
        None,
    )?;
    client.emit(SigOnlyEvent::Sign(Box::new(SignEventPayload::from(
        &result,
    ))));
    Ok(())
}

fn verify_one_v2_reader(
    signature: &MajikSignatureRecordV2,
    source: &OpenedStreamFile,
    plan: &RewritePlan,
    stream: &mut StreamingFileOptions<'_>,
    now: Option<Timestamp>,
    with_progress: bool,
) -> Result<VerificationResultV2> {
    let expected = ExpectedSignerV2 {
        signer_id: signature.signer_id().to_string(),
        keys: signature.keys().to_vec(),
    };
    let mut reader = RewrittenFileReader::new(source.try_clone_file()?, plan)?;
    run_with_hash_options(
        stream,
        plan.canonical_len()?,
        with_progress,
        |hash_options| {
            signature.verify_reader_with_options(&mut reader, &expected, now, hash_options)
        },
    )
}

pub(super) fn verify_v2_envelope_stream(
    envelope: &MajikSignatureEnvelopeV2,
    source: &OpenedStreamFile,
    plan: &RewritePlan,
    options: &VerifyFileV2Options,
    stream: &mut StreamingFileOptions<'_>,
) -> Result<FileVerificationV2> {
    let mut trusted = HashMap::new();
    if let Some(signers) = options.expected_signers.as_ref() {
        if signers.len() > 10_000 {
            return Err(SignatureClientError::Invalid(
                "expectedSigners exceeds the configured maximum.".into(),
            ));
        }
        for signer in signers {
            if trusted
                .insert(signer.signer_id.clone(), signer.clone())
                .is_some()
            {
                return Err(SignatureClientError::Invalid(
                    "Duplicate expected signer fingerprint.".into(),
                ));
            }
        }
    }

    let versions = envelope.file_versions();
    let revision_aware = !versions.is_empty();
    let latest_index = versions.len().checked_sub(1);
    let latest_version = latest_index.map(|index| versions[index].version);
    let mut file_content_valid = !envelope.signatures().is_empty();
    let mut file_content_reason: Option<String> = None;
    let latest_bytes_match = if let Some(latest) = versions.last() {
        let expected = MajikHash::from_json(&latest.content_hash)?;
        let actual = hash_plan_v2(source, plan, stream, expected.alg(), true)?;
        let matches = expected.equals(&actual);
        if !matches {
            file_content_valid = false;
            file_content_reason =
                Some("Latest file bytes do not match the final fileVersions content hash.".into());
        }
        matches
    } else {
        true
    };

    let mut progress_reported = revision_aware;
    let mut latest_revision_signature_found = false;
    let mut results = Vec::with_capacity(envelope.signatures().len().max(1));

    if envelope.signatures().is_empty() {
        results.push(FileSignatureVerificationV2 {
            verification: VerificationResultV2 {
                valid: false,
                timestamp: current_v2_timestamp(),
                reason: Some("Envelope contains no signatures".into()),
                ..Default::default()
            },
            key_source: VerificationKeySourceV2::Embedded,
            handler: plan.handler.to_string(),
            commitment_only: false,
            revision_version: None,
        });
    } else {
        for record in envelope.signatures() {
            let supplied = trusted.get(record.signer_id());
            let key_source = if supplied.is_some() {
                VerificationKeySourceV2::Caller
            } else {
                VerificationKeySourceV2::Embedded
            };
            let embedded = ExpectedSignerV2 {
                signer_id: record.signer_id().to_string(),
                keys: record.keys().to_vec(),
            };
            let expected = supplied.unwrap_or(&embedded);

            let (mut verification, commitment_only, revision_version) = if revision_aware {
                match majik_signature::find_signature_revision_index(record, envelope)? {
                    Some(index) => {
                        let version = versions[index].version;
                        let latest = Some(index) == latest_index;
                        if record.payload_version() == 2
                            && record.to_json().version_chain_hash.is_none()
                        {
                            let mut invalid = record.verify_commitment(expected, options.now)?;
                            invalid.valid = false;
                            invalid.reason = Some(
                                "V2 file signature is missing its revision-chain commitment."
                                    .into(),
                            );
                            (invalid, !latest, Some(version))
                        } else if latest {
                            let result = verify_one_v2_reader(
                                record,
                                source,
                                plan,
                                stream,
                                options.now,
                                !progress_reported,
                            )?;
                            progress_reported = true;
                            (result, false, Some(version))
                        } else {
                            (
                                record.verify_commitment(expected, options.now)?,
                                true,
                                Some(version),
                            )
                        }
                    }
                    None => {
                        let mut invalid = record.verify_commitment(expected, options.now)?;
                        invalid.valid = false;
                        invalid.reason = Some(
                            "No fileVersions entry matches this signature's signed revision."
                                .into(),
                        );
                        (invalid, true, None)
                    }
                }
            } else {
                let result = verify_one_v2_reader(
                    record,
                    source,
                    plan,
                    stream,
                    options.now,
                    !progress_reported,
                )?;
                progress_reported = true;
                (result, false, None)
            };

            if revision_aware && revision_version == latest_version {
                latest_revision_signature_found = true;
            }
            if supplied.is_none()
                && options.expected_signers.is_some()
                && !options.allow_embedded_signers
            {
                verification.valid = false;
                verification.reason = Some(format!(
                    "No trusted public-key set was supplied for signer {}",
                    record.signer_id()
                ));
            }
            if revision_aware && !latest_bytes_match && revision_version == latest_version {
                verification.valid = false;
                verification.reason = file_content_reason.clone();
            }
            if revision_version == latest_version && !verification.valid {
                file_content_valid = false;
                if file_content_reason.is_none() {
                    file_content_reason = verification.reason.clone();
                }
            }

            results.push(FileSignatureVerificationV2 {
                verification,
                key_source,
                handler: plan.handler.to_string(),
                commitment_only,
                revision_version,
            });
        }
    }

    if revision_aware && !latest_revision_signature_found {
        file_content_valid = false;
        file_content_reason
            .get_or_insert_with(|| "No signature matches the latest file revision".into());
    }

    let policy_integrity = envelope.verify_policy_integrity();
    let base_chain_integrity = envelope.verify_version_chain_integrity();
    let signature_revision_integrity = envelope.verify_signature_revision_integrity();
    let version_chain_integrity = if !base_chain_integrity.valid {
        base_chain_integrity
    } else {
        signature_revision_integrity
    };
    let seal_integrity = if envelope.is_sealed() {
        envelope.verify_seal()
    } else {
        IntegrityResultV2 {
            valid: true,
            reason: None,
        }
    };
    let signatures_valid = results.iter().all(|result| result.verification.valid);
    let valid = signatures_valid
        && file_content_valid
        && policy_integrity.valid
        && version_chain_integrity.valid
        && seal_integrity.valid;
    let reason = if valid {
        None
    } else {
        results
            .iter()
            .find_map(|result| {
                if !result.verification.valid {
                    result.verification.reason.clone()
                } else {
                    None
                }
            })
            .or(file_content_reason)
            .or_else(|| policy_integrity.reason.clone())
            .or_else(|| version_chain_integrity.reason.clone())
            .or_else(|| seal_integrity.reason.clone())
            .or_else(|| Some("V2 file verification failed".into()))
    };

    Ok(FileVerificationV2 {
        valid,
        revision_aware,
        file_content_valid,
        results,
        envelope: Some(envelope.to_json()),
        handler: plan.handler.to_string(),
        mime_type: plan.mime_type.clone(),
        policy_integrity,
        version_chain_integrity,
        seal_integrity,
        reason,
    })
}

#[allow(clippy::too_many_arguments)]
fn copy_source_segment_v2(
    file: &mut std::fs::File,
    output: &mut std::fs::File,
    start: u64,
    length: u64,
    hash: &mut majik_signature::MajikHashWriter,
    options: &mut StreamingFileOptions<'_>,
    processed: &mut u64,
    total: u64,
    riff_size_patch: Option<[u8; 4]>,
) -> Result<u64> {
    file.seek(SeekFrom::Start(start)).map_err(|error| {
        file_error(
            "fileUnreadable",
            format!("Could not seek source file: {error}"),
        )
    })?;
    let mut remaining = length;
    let mut buffer = allocate_stream_buffer(options.chunk_size)?;
    let mut written = 0u64;

    while remaining > 0 {
        options.check_cancelled()?;
        let wanted = usize::try_from(remaining.min(buffer.len() as u64)).unwrap_or(buffer.len());
        let count = file.read(&mut buffer[..wanted]).map_err(|error| {
            file_error(
                "fileUnreadable",
                format!("Could not read source file: {error}"),
            )
        })?;
        if count == 0 {
            return Err(file_error(
                "fileChanged",
                "The source file ended before the expected byte range was copied.",
            ));
        }
        if let Some(patch) = riff_size_patch {
            let physical_start = start + (length - remaining);
            let read_end = physical_start.saturating_add(count as u64);
            let overlap_start = physical_start.max(4);
            let overlap_end = read_end.min(8);
            if overlap_start < overlap_end {
                let destination_start = (overlap_start - physical_start) as usize;
                let destination_end = (overlap_end - physical_start) as usize;
                let patch_start = (overlap_start - 4) as usize;
                let patch_end = (overlap_end - 4) as usize;
                buffer[destination_start..destination_end]
                    .copy_from_slice(&patch[patch_start..patch_end]);
            }
        }
        output.write_all(&buffer[..count]).map_err(|error| {
            file_error(
                "fileWriteFailed",
                format!("Could not write output file: {error}"),
            )
        })?;
        hash.update(&buffer[..count])?;
        remaining -= count as u64;
        written = written
            .checked_add(count as u64)
            .ok_or_else(|| SignatureClientError::Invalid("Copied byte count overflowed".into()))?;
        *processed = processed.checked_add(count as u64).ok_or_else(|| {
            SignatureClientError::Invalid("Progress byte count overflowed".into())
        })?;
        report_stream_progress(options, *processed, total)?;
    }
    Ok(written)
}

fn write_rewritten_and_check_v2(
    file: &mut std::fs::File,
    output: &mut std::fs::File,
    plan: &RewritePlan,
    output_replacement: &[u8],
    expected_hash: &MajikHash,
    options: &mut StreamingFileOptions<'_>,
) -> Result<u64> {
    let total_canonical = plan.canonical_len()?;
    let mut hash = MajikHash::create_writer(expected_hash.alg());
    let mut total_output = 0u64;
    let mut processed = 0u64;

    total_output = total_output
        .checked_add(copy_source_segment_v2(
            file,
            output,
            0,
            plan.replace_start,
            &mut hash,
            options,
            &mut processed,
            total_canonical,
            plan.riff_size_patch,
        )?)
        .ok_or_else(|| SignatureClientError::Invalid("Output byte count overflowed".into()))?;

    options.check_cancelled()?;
    output.write_all(output_replacement).map_err(|error| {
        file_error(
            "fileWriteFailed",
            format!("Could not write embedded signature: {error}"),
        )
    })?;
    total_output = total_output
        .checked_add(output_replacement.len() as u64)
        .ok_or_else(|| SignatureClientError::Invalid("Output byte count overflowed".into()))?;
    hash.update(&plan.canonical_replacement)?;
    processed = processed
        .checked_add(plan.canonical_replacement.len() as u64)
        .ok_or_else(|| SignatureClientError::Invalid("Progress byte count overflowed".into()))?;
    if !plan.canonical_replacement.is_empty() {
        report_stream_progress(options, processed, total_canonical)?;
    }

    let suffix_len = plan
        .source_len
        .checked_sub(plan.replace_end)
        .ok_or_else(|| SignatureClientError::Invalid("Invalid source rewrite range".into()))?;
    total_output = total_output
        .checked_add(copy_source_segment_v2(
            file,
            output,
            plan.replace_end,
            suffix_len,
            &mut hash,
            options,
            &mut processed,
            total_canonical,
            plan.riff_size_patch,
        )?)
        .ok_or_else(|| SignatureClientError::Invalid("Output byte count overflowed".into()))?;

    if processed != total_canonical {
        return Err(SignatureClientError::Invalid(
            "The canonical source byte count changed during output writing.".into(),
        ));
    }
    let actual = hash.finalize()?;
    if !actual.equals(expected_hash) {
        return Err(SignatureClientError::Invalid(
            "The source changed after it was signed. No output was published; please retry.".into(),
        ));
    }
    if plan.handler == "WAV" {
        let riff_size = total_output.checked_sub(8).ok_or_else(|| {
            SignatureClientError::Invalid("WAV output is shorter than its RIFF header".into())
        })?;
        let riff_size = u32::try_from(riff_size).map_err(|_| {
            SignatureClientError::Invalid(
                "WAV output exceeds the 32-bit RIFF size limit; RF64 is not supported by the core WAV handler."
                    .into(),
            )
        })?;
        output
            .seek(SeekFrom::Start(4))
            .map_err(|error| file_error("fileWriteFailed", error.to_string()))?;
        output
            .write_all(&riff_size.to_le_bytes())
            .map_err(|error| file_error("fileWriteFailed", error.to_string()))?;
        output
            .seek(SeekFrom::End(0))
            .map_err(|error| file_error("fileWriteFailed", error.to_string()))?;
    }
    Ok(total_output)
}

impl SignatureClient {
    /// Sign and embed a file from a native path using V2 by default.
    ///
    /// Use `sign_file_embedded_stream_v1` only when an application explicitly
    /// needs a legacy V1 envelope.
    pub fn sign_file_embedded_stream(
        &mut self,
        input_path: impl AsRef<Path>,
        output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingEmbeddedSignResultV2> {
        self.sign_file_embedded_stream_v2(
            input_path,
            output_path,
            options,
            context,
            stream,
            overwrite,
        )
    }

    /// Create a detached V2 sidecar from a native path using V2 by default.
    ///
    /// Use `sign_file_detached_stream_v1` for an explicit legacy V1 sidecar.
    pub fn sign_file_detached_stream(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingDetachedSignResultV2> {
        self.sign_file_detached_stream_v2(
            input_path,
            envelope_output_path,
            options,
            context,
            stream,
            overwrite,
        )
    }

    /// Create a detached V2 sidecar and attach a timestamp token.
    ///
    /// This unsuffixed method follows the V2-default native-path signing API.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_file_detached_stream_with_tsa(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        tsa: &MajikTimestampV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingDetachedSignResultV2> {
        self.sign_file_detached_stream_v2_with_tsa(
            input_path,
            envelope_output_path,
            options,
            tsa,
            trusted_tsa_signer,
            context,
            stream,
            overwrite,
        )
    }

    /// Verify an embedded file using the V2 streaming verifier by default.
    ///
    /// Legacy V1 embedded verification remains available through
    /// `verify_file_embedded_stream_v1`.
    pub fn verify_file_embedded_stream(
        &mut self,
        input_path: impl AsRef<Path>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
    ) -> Result<FileVerificationV2> {
        self.verify_file_embedded_stream_v2(input_path, options, context, stream)
    }

    /// Verify a native file against a detached V2 `.mjksig` sidecar by default.
    ///
    /// Use `verify_file_detached_stream_v1` for legacy V1 sidecars.
    pub fn verify_file_detached_stream(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_path: impl AsRef<Path>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
    ) -> Result<FileVerificationV2> {
        self.verify_file_detached_stream_v2(input_path, envelope_path, options, context, stream)
    }

    /// Sign and embed a V2 envelope from a native path with bounded-memory I/O.
    ///
    /// The operation uses format-aware canonical readers and an atomic output
    /// writer. The selected V2 hash algorithm is retained in the signature and
    /// is used again when validating the bytes copied into the output file.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid options, unsupported container layouts,
    /// cancellation, size-limit breaches, path conflicts, signing failures, or
    /// a source file changed while it was being processed.
    pub fn sign_file_embedded_stream_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingEmbeddedSignResultV2> {
        stream.validate()?;
        let mut source = OpenedStreamFile::open(input_path, options.mime_type.as_deref())?;
        ensure_distinct_paths(source.path(), output_path.as_ref())?;
        validate_stream_input_size(&source, stream)?;
        let plan = build_rewrite_plan_v2(&source, stream.cancellation, options.force_fallback)?;
        ensure_embedded_v2_handler(&plan)?;
        if plan.has_mp4_moov && !plan.mp4_moov_after_mdat {
            return Err(SignatureClientError::Invalid(
                "This MP4/MOV places its moov metadata before media data. Expanding moov can shift absolute media chunk offsets; use detached V2 streaming signing or a file with moov after mdat until chunk-offset rebasing is available."
                    .into(),
            ));
        }

        let (signature, envelope, fingerprint) =
            sign_v2_plan(self, &source, &plan, options, context, stream, None)?;
        source.ensure_unchanged()?;
        let embedded_payload = serialize_embedded_cbor_payload_v2(&envelope.to_cbor()?)?;
        if embedded_payload.len() as u64 > MAX_EMBEDDED_ENVELOPE_BYTES {
            return Err(file_error(
                "fileTooLarge",
                "Embedded V2 signature envelope exceeds the 16 MiB streaming metadata limit.",
            ));
        }

        let output = if let Some(office_archive) = plan.office_archive.as_ref() {
            write_atomic_with(output_path.as_ref(), overwrite, |destination| {
                office::write_signed_archive(
                    office_archive,
                    &embedded_payload,
                    destination,
                    stream.cancellation,
                )
            })?
        } else {
            let replacement = pdf_or_mp4_output_replacement(&plan, &embedded_payload)?;
            let expected_hash = signature.content_hash()?;
            write_atomic_with(output_path.as_ref(), overwrite, |destination| {
                write_rewritten_and_check_v2(
                    source.file_mut(),
                    destination,
                    &plan,
                    &replacement,
                    &expected_hash,
                    stream,
                )
            })?
        };
        source.ensure_unchanged()?;
        emit_v2_sign_result(self, &signature, &envelope, &fingerprint, context, false)?;

        Ok(StreamingEmbeddedSignResultV2 {
            signature,
            envelope,
            output,
            source_size_bytes: source.length(),
            handler: plan.handler.to_string(),
            mime_type: if plan.handler == "PDF" {
                "application/pdf".into()
            } else {
                options
                    .mime_type
                    .clone()
                    .or_else(|| source.mime_type().map(str::to_owned))
                    .unwrap_or_else(|| plan.mime_type.clone())
            },
        })
    }

    /// Create a detached V2 MJKSIG sidecar from a native path.
    ///
    /// The source remains unchanged. The canonical unsigned content is read
    /// incrementally and only the bounded-size envelope is written to the
    /// destination path.
    pub fn sign_file_detached_stream_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingDetachedSignResultV2> {
        self.sign_file_detached_stream_v2_inner(
            input_path.as_ref(),
            envelope_output_path.as_ref(),
            options,
            context,
            stream,
            overwrite,
            None,
        )
    }

    /// Create a detached V2 sidecar and attach a timestamp token after signing.
    ///
    /// A trusted TSA signer may be supplied to validate the token before it is
    /// attached. When it is omitted, the token is retained but is not
    /// independently trusted by this client operation.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_file_detached_stream_v2_with_tsa(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_output_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        tsa: &MajikTimestampV2,
        trusted_tsa_signer: Option<&ExpectedSignerV2>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingDetachedSignResultV2> {
        self.sign_file_detached_stream_v2_inner(
            input_path.as_ref(),
            envelope_output_path.as_ref(),
            options,
            context,
            stream,
            overwrite,
            Some((tsa, trusted_tsa_signer)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_file_detached_stream_v2_inner(
        &mut self,
        input_path: &Path,
        envelope_output_path: &Path,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
        tsa: Option<(&MajikTimestampV2, Option<&ExpectedSignerV2>)>,
    ) -> Result<StreamingDetachedSignResultV2> {
        stream.validate()?;
        let source = OpenedStreamFile::open(input_path, options.mime_type.as_deref())?;
        ensure_distinct_paths(source.path(), envelope_output_path)?;
        validate_stream_input_size(&source, stream)?;
        let plan = build_rewrite_plan_v2(&source, stream.cancellation, options.force_fallback)?;
        let (signature, envelope, fingerprint) =
            sign_v2_plan(self, &source, &plan, options, context, stream, tsa)?;

        let verified = verify_one_v2_reader(&signature, &source, &plan, stream, None, false)?;
        if !verified.valid {
            return Err(SignatureClientError::Invalid(
                "The source changed while it was being signed; no detached V2 sidecar was written."
                    .into(),
            ));
        }
        source.ensure_unchanged()?;
        let envelope_bytes = envelope.to_mjksig_bytes()?;
        if envelope_bytes.len() as u64 > MAX_EMBEDDED_ENVELOPE_BYTES {
            return Err(file_error(
                "fileTooLarge",
                "Detached V2 signature envelope exceeds the 16 MiB streaming safety limit.",
            ));
        }
        let output = write_atomic_bytes(envelope_output_path, &envelope_bytes, overwrite)?;
        emit_v2_sign_result(self, &signature, &envelope, &fingerprint, context, true)?;

        Ok(StreamingDetachedSignResultV2 {
            signature,
            envelope,
            output,
            source_size_bytes: source.length(),
            handler: plan.handler.to_string(),
            mime_type: options
                .mime_type
                .clone()
                .or_else(|| source.mime_type().map(str::to_owned))
                .unwrap_or_else(|| plan.mime_type.clone()),
        })
    }

    /// Verify an embedded V2 envelope from a native path without loading the file.
    ///
    /// Caller-supplied expected_signers are independently trusted public keys.
    /// Set allow_embedded_signers to false when every signer must be supplied
    /// through that trusted list.
    pub fn verify_file_embedded_stream_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
    ) -> Result<FileVerificationV2> {
        let defaults = VerifyFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        stream.validate()?;
        let source = OpenedStreamFile::open(input_path, options.mime_type.as_deref())?;
        validate_stream_input_size(&source, stream)?;
        let plan = build_rewrite_plan_v2(&source, stream.cancellation, options.force_fallback)?;
        ensure_embedded_v2_handler(&plan)?;
        let envelope =
            parse_plan_envelope_v2(&plan)?.unwrap_or_else(MajikSignatureEnvelopeV2::empty);
        let result = verify_v2_envelope_stream(&envelope, &source, &plan, options, stream)?;
        source.ensure_unchanged()?;
        record_v2_file_verification_history(self, &result, context, false);
        Ok(result)
    }

    /// Verify a native file against a detached V2 MJKSIG sidecar.
    ///
    /// Only the bounded-size sidecar envelope is loaded into memory. The source
    /// file itself is canonicalized and verified through the streaming reader.
    pub fn verify_file_detached_stream_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_path: impl AsRef<Path>,
        options: Option<&VerifyFileV2Options>,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
    ) -> Result<FileVerificationV2> {
        let defaults = VerifyFileV2Options::default();
        let options = options.unwrap_or(&defaults);
        stream.validate()?;
        let source = OpenedStreamFile::open(input_path, options.mime_type.as_deref())?;
        ensure_distinct_paths(source.path(), envelope_path.as_ref())?;
        validate_stream_input_size(&source, stream)?;
        let plan = build_rewrite_plan_v2(&source, stream.cancellation, options.force_fallback)?;
        let envelope_bytes = read_small_envelope(envelope_path.as_ref())?;
        let envelope = MajikSignatureEnvelopeV2::from_mjksig(&envelope_bytes)?;
        let result = verify_v2_envelope_stream(&envelope, &source, &plan, options, stream)?;
        source.ensure_unchanged()?;
        record_v2_file_verification_history(self, &result, context, true);
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::majik_key_client::MnemonicLanguage;

    fn test_client() -> SignatureClient {
        let mut client = SignatureClient::in_memory();
        let mnemonic = client
            .keys_mut()
            .generate_mnemonic(128, MnemonicLanguage::En)
            .expect("generate test mnemonic");
        let account = client
            .keys_mut()
            .create_account(
                &mnemonic,
                "test-only-passphrase",
                Some("V2 streaming test"),
                None,
                MnemonicLanguage::En,
            )
            .expect("create test account");
        client
            .keys_mut()
            .unlock_account(&account.id, "test-only-passphrase")
            .expect("unlock test account");
        client
    }

    #[test]
    fn embedded_v2_streaming_sign_and_verify_round_trip() {
        let source = std::env::temp_dir().join(format!(
            "majik-v2-stream-source-{}.bin",
            uuid::Uuid::new_v4()
        ));
        let signed = std::env::temp_dir().join(format!(
            "majik-v2-stream-signed-{}.bin",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&source, b"V2 native-path streaming payload").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let mut stream = StreamingFileOptions::default();
        let result = client
            .sign_file_embedded_stream(
                &source,
                &signed,
                &SignFileV2Options::default(),
                &context,
                &mut stream,
                false,
            )
            .expect("sign V2 embedded file");
        assert_eq!(result.signature.payload_version(), 2);
        assert_eq!(result.output.path, signed.display().to_string());

        let mut verify_stream = StreamingFileOptions::default();
        let verification = client
            .verify_file_embedded_stream(&signed, None, &context, &mut verify_stream)
            .expect("verify V2 embedded file");
        assert!(verification.valid, "{:?}", verification.reason);
        assert!(verification.revision_aware);
        assert!(verification.file_content_valid);

        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(signed);
    }

    #[test]
    fn detached_v2_streaming_sign_and_verify_round_trip() {
        let source = std::env::temp_dir().join(format!(
            "majik-v2-detached-source-{}.bin",
            uuid::Uuid::new_v4()
        ));
        let sidecar = std::env::temp_dir().join(format!(
            "majik-v2-detached-envelope-{}.mjksig",
            uuid::Uuid::new_v4()
        ));
        std::fs::write(&source, b"V2 detached streaming payload").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let mut stream = StreamingFileOptions::default();
        let result = client
            .sign_file_detached_stream(
                &source,
                &sidecar,
                &SignFileV2Options::default(),
                &context,
                &mut stream,
                false,
            )
            .expect("sign V2 detached file");
        assert_eq!(result.signature.payload_version(), 2);
        assert!(source.exists());

        let mut verify_stream = StreamingFileOptions::default();
        let verification = client
            .verify_file_detached_stream(&source, &sidecar, None, &context, &mut verify_stream)
            .expect("verify V2 detached file");
        assert!(verification.valid, "{:?}", verification.reason);

        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(sidecar);
    }

    #[test]
    fn algorithm_agile_v2_streaming_hash_is_not_hard_coded_to_sha256() {
        let source =
            std::env::temp_dir().join(format!("majik-v2-hash-source-{}.bin", uuid::Uuid::new_v4()));
        let signed =
            std::env::temp_dir().join(format!("majik-v2-hash-signed-{}.bin", uuid::Uuid::new_v4()));
        std::fs::write(&source, b"algorithm-agile native stream").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let options = SignFileV2Options {
            hash_algorithm: Some(HashAlgorithmId::Sha3_512),
            ..Default::default()
        };
        let mut stream = StreamingFileOptions::default();
        let result = client
            .sign_file_embedded_stream_v2(&source, &signed, &options, &context, &mut stream, false)
            .expect("sign V2 file with SHA3-512");
        assert_eq!(result.signature.to_json().content_hash.alg, "hash:sha3-512");

        let mut verify_stream = StreamingFileOptions::default();
        let verification = client
            .verify_file_embedded_stream_v2(&signed, None, &context, &mut verify_stream)
            .expect("verify V2 file with SHA3-512");
        assert!(verification.valid, "{:?}", verification.reason);

        let _ = std::fs::remove_file(source);
        let _ = std::fs::remove_file(signed);
    }
}
