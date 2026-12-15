//! V2-native prior-file-path revisions and native-path MJKSMAP batch operations.
//!
//! These adapters reuse the format-aware path readers in this crate and the
//! V2 hashing, envelope, signer-trust, and map semantics in majik-signature.

use super::versioned::{
    build_rewrite_plan_v2, ensure_embedded_v2_handler, parse_plan_envelope_v2,
    resolve_v2_envelope_input, validate_v2_existing_envelope, verify_v2_envelope_stream,
};
use super::*;
use majik_signature::protocol::v2::envelope::MajikSignatureEnvelopeV2;
use majik_signature::protocol::v2::mjksmap::MajikSignatureMapV2;
use majik_signature::{
    BatchSignOptionsV2, BatchSignResultV2, BatchStreamingOptionsV2, BatchStreamingProgressV2,
    EnvelopeInputV2, FileVerifyResultV2, FileVerifyStatusV2, SignFileV2Options,
    StreamingBatchFileInputV2, StreamingBatchVerifyInputV2, VerifyFileV2Options,
};

fn validate_v2_prior_envelope(envelope: &MajikSignatureEnvelopeV2) -> Result<()> {
    if envelope.signatures().is_empty() {
        return Err(SignatureClientError::Invalid(
            "The prior file has no V2 signature records.".into(),
        ));
    }
    if !envelope
        .signatures()
        .iter()
        .any(|record| record.payload_version() == 2)
    {
        return Err(SignatureClientError::Invalid(
            "V2 streaming revisions require a prior V2 signature; use the explicit V1 revision API for a legacy-only envelope.".into(),
        ));
    }
    validate_v2_existing_envelope(envelope)
}

fn enforce_required_algorithms(
    results: &mut [FileVerifyResultV2],
    required_algorithms: Option<&[String]>,
) {
    let Some(required_algorithms) = required_algorithms else {
        return;
    };
    let mut required = required_algorithms.to_vec();
    required.sort_unstable();

    for file_result in results {
        let Some(file_verification) = file_result.verification.as_mut() else {
            continue;
        };
        let mut policy_failed = false;
        for signer_result in &mut file_verification.results {
            let Some(actual_algorithms) = signer_result.verification.algorithms.as_ref() else {
                // Synthetic "no matching signer" outcomes have no algorithm set to compare.
                continue;
            };
            let mut actual = actual_algorithms.clone();
            actual.sort_unstable();
            if actual != required {
                signer_result.verification.valid = false;
                signer_result.verification.reason =
                    Some("Signature algorithm set does not satisfy the required policy".into());
                policy_failed = true;
            }
        }

        if policy_failed {
            file_verification.valid = false;
            let reason = file_verification
                .results
                .iter()
                .find_map(|entry| {
                    (!entry.verification.valid)
                        .then(|| entry.verification.reason.clone())
                        .flatten()
                })
                .or_else(|| {
                    Some("Signature algorithm set does not satisfy the required policy".into())
                });
            file_verification.reason = reason.clone();
            file_result.status = FileVerifyStatusV2::Invalid;
            file_result.reason = reason;
        }
    }
}

fn verify_prior_v2_file(
    source: &OpenedStreamFile,
    plan: &RewritePlan,
    envelope: &MajikSignatureEnvelopeV2,
    stream: &mut StreamingFileOptions<'_>,
) -> Result<()> {
    validate_v2_prior_envelope(envelope)?;
    // This is a continuity check for a caller-supplied prior file, not an
    // independent identity assertion. The embedded keys are used only to
    // verify that the existing records match the file and envelope.
    let options = VerifyFileV2Options {
        allow_embedded_signers: true,
        ..Default::default()
    };
    let verification = verify_v2_envelope_stream(envelope, source, plan, &options, stream)?;
    if !verification.valid {
        return Err(SignatureClientError::Invalid(format!(
            "The prior V2 file is invalid: {}",
            verification
                .reason
                .unwrap_or_else(|| "verification failed".into())
        )));
    }
    source.ensure_unchanged()
}

impl SignatureClient {
    /// Continue an embedded V2 revision using the prior signed document's native path.
    ///
    /// The prior file is verified through a bounded-memory canonical reader.
    /// Its V2 envelope is then continued with the new document bytes.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_file_embedded_stream_with_prior_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        output_path: impl AsRef<Path>,
        prior_signed_file_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingEmbeddedSignResultV2> {
        stream.validate()?;
        ensure_distinct_paths(input_path.as_ref(), output_path.as_ref())?;
        ensure_distinct_paths(prior_signed_file_path.as_ref(), input_path.as_ref())?;
        ensure_distinct_paths(prior_signed_file_path.as_ref(), output_path.as_ref())?;
        if options.existing_envelope.is_some() {
            return Err(SignatureClientError::Invalid(
                "V2 embedded prior-path signing resolves its envelope from priorFilePath; do not also supply existingEnvelope.".into(),
            ));
        }

        let prior_source =
            OpenedStreamFile::open(&prior_signed_file_path, options.mime_type.as_deref())?;
        validate_stream_input_size(&prior_source, stream)?;
        let prior_plan =
            build_rewrite_plan_v2(&prior_source, stream.cancellation, options.force_fallback)?;
        ensure_embedded_v2_handler(&prior_plan)?;
        let prior_envelope = parse_plan_envelope_v2(&prior_plan)?.ok_or_else(|| {
            SignatureClientError::Invalid(
                "The prior file does not contain an embedded V2 Majik Signature envelope.".into(),
            )
        })?;
        verify_prior_v2_file(&prior_source, &prior_plan, &prior_envelope, stream)?;

        let mut next_options = options.clone();
        next_options.existing_envelope = Some(EnvelopeInputV2::Envelope(Box::new(prior_envelope)));
        self.sign_file_embedded_stream_v2(
            input_path,
            output_path,
            &next_options,
            context,
            stream,
            overwrite,
        )
    }

    /// Continue a detached V2 revision after verifying the prior native file path.
    ///
    /// The existingEnvelope option supplies the prior detached V2 MJKSIG sidecar;
    /// priorFilePath supplies the corresponding source document to verify.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_file_detached_stream_with_prior_v2(
        &mut self,
        input_path: impl AsRef<Path>,
        envelope_output_path: impl AsRef<Path>,
        prior_file_path: impl AsRef<Path>,
        options: &SignFileV2Options,
        context: &OpContext,
        stream: &mut StreamingFileOptions<'_>,
        overwrite: bool,
    ) -> Result<StreamingDetachedSignResultV2> {
        stream.validate()?;
        ensure_distinct_paths(input_path.as_ref(), envelope_output_path.as_ref())?;
        ensure_distinct_paths(prior_file_path.as_ref(), input_path.as_ref())?;
        ensure_distinct_paths(prior_file_path.as_ref(), envelope_output_path.as_ref())?;

        let prior_input = options.existing_envelope.as_ref().ok_or_else(|| {
            SignatureClientError::Invalid(
                "A detached V2 revision requires existingEnvelope for the prior V2 file.".into(),
            )
        })?;
        let prior_envelope = resolve_v2_envelope_input(prior_input)?;
        let prior_source = OpenedStreamFile::open(&prior_file_path, options.mime_type.as_deref())?;
        validate_stream_input_size(&prior_source, stream)?;
        let prior_plan =
            build_rewrite_plan_v2(&prior_source, stream.cancellation, options.force_fallback)?;
        verify_prior_v2_file(&prior_source, &prior_plan, &prior_envelope, stream)?;

        self.sign_file_detached_stream_v2(
            input_path,
            envelope_output_path,
            options,
            context,
            stream,
            overwrite,
        )
    }

    /// Sign native file paths into a V2 MJKSMAP manifest or V2 detached sidecars.
    ///
    /// Native paths are canonicalized with the same format-aware readers used by
    /// single-file V2 streaming. Only the bounded signature/map metadata is
    /// materialized; source file bytes are never collected into memory.
    pub fn sign_batch_detached_paths_stream_v2(
        &mut self,
        inputs: &[StreamingBatchPathInput],
        options: Option<&BatchSignOptionsV2>,
        context: &OpContext,
        streaming: &mut BatchStreamingFileOptions<'_>,
    ) -> Result<BatchSignResultV2> {
        let force_fallback = options.is_some_and(|value| value.force_fallback);
        let mut prepared =
            prepare_streaming_batch_with(inputs, streaming, |source, cancellation| {
                build_rewrite_plan_v2(source, cancellation, force_fallback)
            })?;
        let PreparedStreamingBatch {
            sources,
            metadata,
            readers,
        } = &mut prepared;

        let callback_panicked = Cell::new(false);
        let result = {
            let mut core_inputs = Vec::with_capacity(inputs.len());
            for ((path, total_bytes, mime_type), reader) in metadata.iter().zip(readers.iter_mut())
            {
                core_inputs.push(StreamingBatchFileInputV2 {
                    path: path.clone(),
                    reader,
                    total_bytes: Some(*total_bytes),
                    mime_type: mime_type.clone(),
                });
            }

            let mut progress_callback = streaming.on_progress.as_deref_mut();
            let mut guarded_progress = |progress: BatchStreamingProgressV2| {
                if let Some(callback) = progress_callback.as_deref_mut() {
                    let event = StreamingBatchProgress {
                        file_index: progress.index,
                        total_files: progress.total_files,
                        path: progress.path,
                        bytes_processed: progress.bytes_processed,
                        total_bytes: progress.total_bytes,
                    };
                    if catch_unwind(AssertUnwindSafe(|| callback(event))).is_err() {
                        callback_panicked.set(true);
                    }
                }
            };
            let mut core_streaming = BatchStreamingOptionsV2 {
                chunk_size: streaming.chunk_size,
                max_bytes_per_file: streaming.max_bytes_per_file,
                cancellation: streaming.cancellation,
                on_progress: Some(&mut guarded_progress),
            };

            self.sign_batch_detached_v2_stream(
                &mut core_inputs,
                options,
                &mut core_streaming,
                context,
            )
        };

        if callback_panicked.get() {
            return Err(SignatureClientError::Invalid(
                "The V2 streaming batch progress callback panicked; no batch result was returned"
                    .into(),
            ));
        }
        let result = result?;
        ensure_streaming_batch_sources_unchanged(sources)?;
        self.record_v2_native_batch_history(&result, context)?;
        self.emit_v2_native_batch_failures(&result);
        Ok(result)
    }

    /// Verify native file paths against a parsed V2 MJKSMAP using bounded readers.
    ///
    /// Independent expected signer keys are required unless allowEmbeddedSigners
    /// is explicitly enabled. Returned results include the V2 summary, missing
    /// manifest entries, and whether independent trusted keys were supplied.
    pub fn verify_v2_mjks_map_paths_stream(
        &mut self,
        map: &MajikSignatureMapV2,
        inputs: &[StreamingBatchPathInput],
        options: Option<&MjksMapStreamingVerifyOptionsV2>,
        context: &OpContext,
        streaming: &mut BatchStreamingFileOptions<'_>,
    ) -> Result<crate::mjks::MjksMapVerifyResultV2> {
        let defaults = MjksMapStreamingVerifyOptionsV2::default();
        let options = options.unwrap_or(&defaults);
        let has_trusted_keys = options
            .expected_signers
            .as_ref()
            .is_some_and(|signers| !signers.is_empty());
        let allow_embedded_signers = options.allow_embedded_signers;
        validate_batch_mime_type(options.mime_type.as_deref())?;
        if !has_trusted_keys && !allow_embedded_signers {
            return Err(SignatureClientError::Invalid(
                "V2 streaming MJKSMAP verification requires trusted expectedSigners unless allowEmbeddedSigners is explicitly enabled.".into(),
            ));
        }

        // A global MIME hint is a fallback only; a per-input override always wins.
        let effective_inputs: Vec<_> = inputs
            .iter()
            .cloned()
            .map(|mut input| {
                if input.mime_type.is_none() {
                    input.mime_type = options.mime_type.clone();
                }
                input
            })
            .collect();
        let mut prepared =
            prepare_streaming_batch_with(&effective_inputs, streaming, |source, cancellation| {
                build_rewrite_plan_v2(source, cancellation, options.force_fallback)
            })?;
        let PreparedStreamingBatch {
            sources,
            metadata,
            readers,
        } = &mut prepared;

        let callback_panicked = Cell::new(false);
        let result = {
            let mut core_inputs = Vec::with_capacity(inputs.len());
            for ((path, total_bytes, _mime_type), reader) in metadata.iter().zip(readers.iter_mut())
            {
                core_inputs.push(StreamingBatchVerifyInputV2 {
                    path: path.clone(),
                    reader,
                    total_bytes: Some(*total_bytes),
                });
            }

            let mut progress_callback = streaming.on_progress.as_deref_mut();
            let mut guarded_progress = |progress: BatchStreamingProgressV2| {
                if let Some(callback) = progress_callback.as_deref_mut() {
                    let event = StreamingBatchProgress {
                        file_index: progress.index,
                        total_files: progress.total_files,
                        path: progress.path,
                        bytes_processed: progress.bytes_processed,
                        total_bytes: progress.total_bytes,
                    };
                    if catch_unwind(AssertUnwindSafe(|| callback(event))).is_err() {
                        callback_panicked.set(true);
                    }
                }
            };
            let mut core_streaming = BatchStreamingOptionsV2 {
                chunk_size: streaming.chunk_size,
                max_bytes_per_file: streaming.max_bytes_per_file,
                cancellation: streaming.cancellation,
                on_progress: Some(&mut guarded_progress),
            };

            let core_options = options.core_options();
            self.verify_files_from_v2_mjksmap_stream(
                map,
                &mut core_inputs,
                Some(&core_options),
                &mut core_streaming,
            )
        };

        if callback_panicked.get() {
            return Err(SignatureClientError::Invalid(
                "The V2 MJKSMAP streaming progress callback panicked; no batch result was returned"
                    .into(),
            ));
        }
        let mut results = result?;
        enforce_required_algorithms(&mut results, options.required_algorithms.as_deref());
        ensure_streaming_batch_sources_unchanged(sources)?;

        for entry in &results {
            if let Some(verification) = entry.verification.as_ref() {
                crate::v2::record_v2_file_verification_history(self, verification, context, true);
            }
        }

        let mut covered = HashSet::with_capacity(inputs.len() + results.len());
        for input in inputs {
            covered.insert(normalize_and_validate_batch_path(&input.manifest_path)?);
        }
        for entry in &results {
            if let Some(original) = entry.relocated_from.as_deref() {
                covered.insert(normalize_and_validate_batch_path(original)?);
            }
        }
        let missing_from_batch = map
            .entries()
            .iter()
            .filter(|entry| !covered.contains(&entry.path))
            .map(|entry| entry.path.clone())
            .collect();

        Ok(crate::mjks::MjksMapVerifyResultV2 {
            summary: self.summarize_v2_batch_verification(&results),
            results,
            missing_from_batch,
            trusted_keys: has_trusted_keys,
        })
    }

    fn record_v2_native_batch_history(
        &mut self,
        result: &BatchSignResultV2,
        context: &OpContext,
    ) -> Result<()> {
        match result {
            BatchSignResultV2::Map { map, map_blob, .. } => {
                if let Some(entry) = map.entries().first() {
                    if let Some(signature) = entry.envelope.signatures.last() {
                        self.record_v2_native_batch_blob_history(
                            map_blob,
                            &signature.signer_id,
                            context,
                        );
                    }
                }
            }
            BatchSignResultV2::Separate { signatures, .. } => {
                for item in signatures {
                    let envelope = MajikSignatureEnvelopeV2::from_mjksig(&item.blob)?;
                    if let Some(signature) = envelope.signatures().last() {
                        self.record_v2_native_batch_blob_history(
                            &item.blob,
                            signature.signer_id(),
                            context,
                        );
                    }
                }
            }
        }
        Ok(())
    }

    fn record_v2_native_batch_blob_history(
        &mut self,
        blob: &[u8],
        fingerprint: &str,
        context: &OpContext,
    ) {
        let digest = bytes_to_base64(&Sha256::digest(blob));
        let mut note = OpNote::new(&digest, HistoryType::Sign, context.source);
        note.detached = true;
        note.signer_count = Some(1);
        self.note_history(Some(fingerprint), note, &digest, None);
    }

    fn emit_v2_native_batch_failures(&mut self, result: &BatchSignResultV2) {
        let failures = match result {
            BatchSignResultV2::Map { failures, .. }
            | BatchSignResultV2::Separate { failures, .. } => failures,
        };
        for failure in failures {
            self.emit_error(
                "signBatchDetachedPathsStreamV2",
                &SignatureClientError::Invalid(format!("{}: {}", failure.path, failure.error)),
            );
        }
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
                Some("V2 native-path streaming test"),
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

    fn temp_path(label: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "majik-v2-path-{label}-{}.bin",
            uuid::Uuid::new_v4()
        ))
    }

    #[test]
    fn embedded_v2_revision_uses_prior_native_path() {
        let prior = temp_path("prior");
        let prior_signed = temp_path("prior-signed");
        let next = temp_path("next");
        let next_signed = temp_path("next-signed");
        std::fs::write(&prior, b"initial V2 revision bytes").unwrap();
        std::fs::write(&next, b"updated V2 revision bytes").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let options = SignFileV2Options::default();
        let mut first_stream = StreamingFileOptions::default();
        client
            .sign_file_embedded_stream(
                &prior,
                &prior_signed,
                &options,
                &context,
                &mut first_stream,
                false,
            )
            .expect("initial embedded V2 signing");

        let mut revision_stream = StreamingFileOptions::default();
        client
            .sign_file_embedded_stream_with_prior_v2(
                &next,
                &next_signed,
                &prior_signed,
                &options,
                &context,
                &mut revision_stream,
                false,
            )
            .expect("embedded V2 revision from prior path");

        let mut verify_stream = StreamingFileOptions::default();
        let verification = client
            .verify_file_embedded_stream(&next_signed, None, &context, &mut verify_stream)
            .expect("verify embedded V2 revision");
        assert!(verification.valid, "{:?}", verification.reason);
        assert!(verification.revision_aware);
        assert!(verification.file_content_valid);

        for path in [prior, prior_signed, next, next_signed] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn detached_v2_revision_verifies_prior_native_path() {
        let prior = temp_path("detached-prior");
        let prior_sidecar = temp_path("detached-prior-sidecar");
        let next = temp_path("detached-next");
        let next_sidecar = temp_path("detached-next-sidecar");
        std::fs::write(&prior, b"initial detached V2 revision bytes").unwrap();
        std::fs::write(&next, b"updated detached V2 revision bytes").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let first_options = SignFileV2Options::default();
        let mut first_stream = StreamingFileOptions::default();
        client
            .sign_file_detached_stream(
                &prior,
                &prior_sidecar,
                &first_options,
                &context,
                &mut first_stream,
                false,
            )
            .expect("initial detached V2 signing");

        let revision_options = SignFileV2Options {
            existing_envelope: Some(EnvelopeInputV2::Mjksig(
                std::fs::read(&prior_sidecar).expect("read prior sidecar"),
            )),
            ..Default::default()
        };
        let mut revision_stream = StreamingFileOptions::default();
        client
            .sign_file_detached_stream_with_prior_v2(
                &next,
                &next_sidecar,
                &prior,
                &revision_options,
                &context,
                &mut revision_stream,
                false,
            )
            .expect("detached V2 revision from prior path");

        let mut verify_stream = StreamingFileOptions::default();
        let verification = client
            .verify_file_detached_stream(&next, &next_sidecar, None, &context, &mut verify_stream)
            .expect("verify detached V2 revision");
        assert!(verification.valid, "{:?}", verification.reason);
        assert!(verification.revision_aware);
        assert!(verification.file_content_valid);

        for path in [prior, prior_sidecar, next, next_sidecar] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn native_path_v2_batch_verification_honors_mime_and_fallback_options() {
        let fallback_file = temp_path("forced-fallback").with_extension("pdf");
        let mime_file = temp_path("mime-hint");
        std::fs::write(
            &fallback_file,
            b"opaque bytes carried through generic fallback",
        )
        .unwrap();
        std::fs::write(&mime_file, b"ordinary binary content").unwrap();

        let mut client = test_client();
        let context = OpContext::default();

        let fallback_inputs = vec![StreamingBatchPathInput {
            manifest_path: "forced-fallback.pdf".into(),
            source_path: fallback_file.clone(),
            mime_type: None,
        }];
        let sign_options = BatchSignOptionsV2 {
            force_fallback: true,
            ..Default::default()
        };
        let mut sign_stream = BatchStreamingFileOptions::default();
        let signed = client
            .sign_batch_detached_paths_stream_v2(
                &fallback_inputs,
                Some(&sign_options),
                &context,
                &mut sign_stream,
            )
            .expect("sign with forced fallback");
        let fallback_map = match signed {
            BatchSignResultV2::Map { map, .. } => map,
            BatchSignResultV2::Separate { .. } => panic!("expected MJKSMAP output"),
        };
        let verify_options = MjksMapStreamingVerifyOptionsV2 {
            allow_embedded_signers: true,
            force_fallback: true,
            ..Default::default()
        };
        let mut verify_stream = BatchStreamingFileOptions::default();
        let verified = client
            .verify_v2_mjks_map_paths_stream(
                &fallback_map,
                &fallback_inputs,
                Some(&verify_options),
                &context,
                &mut verify_stream,
            )
            .expect("verify with forced fallback");
        assert_eq!(verified.summary.verified, 1);

        let mime_inputs = vec![StreamingBatchPathInput {
            manifest_path: "mime-hint.bin".into(),
            source_path: mime_file.clone(),
            mime_type: None,
        }];
        let mut sign_stream = BatchStreamingFileOptions::default();
        let signed = client
            .sign_batch_detached_paths_stream_v2(
                &mime_inputs,
                Some(&BatchSignOptionsV2::default()),
                &context,
                &mut sign_stream,
            )
            .expect("sign ordinary binary input");
        let mime_map = match signed {
            BatchSignResultV2::Map { map, .. } => map,
            BatchSignResultV2::Separate { .. } => panic!("expected MJKSMAP output"),
        };
        let global_mime_options = MjksMapStreamingVerifyOptionsV2 {
            allow_embedded_signers: true,
            mime_type: Some("application/pdf".into()),
            ..Default::default()
        };
        let mut mime_stream = BatchStreamingFileOptions::default();
        let mime_error = client
            .verify_v2_mjks_map_paths_stream(
                &mime_map,
                &mime_inputs,
                Some(&global_mime_options),
                &context,
                &mut mime_stream,
            )
            .expect_err("global MIME hint should select the PDF handler");
        assert!(mime_error
            .to_string()
            .contains("The input is not a PDF file"));

        let explicit_mime_inputs = vec![StreamingBatchPathInput {
            mime_type: Some("application/octet-stream".into()),
            ..mime_inputs[0].clone()
        }];
        let mut explicit_stream = BatchStreamingFileOptions::default();
        let explicit_verified = client
            .verify_v2_mjks_map_paths_stream(
                &mime_map,
                &explicit_mime_inputs,
                Some(&global_mime_options),
                &context,
                &mut explicit_stream,
            )
            .expect("per-input MIME override should take precedence over the global hint");
        assert_eq!(explicit_verified.summary.verified, 1);

        for path in [fallback_file, mime_file] {
            let _ = std::fs::remove_file(path);
        }
    }

    #[test]
    fn native_path_v2_batch_map_sign_and_verify_round_trip() {
        let first = temp_path("batch-first");
        let second = temp_path("batch-second");
        std::fs::write(&first, b"first V2 batch path file").unwrap();
        std::fs::write(&second, b"second V2 batch path file").unwrap();

        let mut client = test_client();
        let context = OpContext::default();
        let inputs = vec![
            StreamingBatchPathInput {
                manifest_path: "first.bin".into(),
                source_path: first.clone(),
                mime_type: None,
            },
            StreamingBatchPathInput {
                manifest_path: "second.bin".into(),
                source_path: second.clone(),
                mime_type: None,
            },
        ];

        let mut signing_stream = BatchStreamingFileOptions::default();
        let signed = client
            .sign_batch_detached_paths_stream_v2(
                &inputs,
                Some(&BatchSignOptionsV2::default()),
                &context,
                &mut signing_stream,
            )
            .expect("V2 native-path MJKSMAP signing");
        let map = match signed {
            BatchSignResultV2::Map { map, failures, .. } => {
                assert!(failures.is_empty());
                map
            }
            BatchSignResultV2::Separate { .. } => {
                panic!("default V2 batch mode should create MJKSMAP")
            }
        };

        let options = MjksMapStreamingVerifyOptionsV2 {
            allow_embedded_signers: true,
            required_algorithms: Some(vec!["classic:ed25519".into(), "pq:ml-dsa-87".into()]),
            ..Default::default()
        };
        let mut verify_stream = BatchStreamingFileOptions::default();
        let verified = client
            .verify_v2_mjks_map_paths_stream(
                &map,
                &inputs,
                Some(&options),
                &context,
                &mut verify_stream,
            )
            .expect("V2 native-path MJKSMAP verification");
        assert_eq!(verified.results.len(), 2);
        assert!(verified.results.iter().all(|entry| {
            entry
                .verification
                .as_ref()
                .is_some_and(|verification| verification.valid)
        }));
        assert_eq!(verified.summary.verified, 2);
        assert!(verified.missing_from_batch.is_empty());
        assert!(!verified.trusted_keys);

        let mismatched_policy = MjksMapStreamingVerifyOptionsV2 {
            allow_embedded_signers: true,
            required_algorithms: Some(vec!["pq:ml-dsa-87".into()]),
            ..Default::default()
        };
        let mut mismatch_stream = BatchStreamingFileOptions::default();
        let rejected = client
            .verify_v2_mjks_map_paths_stream(
                &map,
                &inputs,
                Some(&mismatched_policy),
                &context,
                &mut mismatch_stream,
            )
            .expect("algorithm-policy mismatch should be returned as verification results");
        assert_eq!(rejected.summary.invalid, 2);
        assert!(rejected.results.iter().all(|entry| {
            entry.status == FileVerifyStatusV2::Invalid
                && entry.reason.as_deref()
                    == Some("Signature algorithm set does not satisfy the required policy")
        }));

        for path in [first, second] {
            let _ = std::fs::remove_file(path);
        }
    }
}
