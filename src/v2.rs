//! V2-first client operations for the algorithm-agile Majik Signature protocol.
//!
//! The legacy methods in `signing` and `files` remain bound to the V1 record
//! implementation for compatibility. This module exposes the current V2
//! record, trusted-signer, file-envelope and integrity operations without
//! flattening algorithm IDs or tagged hashes into the legacy V1 shape.

use jiff::Timestamp;
use majik_key::{KeyId, MajikKey};
use majik_signature::protocol::v2::types::{IntegrityResultV2, MultiSigEnvelopeV2JSON};
use majik_signature::{
    CanSignResultV2, EnvelopeInfoV2, EnvelopeInputV2, ExpectedSignerV2, FileVerificationV2,
    MajikSignature as SignatureCore, MajikSignatureRecordInput, MajikSignatureRecordV2,
    MajikSignatureV2JSON, SealInfoV2, SignFileDetachedV2Result, SignFileV2Options,
    SignFileV2Result, SignOptionsV2, SignatoriesFilterV2, SignatoriesResultV2, SignerKeyEntry,
    VerificationOutput, VerificationResultV2, VerifyFileV2Options,
};
use serde::Serialize;
use serde_json::Value;

use crate::client::SignatureClient;
use crate::contacts::majik_contact::MajikContact;
use crate::error::{Result, SignatureClientError};
use crate::signing::OpContext;

/// The default current V2 profile. KEM and key-agreement keys are not signing
/// keys and are never selected implicitly.
const DEFAULT_V2_ALGORITHMS: [&str; 2] = ["classic:ed25519", "pq:ml-dsa-87"];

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

/// Result of signing content using the current V2 protocol.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SignV2Result {
    /// Versioned V2 record, preserving every key ID, signature and tagged hash.
    pub signature: MajikSignatureV2JSON,
    pub signer_id: String,
    pub content_hash: majik_signature::MajikHashJSON,
    pub timestamp: String,
    pub content_type: Option<String>,
}

fn selected_algorithms(algorithms: Option<&[String]>) -> Vec<String> {
    algorithms.map(|items| items.to_vec()).unwrap_or_else(|| {
        DEFAULT_V2_ALGORITHMS
            .iter()
            .map(|item| (*item).to_string())
            .collect()
    })
}

fn required_key_ids(algorithms: &[String]) -> Result<Vec<KeyId>> {
    if algorithms.is_empty() {
        return Err(SignatureClientError::Invalid(
            "At least one V2 signature algorithm must be selected.".into(),
        ));
    }
    algorithms
        .iter()
        .map(|algorithm| {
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
    algorithms: &[String],
) -> Result<ExpectedSignerV2> {
    let projection = contact
        .to_expected_signer_v2(algorithms)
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

impl SignatureClient {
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
        let algorithms = selected_algorithms(algorithms);
        let mut output = Vec::with_capacity(refs.len());
        for signer in refs {
            let expected = match signer {
                SignerRefV2::Expected(value) => value.clone(),
                SignerRefV2::Key(key) => {
                    SignatureCore::expected_signer_from_key_with_algorithms(key, &algorithms)?
                }
                SignerRefV2::Contact(id) => {
                    let contacts = self.shared.lock_contacts()?;
                    let contact = contacts.get_contact(id).ok_or_else(|| {
                        SignatureClientError::Invalid(format!("Contact not found: \"{id}\""))
                    })?;
                    contact_expected_signer(contact, &algorithms)?
                }
            };
            output.push(expected);
        }
        Ok(output)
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
        let (record, _) = self.report("signV2", signed)?;
        let signature = record.to_json();
        Ok(SignV2Result {
            signer_id: signature.signer_id.clone(),
            content_hash: signature.content_hash.clone(),
            timestamp: signature.timestamp.clone(),
            content_type: signature.content_type.clone(),
            signature,
        })
    }

    /// Verify a V2 record with an independently trusted, algorithm-tagged signer.
    pub fn verify_v2(
        &self,
        content: &[u8],
        signature: &MajikSignatureRecordV2,
        expected_signer: &ExpectedSignerV2,
        now: Option<Timestamp>,
    ) -> Result<VerificationResultV2> {
        Ok(signature.verify(content, expected_signer, now)?)
    }

    /// Parse a JSON record by its declared version. Malformed V2 records are
    /// never retried as V1.
    pub fn parse_versioned_signature(&self, value: &Value) -> Result<MajikSignatureRecordInput> {
        Ok(SignatureCore::from_json_value(value)?)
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

    /// Sign a file and embed a V2 CBOR envelope. Format selection and optional
    /// signer/policy allowlists are handled by Majik Signature core.
    pub fn sign_file_v2(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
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
        self.report("signFileV2", signed).map(|(result, _)| result)
    }

    /// Create a detached V2 MJKSIG sidecar without mutating the source file.
    pub fn sign_file_detached_v2(
        &mut self,
        file: &[u8],
        options: &SignFileV2Options,
        ctx: &OpContext,
    ) -> Result<SignFileDetachedV2Result> {
        let algorithms = selected_algorithms(options.algorithms.as_deref());
        let required_keys = required_key_ids(&algorithms)?;
        let signed = self.with_signing_key_for_key_ids(
            ctx.account_id.as_deref(),
            true,
            &required_keys,
            |key| Ok(SignatureCore::sign_file_detached(file, key, Some(options))?),
        );
        self.report("signFileDetachedV2", signed)
            .map(|(result, _)| result)
    }

    /// Verify detached V2 evidence against independently trusted signers.
    pub fn verify_file_detached_v2(
        &self,
        file: &[u8],
        envelope: &EnvelopeInputV2,
        options: Option<&VerifyFileV2Options>,
    ) -> Result<FileVerificationV2> {
        Ok(SignatureCore::verify_file_detached(
            file, envelope, options,
        )?)
    }

    /// Verify an embedded V2 file. Supply trusted expected signers wherever
    /// identity must be independently established; enabling embedded signer
    /// keys only verifies against self-asserted keys.
    pub fn verify_file_v2(
        &self,
        file: &[u8],
        options: Option<&VerifyFileV2Options>,
    ) -> Result<FileVerificationV2> {
        Ok(SignatureCore::verify_file(file, options)?)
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
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_v2_profile_selects_only_ed25519_and_ml_dsa() {
        let algorithms = selected_algorithms(None);
        assert_eq!(
            algorithms,
            vec!["classic:ed25519".to_string(), "pq:ml-dsa-87".to_string()]
        );

        let key_ids = required_key_ids(&algorithms).expect("default algorithms are registered");
        assert_eq!(key_ids, vec![KeyId::Ed25519, KeyId::MlDsa87]);
    }

    #[test]
    fn v2_profile_rejects_empty_or_unregistered_algorithms() {
        assert!(required_key_ids(&[]).is_err());
        assert!(required_key_ids(&["not-a-registered-algorithm".to_string()]).is_err());
    }
}
