//! Integration coverage for the Rust client's Majik Signature core 2.3.0 alignment.

use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature::protocol::v1::signature::MajikSignature as V1Signature;
use majik_signature::{
    CommitmentVerificationOutput, DigestVerificationOutput, ExpectedSignerInput,
    MajikSignature as SignatureCore, MajikSignatureRecordInput, SignatureDigestInput,
    SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
};
use majik_signature_client::SignatureClient;

fn test_key() -> MajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())
        .expect("generate test mnemonic");
    MajikKey::create(
        &mnemonic,
        "client-core-2.3.0-test-passphrase",
        Some("Core 2.3.0 alignment test"),
        &MajikKeyCreateOptions::default(),
    )
    .expect("create test Majik Key")
}

#[test]
fn client_parses_v1_and_v2_json_base64_and_cbor_records() {
    let key = test_key();
    let content = b"Majik Signature client core 2.3.0 alignment";
    let v1 = V1Signature::sign(content, &key, None).expect("create V1 record");
    let v2 = SignatureCore::sign(content, &key, None).expect("create V2 record");
    let client = SignatureClient::in_memory();

    let v1_json = serde_json::to_string(&v1.to_json()).expect("serialize V1 JSON");
    let v2_json = serde_json::to_string(&v2.to_json()).expect("serialize V2 JSON");

    let parsed_v1_json = client
        .parse_versioned_signature_str(&v1_json)
        .expect("parse raw V1 JSON");
    let parsed_v2_json = client
        .parse_versioned_signature_str(&v2_json)
        .expect("parse raw V2 JSON");
    assert!(matches!(parsed_v1_json, MajikSignatureRecordInput::V1(_)));
    assert!(matches!(parsed_v2_json, MajikSignatureRecordInput::V2(_)));

    let parsed_v1_base64 = client
        .deserialize_versioned_signature(&v1.serialize().expect("serialize V1 Base64"))
        .expect("parse V1 Base64");
    let parsed_v2_base64 = client
        .deserialize_versioned_signature(&v2.serialize().expect("serialize V2 Base64"))
        .expect("parse V2 Base64");
    assert!(matches!(parsed_v1_base64, MajikSignatureRecordInput::V1(_)));
    assert!(matches!(parsed_v2_base64, MajikSignatureRecordInput::V2(_)));

    let parsed_v1_cbor = client
        .parse_versioned_signature_cbor(&v1.to_cbor().expect("encode V1 CBOR"))
        .expect("parse V1 CBOR");
    let parsed_v2_cbor = client
        .parse_versioned_signature_cbor(&v2.to_cbor().expect("encode V2 CBOR"))
        .expect("parse V2 CBOR");
    assert!(matches!(parsed_v1_cbor, MajikSignatureRecordInput::V1(_)));
    assert!(matches!(parsed_v2_cbor, MajikSignatureRecordInput::V2(_)));

    assert_eq!(client.get_signature_protocol_version(&parsed_v1_json), 1);
    assert_eq!(client.get_signature_protocol_version(&parsed_v2_json), 2);

    let v1_value = serde_json::to_value(v1.to_json()).expect("convert V1 JSON");
    let v2_value = serde_json::to_value(v2.to_json()).expect("convert V2 JSON");
    assert!(matches!(
        client
            .parse_versioned_signature(&v1_value)
            .expect("parse V1 value"),
        MajikSignatureRecordInput::V1(_)
    ));
    assert!(matches!(
        client
            .parse_versioned_signature(&v2_value)
            .expect("parse V2 value"),
        MajikSignatureRecordInput::V2(_)
    ));
}

#[test]
fn client_commitment_and_digest_wrappers_preserve_protocol_types() {
    let key = test_key();
    let content = b"Versioned commitment and digest verification";
    let v1 = V1Signature::sign(content, &key, None).expect("create V1 record");
    let v2 = SignatureCore::sign(content, &key, None).expect("create V2 record");
    let client = SignatureClient::in_memory();

    let v1_trust = ExpectedSignerInput::V1(
        V1Signature::public_keys_from_majik_key(&key).expect("derive V1 trusted keys"),
    );
    let v2_trust = ExpectedSignerInput::V2(
        SignatureCore::expected_signer_from_key(&key).expect("derive V2 trusted signer"),
    );
    let v1_input = MajikSignatureRecordInput::V1(v1.clone());
    let v2_input = MajikSignatureRecordInput::V2(v2.clone());

    let v1_commitment = client
        .verify_versioned_commitment(&v1_input, &v1_trust, None)
        .expect("verify V1 commitment");
    let v2_commitment = client
        .verify_versioned_commitment(&v2_input, &v2_trust, None)
        .expect("verify V2 commitment");
    assert!(matches!(v1_commitment, CommitmentVerificationOutput::V1(_)));
    assert!(matches!(v2_commitment, CommitmentVerificationOutput::V2(_)));

    let v1_digest = SignatureDigestInput::V1(v1.content_hash().to_string());
    let v2_digest = SignatureDigestInput::V2(v2.content_hash().expect("get V2 digest"));
    let v1_result = client
        .verify_versioned_digest(&v1_digest, &v1_input, &v1_trust, None, None)
        .expect("verify V1 digest");
    let v2_result = client
        .verify_versioned_digest(&v2_digest, &v2_input, &v2_trust, None, None)
        .expect("verify V2 digest");
    assert!(matches!(v1_result, DigestVerificationOutput::V1(_)));
    assert!(matches!(v2_result, DigestVerificationOutput::V2(result) if result.commitment_only));
}

#[test]
fn client_rejects_empty_unsupported_and_malformed_versioned_inputs() {
    let client = SignatureClient::in_memory();

    assert!(client.parse_versioned_signature_str("").is_err());
    assert!(client.parse_versioned_signature_str("   ").is_err());
    assert!(client.parse_versioned_signature_str("not-base64").is_err());
    assert!(client.parse_versioned_signature_cbor(&[]).is_err());

    // A CBOR map declaring V2 but omitting its required record fields must
    // fail through the V2 parser, never be retried as a legacy V1 record.
    let incomplete_v2_cbor = [0xa1, 0x67, b'v', b'e', b'r', b's', b'i', b'o', b'n', 0x02];
    assert!(client
        .parse_versioned_signature_cbor(&incomplete_v2_cbor)
        .is_err());

    let unsupported = serde_json::json!({"version": 3});
    let missing_version = serde_json::json!({"signerId": "legacy-without-version"});
    assert!(client.parse_versioned_signature(&unsupported).is_err());
    assert!(client.parse_versioned_signature(&missing_version).is_err());

    assert!(client
        .parse_versioned_signature_str(r#"{"version":2,"signerId":"malformed-v2"}"#)
        .is_err());
}

#[test]
fn rust_client_default_profile_is_the_core_hybrid_standard_preset() {
    let client_algorithms = majik_signature_client::majik_signature::DEFAULT_SIGNATURE_ALGORITHMS;
    assert_eq!(
        client_algorithms,
        SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS
    );
}
