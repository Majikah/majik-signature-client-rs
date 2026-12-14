use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use majik_file::{
    MajikFile, MajikFileCreateOptions, MajikFileCreationResult, MajikFileFormatVersion,
    MajikFileV4, MjkbV4DistributionMode,
};
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature_client::file_identity::{
    decrypt_envelope, encrypt_envelope, identity_from_key,
};
use majik_signature_client::ipc::dto::{
    EncryptSignRoomFileArgs, SignRoomPublicEncryptionIdentityDto, SignRoomPublicRecipientDto,
};
use majik_signature_client::ipc::input::FileInput;
use majik_signature_client::ipc::ops::encrypt_signroom_file;
use majik_signature_client::stamps::{
    CreateStamp, MajikSignatureStamp, StampAssetKind, StampJson,
};

fn account(label: &str) -> MajikKey {
    let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())
        .expect("generate test mnemonic");
    MajikKey::create(
        &mnemonic,
        "test-only-passphrase",
        Some(label),
        &MajikKeyCreateOptions::default(),
    )
    .expect("create test account")
}

fn encryption_identity(account: &MajikKey) -> SignRoomPublicEncryptionIdentityDto {
    let identity = majik_file::majik_key_to_encryption_identity(account)
        .expect("build public encryption identity");
    SignRoomPublicEncryptionIdentityDto {
        fingerprint: identity.fingerprint,
        public_key: identity.public_key,
        ml_kem_public_key: BASE64.encode(identity.ml_kem_public_key),
    }
}

#[test]
fn log_envelopes_create_v4_and_round_trip() {
    let account = account("Majik File V4 envelope test");
    let identity = identity_from_key(&account).expect("build decryption identity");
    let plaintext = b"encrypted history data";

    let envelope = encrypt_envelope(
        plaintext,
        &identity,
        Some("history.txt"),
        Some("text/plain"),
    )
    .expect("encrypt V4 envelope");

    assert_eq!(envelope.format_version, 4);
    assert!(!envelope.record_id.is_empty());
    assert!(envelope.file_json.is_none());

    let binary = BASE64
        .decode(&envelope.data_base64)
        .expect("decode envelope bytes");
    assert_eq!(binary.get(4), Some(&4));
    assert_eq!(
        decrypt_envelope(&envelope.data_base64, &identity).expect("decrypt envelope"),
        plaintext
    );
}

#[test]
fn stamps_create_v4_and_restore_legacy_v3_file_json() {
    let account = account("Majik File V4 stamp test");
    let identity = identity_from_key(&account).expect("build decryption identity");
    let plaintext = b"stamp image/audio/text asset";

    let stamp = MajikSignatureStamp::create(CreateStamp {
        data: plaintext.to_vec(),
        identity: &identity,
        kind: StampAssetKind::Text,
        name: "Test stamp".to_owned(),
        mime_type: Some("text/plain".to_owned()),
        id: None,
    })
    .expect("create V4 stamp");

    let stamp_json = stamp.to_json();
    assert!(stamp_json.file_json.is_none());
    assert_eq!(stamp.decrypt_content(&identity).expect("decrypt V4 stamp"), plaintext);

    let persisted = serde_json::to_value(&stamp_json).expect("serialize V4 stamp");
    assert!(persisted.get("fileJson").is_none());
    let restored_json: StampJson =
        serde_json::from_value(persisted).expect("restore V4 stamp JSON");
    let restored = MajikSignatureStamp::from_json(restored_json).expect("hydrate V4 stamp");
    assert_eq!(
        restored.decrypt_content(&identity).expect("decrypt restored stamp"),
        plaintext
    );

    // Explicit V3 creation exercises the legacy fileJson compatibility path.
    let mut legacy_options = MajikFileCreateOptions::new(
        plaintext.to_vec(),
        identity.fingerprint.clone(),
        &identity,
    );
    legacy_options.original_name = Some("legacy-stamp.txt".to_owned());
    legacy_options.mime_type = Some("text/plain".to_owned());
    let legacy = MajikFile::create_with_format(
        legacy_options,
        MajikFileFormatVersion::V3,
    )
    .expect("create legacy V3 fixture");
    let legacy_file = match legacy {
        MajikFileCreationResult::Legacy { file, .. } => *file,
        MajikFileCreationResult::V4(_) => panic!("explicit V3 creation returned V4"),
    };
    let legacy_file_json = legacy_file.to_json().expect("legacy JSON metadata");
    let legacy_id = legacy_file_json.id.clone();
    let legacy_stamp_json = StampJson {
        id: legacy_id,
        kind: StampAssetKind::Text,
        name: "Legacy stamp".to_owned(),
        mime_type: Some("text/plain".to_owned()),
        size_bytes: legacy_file_json.size_original,
        fingerprint: identity.fingerprint.clone(),
        data: BASE64.encode(legacy_file.to_mjkb().expect("legacy binary")),
        timestamp: legacy_file_json
            .timestamp
            .clone()
            .unwrap_or_else(|| "2026-01-01T00:00:00.000Z".to_owned()),
        last_update: legacy_file_json
            .last_update
            .clone()
            .unwrap_or_else(|| "2026-01-01T00:00:00.000Z".to_owned()),
        file_json: Some(legacy_file_json),
    };
    let serialized = serde_json::to_value(&legacy_stamp_json).expect("serialize legacy stamp");
    let restored_json: StampJson =
        serde_json::from_value(serialized).expect("deserialize legacy fileJson");
    assert!(restored_json.file_json.is_some());
    let restored_legacy =
        MajikSignatureStamp::from_json(restored_json).expect("restore legacy V3 stamp");
    assert_eq!(
        restored_legacy
            .decrypt_content(&identity)
            .expect("decrypt legacy V3 stamp"),
        plaintext
    );
}

#[test]
fn signroom_encrypts_one_shared_v4_container_for_all_pinned_recipients() {
    let owner = account("SignRoom V4 owner");
    let recipient = account("SignRoom V4 recipient");
    let owner = encryption_identity(&owner);
    let recipient = encryption_identity(&recipient);
    let plaintext = b"SignRoom contract document";

    let result = encrypt_signroom_file(EncryptSignRoomFileArgs {
        input: FileInput::Bytes {
            data: BASE64.encode(plaintext),
            name: Some("contract.pdf".to_owned()),
            mime_type: Some("application/pdf".to_owned()),
        },
        owner,
        recipients: vec![SignRoomPublicRecipientDto {
            fingerprint: recipient.fingerprint,
            public_key: recipient.public_key,
            ml_kem_public_key: recipient.ml_kem_public_key,
        }],
        output: None,
    })
    .expect("encrypt SignRoom V4 file");

    assert!(!result.record_id.is_empty());
    let binary = BASE64
        .decode(result.file.data.expect("inline encrypted output"))
        .expect("decode MJKB output");
    assert_eq!(binary.get(4), Some(&4));
    let metadata = MajikFileV4::inspect(&binary).expect("inspect V4 metadata");
    assert_eq!(metadata.payload.mode, MjkbV4DistributionMode::Shared);
    assert_eq!(metadata.payload.recipients.len(), 2);
    assert_eq!(result.original_name, "contract.pdf");
    assert_eq!(result.content_type, "application/pdf");
    assert_eq!(result.size_bytes, binary.len());
}
