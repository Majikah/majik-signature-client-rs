use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use majik_file::{
    MajikFile, MajikFileCreateOptions, MajikFileCreationResult, MajikFileDecryptIdentity,
    MajikFileFormatVersion, MajikFileV4, MjkbV4DistributionMode, DEFAULT_CIPHER_ALG,
    DEFAULT_KEM_ALG, FILE_KIND, FILE_SCHEMA_VERSION,
};
use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};
use majik_signature_client::file_identity::{
    decrypt_envelope, encrypt_envelope, identity_from_key, MajikFileRecordJson,
};
use majik_signature_client::ipc::dto::{
    EncryptSignRoomFileArgs, SignRoomPublicEncryptionIdentityDto, SignRoomPublicRecipientDto,
};
use majik_signature_client::ipc::input::FileInput;
use majik_signature_client::ipc::ops::encrypt_signroom_file;
use majik_signature_client::stamps::{CreateStamp, MajikSignatureStamp, StampAssetKind, StampJson};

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

    let binary = BASE64
        .decode(&envelope.data_base64)
        .expect("decode envelope bytes");
    assert_eq!(binary.get(4), Some(&4));
    let metadata = MajikFileV4::inspect(&binary).expect("inspect V4 metadata");
    let file_json = &envelope.file_json;
    assert_eq!(file_json.id, envelope.record_id);
    assert_eq!(file_json.schema_version, FILE_SCHEMA_VERSION);
    assert_eq!(file_json.kind, FILE_KIND);
    assert_eq!(file_json.user_id, identity.fingerprint);
    assert_eq!(file_json.original_name.as_deref(), Some("history.txt"));
    assert_eq!(file_json.mime_type.as_deref(), Some("text/plain"));
    assert_eq!(file_json.size_original, plaintext.len() as u64);
    assert_eq!(file_json.size_stored, binary.len() as u64);
    assert_eq!(
        file_json.file_hash,
        "f3df00bd41dceae05809a7baea27f226b411bb04f9c04916caa90e1e378931e4"
    );
    assert_eq!(
        file_json.encryption_iv,
        metadata
            .encoded
            .header
            .nonce_base
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    );
    assert_eq!(file_json.participants, vec![identity.public_key.clone()]);
    assert_eq!(file_json.kem_alg, DEFAULT_KEM_ALG);
    assert_eq!(file_json.cipher_alg, DEFAULT_CIPHER_ALG);
    assert_eq!(
        file_json.compression_alg.as_deref(),
        metadata
            .payload
            .stream
            .compression_applied
            .then_some("zstd")
    );
    assert!(file_json.timestamp.is_some());
    assert_eq!(file_json.timestamp, file_json.last_update);
    assert!(file_json.signature.is_none());

    let serialized = serde_json::to_value(file_json).expect("serialize MajikFile JSON");
    assert_eq!(serialized["schema_version"], FILE_SCHEMA_VERSION);
    assert_eq!(serialized["kind"], "file");
    assert_eq!(serialized["user_id"], identity.fingerprint);
    assert!(serialized.get("formatVersion").is_none());
    if metadata.payload.stream.compression_applied {
        assert_eq!(serialized["compression_alg"], "zstd");
    } else {
        assert!(serialized.get("compression_alg").is_none());
    }
    assert!(serialized.get("compression_level").is_none());

    // Deserialize the actual JSON shape before following the TS
    // MajikFile.fromJSON(..., binary) hydration path.
    let restored_record: MajikFileRecordJson =
        serde_json::from_value(serialized).expect("deserialize MajikFile JSON");
    let mut restored_file = MajikFile::from_json(restored_record.into(), Some(binary.clone()))
        .expect("restore V4 binary from the full JSON record");
    restored_file
        .decrypt_hydrate(MajikFileDecryptIdentity::from(&identity), None)
        .expect("hydrate decrypted V4 file");
    assert_eq!(restored_file.decrypted_file(), Some(plaintext.as_slice()));
    restored_file.secure_lock();
    assert!(!restored_file.has_decrypted_file());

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
    let stamp_file_json = stamp_json.file_json.as_ref().expect("full V4 fileJson");
    assert_eq!(stamp_file_json.id, stamp.id());
    assert_eq!(stamp_file_json.schema_version, FILE_SCHEMA_VERSION);
    assert_eq!(stamp_file_json.kind, FILE_KIND);
    assert_eq!(stamp_file_json.size_original, plaintext.len() as u64);
    assert_eq!(
        stamp_file_json.file_hash,
        "2e9ac2c338bf4d87ce4eacdc75cc9e644d6e8473a19d2e5edcba293f377e23eb"
    );
    assert_eq!(
        stamp.decrypt_content(&identity).expect("decrypt V4 stamp"),
        plaintext
    );

    let persisted = serde_json::to_value(&stamp_json).expect("serialize V4 stamp");
    assert_eq!(persisted["fileJson"]["schema_version"], FILE_SCHEMA_VERSION);
    assert_eq!(persisted["fileJson"]["kind"], "file");
    assert_eq!(persisted["fileJson"]["id"], stamp.id());

    let stamp_record: MajikFileRecordJson = serde_json::from_value(persisted["fileJson"].clone())
        .expect("deserialize stamp MajikFile JSON");
    let stamp_binary = BASE64
        .decode(&stamp_json.data)
        .expect("decode stamp MJKB bytes");
    let mut hydrated_stamp_file = MajikFile::from_json(stamp_record.into(), Some(stamp_binary))
        .expect("restore stamp V4 binary from its fileJson");
    hydrated_stamp_file
        .decrypt_hydrate(MajikFileDecryptIdentity::from(&identity), None)
        .expect("hydrate stamp V4 plaintext");
    assert_eq!(
        hydrated_stamp_file.decrypted_file(),
        Some(plaintext.as_slice())
    );

    let restored_json: StampJson =
        serde_json::from_value(persisted).expect("restore V4 stamp JSON");
    let restored = MajikSignatureStamp::from_json(restored_json).expect("hydrate V4 stamp");
    assert_eq!(
        restored
            .decrypt_content(&identity)
            .expect("decrypt restored stamp"),
        plaintext
    );

    // Explicit V3 creation exercises the legacy fileJson compatibility path.
    let mut legacy_options =
        MajikFileCreateOptions::new(plaintext.to_vec(), identity.fingerprint.clone(), &identity);
    legacy_options.original_name = Some("legacy-stamp.txt".to_owned());
    legacy_options.mime_type = Some("text/plain".to_owned());
    let legacy = MajikFile::create_with_format(legacy_options, MajikFileFormatVersion::V3)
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
        file_json: Some(legacy_file_json.into()),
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
    assert_eq!(result.file_json.id, result.record_id);
    assert_eq!(result.file_json.schema_version, FILE_SCHEMA_VERSION);
    assert_eq!(result.file_json.kind, FILE_KIND);
    assert_eq!(
        result.file_json.original_name.as_deref(),
        Some("contract.pdf")
    );
    assert_eq!(
        result.file_json.mime_type.as_deref(),
        Some("application/pdf")
    );
    assert_eq!(result.file_json.size_original, plaintext.len() as u64);
    assert_eq!(result.file_json.size_stored, binary.len() as u64);
    assert_eq!(result.file_json.participants.len(), 2);
    assert_eq!(
        result.file_json.file_hash,
        "7fc11600538c631b69120525b37cd92f5187edc6f99354b4895063e6faf963c3"
    );
    assert_eq!(result.original_name, "contract.pdf");
    assert_eq!(result.content_type, "application/pdf");
    assert_eq!(result.size_bytes, binary.len());
}
