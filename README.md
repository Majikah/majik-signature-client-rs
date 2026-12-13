# Majik Signature Client

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-signature-client?logo=rust)](https://crates.io/crates/majik-signature) ![crates downloads](https://img.shields.io/crates/d/majik-signature-client?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature-client)](https://badge.socket.dev/cargo/package/majik-signature-client) [![Documentation](https://docs.rs/majik-signature-client/badge.svg)](https://docs.rs/majik-signature-client) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.92%2B-D34516)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature Client** is the high-level Rust application client for `MajikSignature`. It composes `majik-key-client` through a `KeyClient<SigHooks>` owned by `SignatureClient`; it does not inherit from or extend `MajikKeyClient`.

The client combines key-account lifecycle access (`keys()` / `keys_mut()`) with the signature-specific contact directory, stamps, logs, preferences, file operations, and native streaming adapters. It is the Rust counterpart of the TypeScript [@majikah/majik-signature-client](https://www.npmjs.com/package/@majikah/majik-signature-client).

## Core Capabilities

* **Integrated Key & Account Management**: Exposes the composed `KeyClient<SigHooks>` for account lifecycle and cryptographic unlocking operations.
* **Contact & Group Directory**: Utilizes `MajikContactManager` for full contact CRUD operations, including system/user groups, favorites, and blocked lists.
* **Post-Quantum Signing & Verification**: Provides file signing, detached signing, batch operations, and verification, with public-key resolution from the internal contact directory or active keystore.
* **Multi-sig & Envelope Sealing**: Built-in support for restricted allowlists (`expectedSigners`), multi-sig pending states, and cryptographic sealing to prevent further modifications to a file.
* **Encrypted Stamp Assets**: Uses `MajikSignatureStampManager` to securely create, encrypt, and manage reusable assets bound to the user's ML-KEM keys.
* **Data Backup & Restore**: Export and hydration capabilities for contacts, stamps, and user preferences utilizing `MajikCompressedJSON`.

---

## Versioned V2 signature operations

The client provides an explicit V2-first API surface under the `v2` module and as suffixed methods on `SignatureClient`. These methods use the V2 core facade from `majik-signature 2.2.0`, preserve namespaced key identifiers and tagged hash values, and do not flatten signer records into the legacy Ed25519 / ML-DSA-only representation.

The default V2 signing profile is **Ed25519 + ML-DSA-87**. Callers may select other registered signature algorithms through the V2 options. Only signing key families are accepted; KEM and key-agreement identifiers are not used as signature algorithms. When building a signer from a contact without an explicit algorithm subset, the client selects every registered signature algorithm present on that contact; this keeps contact projection crypto-agile without selecting KEM, key-agreement, or wallet keys.

```rust
use majik_signature::{SignFileV2Options, SignOptionsV2};
use majik_signature_client::{OpContext, SignatureClient};

let mut client = SignatureClient::in_memory();

// The account must already exist and be unlocked in the composed key client.
let signed = client.sign_v2(
    b"Content to sign",
    Some(&SignOptionsV2::default()),
    &OpContext::default(),
)?;

// File signing writes the V2 envelope using the core's format-aware handler.
let file_options = SignFileV2Options::default();
let signed_file = client.sign_file_v2(
    b"file contents",
    &file_options,
    &OpContext::default(),
)?;

// Envelope inspection exposes V2 metadata but does not establish signer trust.
let info = client.get_v2_envelope_info(
    &signed_file.blob,
    Some("text/plain"),
    false,
)?;
let _ = (signed, info);
# Ok::<(), Box<dyn std::error::Error>>(())
```

The V2 client surface includes algorithm-aware signer construction, content and file signing/verification, detached evidence, envelope/policy inspection, allowlists and signatory state, seals, revision-chain and signing-order verification, client-level batch signing and version-aware batch verification, core-native MJKSMAP buffered/streaming batch operations, SignRoom session signing/verification, and TSA token issuance/attachment/verification. The V2 batch-signing fan-out unlocks once, returns one result per input, and records history per successful file; `batch_verify_files` accepts mixed V1/V2 embedded files, applies shared trust options and per-file MIME overrides, preserves input order, and isolates individual failures. MJKSMAP batch signing instead creates one manifest or separate detached sidecars. V2 verification accepts trusted signer inputs explicitly; embedded keys alone are self-asserted and are not an identity trust decision.

**Versioned content API:** `sign_versioned(content, None, context)` defaults to V2 and returns a version-tagged record; pass `Some(&VersionedSignOptions::V1(None))` only when a legacy V1 record is required. `verify_versioned` dispatches from the record's declared version and accepts an optional version-matched `ExpectedSignerInput`. Omitting that trust input verifies against embedded, self-asserted keys only; authenticate the signer independently before treating the result as proof of identity.

```rust
use majik_signature_client::{OpContext, SignatureClient, VersionedSignOptions};

let context = OpContext::default();
let signed = client.sign_versioned(b"content", None, &context)?; // V2 by default
let verified = client.verify_versioned(b"content", &signed.signature, None, None, &context)?;
assert!(verified.is_valid());

let legacy = client.sign_versioned(
    b"legacy content",
    Some(&VersionedSignOptions::V1(None)),
    &context,
)?;
```

For trusted content verification, use `verify_versioned_with_key`, `verify_versioned_for_account`, or `verify_versioned_for_contact`. These helpers dispatch by the record's version. V2 verification derives the required algorithm-indexed public keys from the record before resolving the key or contact; the V1 branch uses the legacy Ed25519/ML-DSA public-key model. The contact or key still needs to be authenticated independently.

The versioned embedded-file helpers are `verify_file_versioned_with_key`, `verify_file_versioned_for_account`, and `verify_file_versioned_for_contact`. Detached verification provides the matching `verify_file_detached_versioned_with_key`, `verify_file_detached_versioned_for_account`, and `verify_file_detached_versioned_for_contact` helpers. These resolve only the signer record's declared V2 algorithms and preserve the explicit V1 path. When verification options are omitted, the requested local signer is trusted and other V2 co-signers may be checked using their embedded keys; set `allow_embedded_signers: false` and provide every trusted participant to require independently supplied keys for the complete envelope.

The client-level verification fan-out is available as `batch_verify_files`. It accepts mixed V1/V2 embedded files, applies shared trust options with per-file MIME overrides, preserves input order, and returns an independent error for each failed item without aborting the batch. V2 outcomes retain the complete per-signer and envelope-integrity result; inspect each FileVerificationV2 result entry when selecting a particular signer. The batch is bounded to 10,000 files.

The client-level fan-out is available as `batch_sign_files_v2` with one `BatchSignFileInputV2` per file. Each entry contains its bytes and an independent `SignFileV2Options`; a failed item returns an error alongside its result slot without aborting the other files. Set `save_history` to `Some(false)` for an item when the signed bytes should not be retained in its encrypted history envelope. For a single embedded file, `sign_file_v2_with_history_payload(file, options, false, context)` likewise preserves the digest/history record while omitting the encrypted file payload.

**Versioned file API:** `sign_file_versioned(file, None, context)` and `sign_file_detached_versioned(file, None, context)` default to V2. Pass `VersionedFileSignOptions::V1(...)` or `VersionedDetachedFileSignOptions::V1(...)` to write a legacy V1 file. For V2 embedded signing, `VersionedFileSignOptions::V2(Box::new(VersionedFileSignOptionsV2 { options, save_history_payload: Some(false) }))` keeps the tagged audit record but omits the encrypted signed-file payload from history; the default is to retain that payload. `verify_file_versioned` detects embedded V1 records and otherwise selects V2; detached verification uses `VersionedFileEnvelopeInput::V1(...)` or `::V2(...)` so the envelope protocol is explicit. With no verification options, both protocol paths verify against embedded self-asserted keys only. Pass independently authenticated trusted signer keys whenever signer identity must be established. For detached V2 TSA attachment, use `VersionedDetachedFileSignOptions::V2(Box::new(VersionedDetachedFileSignOptionsV2 { options, tsa: Some(token), trusted_tsa_signer }))`; the updated signature is written into both the returned `.mjksig` container and the encrypted history payload.

The unsuffixed signing/file methods in this migration branch remain the V1 compatibility surface so existing V1 workflows continue to compile. Use the explicit `*_v2` methods for new V2 workflows. Default unsuffixed API dispatch and complete behavioural parity with the TypeScript client remain migration work; this branch is not yet a claim of full parity or release readiness. For trusted, version-aware file verification, use the local key/account/contact helpers described above; the detached equivalents take an explicit `VersionedFileEnvelopeInput` so no envelope-version guessing or V2-to-V1 fallback is performed.

---
## Bounded-memory file streaming

The `streaming` module adds native-path APIs for large files. Unlike the existing `FileInput::load()` and byte-slice methods, these operations read and write fixed-size chunks and do not materialize the source document as a `Vec<u8>` or base64 payload. The default chunk is 1 MiB; callers can choose 64 KiB–64 MiB, supply an optional maximum input size, cancel between reads, and receive byte progress. Streaming buffer allocation uses fallible reservation and reports the stable `memoryAllocation` error kind so native integrations can downgrade and retry before output publication. By default, no arbitrary total file-size ceiling is imposed on streaming operations.

```rust
use std::sync::atomic::AtomicBool;
use majik_signature_client::{
    OpContext, SignDetachedFileOptions, SignatureClient, StreamingFileOptions,
};

let cancelled = AtomicBool::new(false);
let mut stream = StreamingFileOptions {
    cancellation: Some(&cancelled),
    ..Default::default()
};

let result = client.sign_file_detached_stream(
    "./large-video.mov",
    "./large-video.mov.mjksig",
    &SignDetachedFileOptions::default(),
    &OpContext::default(),
    &mut stream,
    false, // do not overwrite an existing sidecar
)?;
println!("Signed {} bytes", result.source_size_bytes);
```

### Streaming detached batch signing and MJKSMAP verification

The 1.6.0 client adds path-backed batch operations that reuse the same format-aware
canonicalization plans as the single-file streaming APIs. Each input pairs a
relative `manifest_path` with a native `source_path`; the client opens the
source, constructs a canonical `RewrittenFileReader`, and passes those readers
to the core 2.2.0 streaming batch operations.

```rust
use majik_signature_client::{
    BatchSignOptions, BatchStreamingFileOptions, OpContext, SignatureClient,
    StreamingBatchPathInput,
};

let inputs = vec![
    StreamingBatchPathInput {
        manifest_path: "contracts/contract.pdf".into(),
        source_path: "./files/contract.pdf".into(),
        mime_type: Some("application/pdf".into()),
    },
    StreamingBatchPathInput {
        manifest_path: "media/demo.mp4".into(),
        source_path: "./files/demo.mp4".into(),
        mime_type: Some("video/mp4".into()),
    },
];

let mut streaming = BatchStreamingFileOptions::default();
let result = client.sign_batch_detached_paths_stream(
    &inputs,
    &BatchSignOptions::default(),
    &OpContext::default(),
    &mut streaming,
)?;
```

The result preserves the core `BatchSignResult` modes: one MJKSMAP manifest or
separate MJKSIG sidecars. Source documents are not returned or materialized.
Use `write_atomic_bytes()` to publish the small manifest or sidecar bytes when
a filesystem destination is needed.

Use `verify_mjks_map_paths_stream()` with a `VerifyTarget` containing a trusted
key, contact, or address. Streaming verification deliberately requires trusted
public keys; use the existing buffered `verify_mjks_map()` for self-reported
envelope-key verification. Both streaming operations preserve path-first
tamper detection and content-hash relocation behavior, support per-file
progress, maximum input sizes, and cancellation.

The supported chunk override range is 64 KiB–64 MiB, matching the core 2.2.0
contract. The 1 MiB default and 8 MiB automatic core threshold are unchanged.

### Streaming format support

| Operation | Supported content | Notes |
|---|---|---|
| Detached sign / verify | PDF, MP4/MOV, PNG, JPEG, MP3, FLAC, WAV, OOXML/ODF Office files, Matroska/WebM, and formats using the core universal-trailer fallback | Uses each format's existing canonical representation. Large media payloads are hashed in chunks. Office ZIP entries are inflated and staged to disk, then rebuilt into the core deterministic stored-ZIP canonical form. |
| Embedded sign / verify | PDF | Appends/replaces the Majik PDF signature trailer while streaming the document. |
| Embedded sign / verify | MP4/MOV | Rewrites only bounded ISO-BMFF moov metadata and streams large media payload boxes unchanged. A final moov after mdat is required when the moov must grow; fast-start layouts with moov before mdat, or later boxes after moov, are rejected rather than risking stale absolute chunk offsets. Containers without moov use the universal trailer. |
| Embedded sign / verify | PNG/JPEG | Writes Majik's existing PNG iTXt or JPEG APP15 metadata. Image pixel data is streamed unchanged. |
| Embedded sign / verify | MP3/FLAC/WAV | Rewrites only the bounded ID3, FLAC metadata, or RIFF/INFO metadata. Compressed audio/sample data is streamed unchanged. RF64 WAV is not supported by the existing core WAV format handler and is rejected safely. |
| Embedded sign / verify | OOXML/ODF Office files | Rebuilds the deterministic canonical ZIP from disk-staged entries and appends/replaces the final majik-signature.json entry. The full uncompressed archive is never materialised in memory. |
| Embedded sign / verify | Matroska/WebM | Uses the existing universal trailer representation; the EBML/media payload is streamed unchanged. |

The default chunk size is 1 MiB (configurable from 64 KiB to 64 MiB). The default streaming API has no arbitrary total input-size cap for ordinary files; callers can set max_bytes. Format metadata is separately bounded (32 MiB for container metadata and 16 MiB for embedded envelopes). Office ZIP processing retains the core 512 MiB total uncompressed-content ceiling, adds a 32 MiB central-directory safety limit, and caps the embedded signature entry at 8 MiB. Office staging and archive writes remain bounded and observe cancellation; progress callbacks report the canonical content hashing/signing passes rather than a separate ZIP decompression progress stream. These are format-specific safety bounds, not arbitrary caps on standalone large media payloads.

### Path-backed revision signing

Both embedded and detached signing have explicit *_stream_with_prior variants. They accept native paths for the prior file, verify the previous signature and current revision-chain head using reader-based hashing/verification, and then append the next FileVersion and version-chain commitment. Detached revision signing also requires the prior .mjksig envelope in existing_envelope; the prior file bytes remain path-backed. The byte-array priorFile / priorSignedFile options are intentionally rejected by streaming operations.

MSIX/AppX packages, text/markup formats, and ZIP files that are not recognised as OOXML/ODF Office containers remain explicitly rejected by the streaming API. MSIX packages have separate package-signature semantics; text/markup canonicalisation still requires a dedicated streaming normalizer; generic ZIP formats do not have a supported Majik canonicalisation handler. They remain on legacy APIs where supported, whose byte-slice paths retain the existing 1 GiB in-memory safety ceiling. This PR does not remove that limit globally.

The crate's minimum supported Rust version is 1.92, matching the current dependency graph. CI checks Linux, Windows, and the declared Rust 1.92 minimum.


Streaming operations record signature/history metadata but intentionally do not copy a multi-gigabyte source into the encrypted history blob. The new APIs are additive. Tauri command exposure, progress events, cancellation commands, and desktop integration belong in the subsequent plugin/application changes.
---

| Module | What it covers |
|---|---|
| `client` | construction (`in_memory`, `with_sqlite`), TS-order hydration, preferences, logs, own-account meta, contact + group API with events and audit entries |
| `signing` | `with_signing_key`, signing sessions, signer resolution, content sign/verify |
| `files` | embedded/detached byte-slice signing, batch signing, verification, revisions, seals, allowlists, signatories, envelope info |
| `streaming` | path-backed detached / embedded signing, bounded-memory media and Office ZIP canonicalisation, and path-backed revisions |
| `mjks` | `.mjksmap` read/describe/sign/cosign/verify, signing-order verification |
| `stamps`, `stamps_api` | encrypted stamps (`MajikFile` envelopes), repositories (`majik_signature_stamps`), manager, client API |
| `backup` | `STMP` / `MJKC` / `MJKA` backups (magic header + `majik-cjson`), read / restore / selective restore |
| `logs`, `prefs`, `events`, `hooks`, `shared`, `bus` | history + activity logs, user app preferences, one merged event stream, own-account<->contact sync |

### Rust API shape and compatibility

The Rust client keeps the existing unsuffixed sign / verify and file methods on their V1 behavior for this 1.x release. Use the additive versioned facade (V2 by default) or explicit *_v2 methods for crypto-agile operations. A future major 2.0 release can revisit the unsuffixed defaults; this dependency and feature update does not silently change them.

Contact and group queries are provided by the underlying ContactManager through SignatureClient::with_contacts, rather than duplicated as dozens of top-level wrappers. For example, an owned contact snapshot can be retrieved with:

```rust
let contact = client.with_contacts(|contacts| {
    contacts.get_contact_by_address(address).cloned()
})?;
```

The manager also provides multi-ID/public-key lookup, list filters, group membership, favorites, and blocked-contact operations. Clone borrowed records inside the closure so they do not outlive the contacts lock. The ipc module is a separate transport-agnostic host adapter; the canonical V2 APIs live on SignatureClient and can be bound by a Tauri/plugin layer without making the core client depend on a specific transport.



## Client-side batch input bounds

The 1.6.0 native batch adapter performs a complete metadata preflight before opening source files:

- A batch contains 1–10,000 files, matching the core MJKSMAP entry limit.
- Manifest paths are limited to 4,096 UTF-16 code units. Control/bidi characters, traversal segments, and duplicate paths after core-compatible normalization are rejected.
- Optional MIME overrides are limited to 1,024 UTF-16 code units and reject control characters.
- The chunk override remains 64 KiB–64 MiB (1 MiB default). `max_bytes_per_file` is an optional per-file ceiling checked against both the native source length and canonical streamed input; `None` does not impose an arbitrary total file-size cap.
- Cancellation is checked during preparation and streaming. Progress callbacks are isolated from panics so a callback cannot unwind through the client; a panicked callback causes the operation to return an error.

The core library remains responsible for MJKSMAP/MJKSIG envelope parsing, canonical signature validation, stream hashing, and cryptographic verification. Adapter tests focus on native-path preparation and caller-controlled metadata, not duplicate cryptographic parser test vectors.

## Security and trust boundaries

Verification with `VerifyTarget` requires a trusted public key resolved from a key, contact, or address. A successful signature check proves consistency with that public key; it does not independently prove the real-world identity or authorization of its owner. Establish key trust out of band and perform application authorization separately.

Do not treat arbitrary signed files as safe to render, extract, or execute. Apply host-application file-type, size, and authorization policies. Keep private keys and recovery phrases secret, do not log source contents or key material, and use storage adapters appropriate to the host environment.

See [SECURITY.md](SECURITY.md) for vulnerability reporting guidance and [CHANGELOG.md](CHANGELOG.md) for release notes.

## Crypto-agile dependency alignment

This client now targets the published Rust crypto stack:

- `majik-key 1.4.0`
- `majik-key-client 1.4.0`
- `majik-signature 2.2.0`

The direct `majik-key` dependency intentionally matches the version used by
`majik-key-client` and `majik-signature`, so all three resolve the same
`MajikKey` and registry types from crates.io. These dependencies are no
longer pinned to development Git revisions.

### Published Majik File compatibility

This client consumes the published `majik-file 1.2.1` patch release. It
relaxes the previous exact `jiff = "=1.0.3"` pin, allowing this client to
resolve the same `jiff 1.x` dependency required by the current Majik Key and
Majik Signature crates.

The dependency graph now uses the published crates.io packages; no temporary
Git patch or Git dependency is required.

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---
## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

## About the Developer

- **Developer**: Josef Elijah Fabian
- **GitHub**: [https://github.com/jedlsf](https://github.com/jedlsf)
- **Project Repository**: [https://github.com/Majikah/majik-signature-client-rs](https://github.com/Majikah/majik-signature-client-rs)

---

## Contact

- **Business Email**: [business@thezelijah.world](mailto:business@thezelijah.world)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
