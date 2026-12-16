# API Reference

This is the curated API guide for `majik-signature-client` 2.x. The generated [docs.rs API documentation](https://docs.rs/majik-signature-client) remains the authoritative source for complete Rust signatures, generic bounds, fields, trait implementations, and item-level docs.

## 1. Versioning model

The crate release version and the signature protocol version are different concepts.

- **Crate 2.3.2** versions this Rust package and its public API in the planned release.
- **Protocol V1** is the legacy Majik Signature record/envelope generation.
- **Protocol V2** is the current algorithm-agile generation.

Both protocol generations remain supported. The unsuffixed content, buffered-file, client batch, SignRoom-session, and detached MJKSMAP signing methods default to V2. The default profile is Ed25519 + ML-DSA-87; V2 option and registry models can select other registered signature algorithms. Use explicit `*_v1` methods or `Versioned*Options::V1(...)` variants when creating legacy V1 records. The older unsuffixed verification methods that accept V1-only models—such as `verify` and `verify_file`—remain V1-specific. Use `verify_versioned` and `verify_file_versioned` to verify either protocol generation. Detached versioned verification requires an explicitly tagged V1 or V2 envelope input.

## 2. Main entry point

### `SignatureClient`

`SignatureClient` composes a `KeyClient<SigHooks>` with signature-specific managers for contacts, logs, preferences, stamps, and events.

Constructors:

- `SignatureClient::in_memory()` — volatile stores; intended for tests, demos, and ephemeral clients.
- `SignatureClient::with_sqlite(shared_connection)` — creates the required tables on an application-supplied shared SQLite connection. Call `hydrate()` before using restored persistent state.
- `SignatureClient::new(...)` — accepts custom keystore, state, contact, history, activity, and stamp repositories/managers.

Lifecycle and accessors:

- `keys()` / `keys_mut()` — access the composed key client. Account creation, import, unlock, lock, listing, and active-account operations live here.
- `hydrate()` / `is_hydrated()` — restore persisted managers and key state.
- `active_fingerprint()` — return the active account fingerprint when available.
- `subscribe(listener)` / `unsubscribe(id)` — observe the merged key/signature event stream.
- `with_contacts(|manager| ...)` — execute a query or mutation against the lock-protected `ContactManager`.
- `shared()` — access shared manager state for low-level integrations.

The client is synchronous. Applications should avoid running lengthy file operations on a latency-sensitive UI thread; use an application worker/task boundary where appropriate.

## 3. Common root re-exports

The crate root re-exports frequently used types:

| Export | Purpose |
|---|---|
| `SignatureClient` | Main client |
| `HydrateReport` | Result of restoring persisted client state |
| `Result<T>` | Alias for `std::result::Result<T, SignatureClientError>` |
| `SignatureClientError` | Unified error enum with stable `kind()` discriminator |
| `SigEvent`, `SigOnlyEvent` | Merged client events and signature-only events |
| `SigHooks` | Adapter for key-client account lifecycle hooks |
| `OpContext` | Account selection and history source for operations |
| `SigInput`, `SignerRef`, `VerifyTarget` | V1 signature input and signer/trust selectors |
| `SignFileOptions`, `SignDetachedFileOptions` | V1 buffered file options |
| `UserAppPreferences` | Typed user preferences |
| `MajikSignatureStamp`, `StampAssetKind`, `StampMeta`, `StampJson` | Stamp models |
| `MjksMapInput` | Supported MJKSMAP input forms |
| Streaming option/result/output types | Bounded-memory native-path operations |
| Versioned sign/file/verify models | V1/V2 protocol-dispatched API |

The root also re-exports the dependency namespaces `majik_key_client`, `majik_file`, and `majik_signature`. Some lower-level types, including `MajikKey`, `Timestamp`, and `rusqlite::Connection`, are defined by their own crates; add those crates as direct dependencies when naming those types in your application.

### Version-aware record input and commitment verification

The Rust client follows the TypeScript client's input-normalization model while
using the Rust core's strict version dispatch:

- Structured JSON uses `parse_versioned_signature(value)`.
- Raw JSON strings and canonical Base64 serialized records use
  `parse_versioned_signature_str(input)`. The raw JSON branch is selected from
  the input's opening delimiter; a parse failure is surfaced without retrying
  it as Base64 or as another protocol.
- `deserialize_versioned_signature(serialized)` explicitly accepts the
  canonical Base64 representation.
- Standalone CBOR records use `parse_versioned_signature_cbor(bytes)`.
- `get_signature_protocol_version(record)` reports the parsed record's
  declared V1 or V2 schema version.

These are structural parsing operations; they do not authenticate a signer.
The core 2.3.0 namespace is re-exported as `majik_signature`. Its
`MajikSignature::verify_with_key`, `verify_commitment`, and
`verify_digest_versioned` methods are available for lower-level workflows.
The client also exposes `verify_versioned_commitment` and
`verify_versioned_digest` wrappers. Both require an explicitly supplied,
version-matched `ExpectedSignerInput`; digest verification additionally
requires an independently established digest. V2 digest results are explicitly
commitment-only and must not be represented as verification of original bytes.


## 4. V2 and version-dispatched signing

### 4.1 Content operations

The unsuffixed content-signing methods are the normal entry points and default to V2:

- `sign(content, options, context)` — dispatches through the versioned surface; `None` emits V2 with Ed25519 + ML-DSA-87.
- `sign_text(text, options, context)` — same V2-default behavior, adding `text/plain` when no content type is supplied.
- `sign_content(content, options, context)` — V2-default signing with the provided content metadata.
- `sign_and_serialize(...)`, `sign_to_json(...)`, and `sign_and_detach(...)` — serialization/JSON conveniences that preserve the selected protocol schema.
- Pass `VersionedSignOptions::V1(...)` to any of these methods when a V1 record is required.
- `sign_versioned(...)` is retained as an equivalent explicit version-dispatch entry point.

Version-dispatched verification:

- `verify_versioned(content, record, expected_signer, now, context)` — dispatches from the record's declared protocol version.
- `verify_versioned_with_key(...)` — resolves trusted keys from a caller-held Majik Key.
- `verify_versioned_for_account(...)` — resolves trusted keys from a local account; `None` selects the active account.
- `verify_versioned_for_contact(...)` — resolves trusted public keys from a saved contact.
- `parse_versioned_signature(value)` — parse a structured JSON value by its declared protocol version.
- `parse_versioned_signature_str(input)` — parse raw JSON or canonical Base64 serialized V1/V2 records.
- `deserialize_versioned_signature(serialized)` — decode the core's canonical Base64 JSON transport representation.
- `parse_versioned_signature_cbor(bytes)` — decode standalone V1/V2 CBOR records.
- `get_signature_protocol_version(record)` — return the declared version of a parsed record.
- `verify_versioned_signature(...)` — verify V1/V2 content against an explicitly version-matched trusted-signer input.
- `verify_versioned_commitment(...)` — verify a signed commitment without the original content bytes.
- `verify_versioned_digest(...)` — verify an independently established V1 Base64 SHA-256 or V2 algorithm-tagged digest commitment.

Explicit V2 content methods remain available:

- `sign_v2(content, options, context)`
- `verify_v2(content, signature, expected_signer, now)`
- `verify_v2_with_context(...)`
- `expected_signer_v2_from_key(...)`
- `expected_signer_v2_for_account(...)`
- `build_expected_signers_v2(...)`

The default V2 profile is Ed25519 + ML-DSA-87. Callers may select other registered signature algorithms through the V2 option and registry model. KEM and key-agreement algorithms are not signature algorithms and are not selected for signing.

### 4.2 Embedded and detached file operations

The unsuffixed buffered file-signing methods also default to V2:

- `sign_file(file, options, context)` — embedded V2 signature by default.
- `sign_file_detached(file, options, context)` — detached V2 evidence by default.
- Use `VersionedFileSignOptions::V1(...)` or `VersionedDetachedFileSignOptions::V1(...)` for legacy V1 output.
- The `*_versioned` methods remain equivalent explicit version-dispatch entry points.
- `verify_file_versioned(file, options, context)` detects embedded V1/V2 records.
- `verify_file_detached_versioned(file, envelope, options, context)` verifies the explicitly tagged detached input.

Trusted V1/V2 file verification helpers:

- `verify_file_versioned_with_key(...)`
- `verify_file_versioned_for_account(...)`
- `verify_file_versioned_for_contact(...)`
- `verify_file_detached_versioned_with_key(...)`
- `verify_file_detached_versioned_for_account(...)`
- `verify_file_detached_versioned_for_contact(...)`

Detached versioned verification takes an explicit `VersionedFileEnvelopeInput::V1` or `::V2`; the client does not guess the detached envelope version and does not fall back from V2 to V1.

Explicit V2 file methods include:

- `sign_file_v2(...)` and `sign_file_v2_with_history_payload(...)`
- `sign_file_detached_v2(...)` and `sign_file_detached_v2_with_tsa(...)`
- `verify_file_v2(...)` and `verify_file_v2_with_context(...)`
- `verify_file_detached_v2(...)` and `verify_file_detached_v2_with_context(...)`

- Native-path V2-default methods: `sign_file_embedded_stream(...)`, `sign_file_detached_stream(...)`, `sign_file_detached_stream_with_tsa(...)`, `verify_file_embedded_stream(...)`, and `verify_file_detached_stream(...)`. Explicit `*_v2` aliases are also available. The V1 compatibility methods are explicitly suffixed `*_v1`. These retain V2 algorithm-tagged hashes and envelope-integrity checks without using the buffered 1 GiB file-input path.

Versioned options/result models exposed by the crate include `VersionedSignOptions`, `VersionedSignResult`, `VersionedVerifyResult`, `VersionedFileSignOptions`, `VersionedDetachedFileSignOptions`, `VersionedFileSignResult`, `VersionedFileVerifyOptions`, `VersionedFileVerifyResult`, and `VersionedFileEnvelopeInput`. The content result preserves both its parsed record and complete protocol-specific JSON value. V2-specific file option wrappers allow callers to control whether the encrypted signed-file payload is retained in history.
### 4.3 Batch, envelope, seal, and chain operations

V2 client operations include:

- Batch: `batch_sign_files(...)` defaults to V2; `batch_sign_files_v2(...)` is its explicit alias; `batch_sign_files_v1(...)` is the legacy V1 operation. `batch_verify_files` dispatches mixed embedded versions.
- MJKSMAP signing: `sign_batch_detached(...)` defaults to V2; `sign_batch_detached_v2(...)` is the explicit alias; `sign_batch_detached_v1(...)` is the legacy V1 operation. V2 reader streaming is `sign_batch_detached_v2_stream(...)`.
- MJKSMAP verification: `verify_files_from_v2_mjksmap`, `verify_files_from_v2_mjksmap_stream`, and `summarize_v2_batch_verification`. Other MJKSMAP operations remain V1-specific; see Section 7.
- Envelope inspection: `get_v2_envelope`, `get_v2_envelope_info`, `get_v2_allowlist`, `get_v2_signatories`, `get_v2_all_signatories`, `get_v2_issuer`, `get_v2_chain_anchors`, `v2_file_handlers`.
- Signing state: `can_sign_v2`, `is_v2_multi_sig`, `has_v2_signature`, `is_v2_signed`.
- Seal: `seal_v2_file`, `verify_seal_v2`, `get_seal_info_v2`, `is_sealed_v2`.
- Revision/order: `verify_v2_file_chain`, `verify_v2_detached_chain`, `verify_v2_file_revisions`, `verify_v2_detached_revisions`, `verify_v2_file_order`, `verify_v2_detached_order`.
- Chain anchors: `can_anchor_v2_file`, `register_v2_chain_anchor`, `build_v2_chain_anchor_memo`.
- Extraction: `extract_v2_signatures`, `strip_v2_signature`.

Batch verification accepts mixed embedded V1/V2 files, preserves input order, supports MIME overrides, and isolates item failures. Its client-level file count is bounded to 10,000.

### 4.4 SignRoom sessions and timestamps

- `sign_session_file(...)` and `sign_session_file_v2(...)` use the V2 session protocol; `sign_session_file_v1(...)` is the explicit legacy V1 flow.
- `verify_session_file_v2(...)` verifies V2 session-bound detached evidence.
- `sign_tsa_v2(...)` / `verify_tsa_v2(...)` handle V2 timestamp-authority records.
- The V1 compatibility TSA workflow is exposed through `begin_sign_file_with_tsa_v1`, `complete_sign_file_with_tsa_v1`, `begin_sign_file_detached_with_tsa_v1`, `complete_sign_file_detached_with_tsa_v1`, and `cancel_pending_tsa`.

The client does not issue SignRoom authorization challenges or consume one-time server-side challenges. Challenge issuance, participant authorization, challenge consumption, and policy enforcement belong to the coordinating service. TSA trust must also be established independently.

## 5. V1 compatibility APIs

The V1-specific signing implementations remain available under explicit `*_v1` names:

- Content: `sign_v1`, `sign_and_serialize_v1`, `sign_to_json_v1`, `sign_text_v1`, `sign_and_detach_v1`, and `sign_content_v1`.
- Buffered files and specialized workflows: `sign_file_v1`, `sign_file_detached_v1`, `resign_file_v1`, `sign_session_file_v1`, `batch_sign_files_v1`, `sign_batch_detached_v1`, and `cosign_mjks_map_v1`.
- Specialized V1-only streaming: `sign_file_detached_stream_v1`, `sign_file_detached_stream_with_prior_v1`, `verify_file_detached_stream_v1`, `sign_file_embedded_stream_v1`, `sign_file_embedded_stream_with_prior_v1`, `verify_file_embedded_stream_v1`, and `sign_batch_detached_paths_stream_v1`.

These methods use V1 record/envelope models such as `MajikSignature`, `MajikSignatureJSON`, `SignFileOptions`, and `SignDetachedFileOptions`. They are the migration path for applications that need to continue creating legacy fixed-field V1 signatures.

The older unsuffixed verification methods remain V1-specific because they accept V1-only models:

- Content: `verify`, `verify_with_account`, `verify_with_contact`, `verify_content`, `verify_text`, `verify_detached`, `verify_batch`, `deserialize_signature`, and `get_signature_metadata`.
- Files: `verify_file`, `verify_file_detached`, `verify_file_all_signatures`, `verify_file_detached_all_signatures`, `verify_file_chain`, `verify_file_detached_chain`, `verify_file_revisions`, `verify_file_revisions_detached`, `extract_signature`, `strip_signature`, `is_file_signed`, `get_allowlist`, `can_sign`, `is_multi_sig`, `get_signatories`, `get_signed_signatories`, `get_pending_signatories`, `get_all_signatories`, `get_issuer`, `get_envelope_info`, `seal`, `verify_seal`, `get_seal_info`, `is_sealed`, and `get_file_signature_info`.

The two-step V1 TSA workflows (`begin_sign_file_with_tsa_v1`, `complete_sign_file_with_tsa_v1`, `begin_sign_file_detached_with_tsa_v1`, `complete_sign_file_detached_with_tsa_v1`, and `cancel_pending_tsa`) remain V1-specific. Use the version-dispatched verification methods for V2 records. Do not pass a V2 JSON record into a V1-only verification method.
## 6. Native-path streaming

The `streaming` module is for native files that should not be loaded into a large in-memory byte vector.

### Option and result types

- `StreamingFileOptions` — chunk size, optional maximum bytes, cancellation flag, progress callback.
- `BatchStreamingFileOptions` — per-file input ceiling and batch progress/cancellation.
- `StreamingBatchPathInput` — native source path, manifest-relative path, optional MIME override.
- `OpenedStreamFile` — opened regular file with captured metadata; `ensure_unchanged()` checks whether it changed.
- `StreamingOutput` — output path and written byte metadata.
- `StreamingDetachedSignResult` / `StreamingEmbeddedSignResult` — V1 operation results returned by explicit `*_v1` methods.
- `StreamingDetachedSignResultV2` / `StreamingEmbeddedSignResultV2` — V2 operation results returned by default unsuffixed methods and explicit `*_v2` aliases.

### Methods

Unsuffixed native-path single-file sign/verify methods default to V2, matching the rest of the client. Explicit `*_v2` aliases are available for call sites that prefer a protocol marker. Legacy V1 single-file operations retain their explicit `*_v1` suffix and V1 result/option types. All variants use the same format-aware canonical readers and do not route file content through the buffered 1 GiB input path. V2 prior-file-path revision methods verify the previous file from a native path before continuing the V2 envelope. V2 native-path batch methods adapt the format-aware canonical readers to the core V2 MJKSMAP reader API.

V2-default native-path single-file operations:

- `sign_file_embedded_stream`
- `sign_file_detached_stream`
- `sign_file_detached_stream_with_tsa`
- `verify_file_embedded_stream`
- `verify_file_detached_stream`

Explicit V2 aliases:

- `sign_file_embedded_stream_v2`
- `sign_file_detached_stream_v2`
- `sign_file_detached_stream_v2_with_tsa`
- `verify_file_embedded_stream_v2`
- `verify_file_detached_stream_v2`
- `sign_file_embedded_stream_with_prior_v2`
- `sign_file_detached_stream_with_prior_v2`
- `sign_batch_detached_paths_stream_v2`
- `verify_v2_mjks_map_paths_stream`

Explicit V1 compatibility operations:

- `sign_file_detached_stream_v1`
- `sign_file_detached_stream_with_prior_v1`
- `verify_file_detached_stream_v1`
- `sign_file_embedded_stream_v1`
- `sign_file_embedded_stream_with_prior_v1`
- `verify_file_embedded_stream_v1`
- `sign_batch_detached_paths_stream_v1`
- `verify_mjks_map_paths_stream`

The V2 batch APIs return BatchSignResultV2 for signing and MjksMapVerifyResultV2 for map verification. The verification result preserves the TypeScript client fields: per-file results, aggregate summary, missing manifest entries, and whether independent trusted keys were supplied. Embedded-only verification must be explicitly enabled with allow_embedded_signers; otherwise provide algorithm-indexed trusted signer descriptors. The native-path V2 verifier accepts MjksMapStreamingVerifyOptionsV2, including mime_type (used only when an input has no explicit MIME override), force_fallback, and required_algorithms. The latter is an exact algorithm-set policy applied to every selected signer record; None disables it.

Shared streaming helpers:
- `write_atomic_with` / `write_atomic_bytes`

Default chunk size is 1 MiB. Valid chunk sizes are 64 KiB through 64 MiB. The default does not impose a total file-size ceiling; set `max_bytes` or `max_bytes_per_file` for application-specific bounds. Cancellation is checked between reads/preparation steps, not as an asynchronous interrupt.

Format-aware rewriting currently covers the implemented PDF, MP4/MOV, PNG/JPEG, MP3, FLAC, WAV, OOXML/ODF Office, and Matroska/WebM paths. Format constraints are real: for example, some MP4 box layouts that would require relocating absolute chunk offsets are rejected; generic ZIP, MSIX/AppX, and text/markup formats do not automatically receive a streaming canonicalizer. Check the generated method docs and core `majik-signature` handler docs before assuming support for a particular subtype or layout.

Streaming records operation metadata in history but intentionally does not copy a large source document into the encrypted history payload.

## 7. MJKSMAP batch manifests

The `mjks` module exposes buffered V1-compatible MJKSMAP operations and related models:

- `MjksMapInput`, `MjksMapFileInfo`, `CosignOptions`, `CosignResult`, `MapVerifyResult`, `OrderCheckOptions`, `MapOrderFileResult`.
- `read_mjks_map`, `is_mjks_map`, `describe_mjks_map`, `sign_batch_detached_v1`, `cosign_mjks_map_v1`, `verify_mjks_map`, `verify_file_order`, `verify_file_detached_order`, `verify_mjks_map_order`.

Use the `v2` methods for protocol V2 MJKSMAP. Native-path V2 batch methods are documented under [V2 batch operations](#43-batch-envelope-seal-and-chain-operations) and [Native-path streaming](#6-native-path-streaming).

## 8. Contacts and groups

The `contacts` module is also re-exported as `majik_contact_manager`. Main types:

- `ContactManager`, `ContactDirectory`, `GroupManager`, `ContactManagerJson`, `HydrateReport`.
- Repository traits: `ContactRepo`, `GroupRepo`.
- Adapters: `MemoryContactRepo`, `MemoryGroupRepo`, `SqliteContactRepo`, `SqliteGroupRepo`.
- Contact card codec: `card_to_json`, `contact_from_card`, `contact_from_card_json`, `export_compressed`, `import_compressed`.

The manager supports contact CRUD, fingerprint/address/public-key lookup, block/unblock, metadata updates, system/user groups, membership, favorites, import/export, hydration, JSON backup, and bulk restore. Use `SignatureClient::with_contacts` for access to the managed instance held by the client.

## 9. Stamps, backups, logs, and preferences

### Stamps

The `stamps` and `stamps_api` modules provide encrypted reusable assets.

- Main models: `MajikSignatureStamp`, `StampAssetKind`, `StampMeta`, `StampJson`, `StampOptions`.
- Client methods: `create_stamp`, `list_stamps`, `list_stamps_for_active_account`, `hydrate_stamps_for_active_account`, `lock_stamps`, `get_stamp`, `get_stamp_decrypt_error`, `get_decrypted_stamp_bytes`, `decrypt_stamp_content`, `rename_stamp`, `replace_stamp_content`, `remove_stamp`, `inspect_stamp`, `is_stamped`.

Creating or decrypting a stamp requires the relevant account identity to be unlocked.

### Backups

The `backup` module supports contacts, stamps, and app-data backup/restore:

- `probe_backup_type`, `backup_contacts`, `backup_stamps`, `backup_app_data`.
- `read_contacts_backup`, `read_stamps_backup`, `read_app_data_backup`.
- `restore_contacts`, `restore_stamps`, `restore_app_data`, `restore_app_data_selective`.

Backup frames use six-byte versioned magic headers. The untrusted backup input ceiling is 64 MiB compressed and 128 MiB decompressed. Preserve backups as application data; they can contain private user/contact metadata and should be handled accordingly.

### Logs and preferences

- `logs`: history and activity models, repository traits/adapters, managers, audit action/source/status/type values, and SQLite schema helpers.
- `prefs`: `UserAppPreferences` and nested preference models, plus `load`, `save`, `reset`, and `remove`.
- Preferences preserve optional/tri-state fields and unknown JSON keys so applications can round-trip settings they do not yet interpret.

## 10. IPC integration

The `ipc` module is a transport-agnostic adapter surface; it does not depend on Tauri. It provides:

- `ipc::input`: `FileInput`, `LoadLimits`, `LoadedFile`, `OutputTarget`, `BytesOutput`, `deliver`, and MIME/path helpers.
- `ipc::dto`: JSON/wire DTO types.
- `ipc::ops`: operation functions that take a `SignatureClient`.

Account lifecycle operations remain on `client.keys_mut()` and the underlying `majik_key_client::ipc` surface. An application or separate Tauri plugin is responsible for registering commands, choosing which paths a webview may access, forwarding progress/cancellation, and mapping events to its transport.

The current signing operations in `ipc::ops` intentionally call the explicit V1 signing methods and retain their established V1-shaped DTOs (`MajikSignatureJSON`). This transport adapter is kept stable rather than silently changing its serialized response shape in the same crate release. Use the direct `SignatureClient` V2-default APIs for protocol V2 until a separately versioned IPC DTO/command surface is introduced.

Input boundaries:

| Input | Client limit |
|---|---:|
| Path string | 16 KiB |
| Path-backed file (`FileInput::load` default) | 1 GiB |
| Inline Base64 file | 64 MiB decoded |
| Inline Base64 output | 64 MiB |
| File name / MIME metadata | 255 bytes each |
| IPC batch/revision input | 10,000 entries and 1 GiB aggregate bytes |
| Compressed contact share string | 2 MiB compressed; 1 MiB decompressed |
| Backup | 64 MiB compressed; 128 MiB decompressed |

Limits are enforced at the corresponding client boundary. They are not a promise that arbitrary caller-owned byte slices are automatically bounded, nor a substitute for application-level file authorization.

### 10.1 Version-aware IPC operations

The transport-agnostic `ipc::versioned` module adds an additive V2-default surface without changing the established V1-only operations in `ipc::ops`:

- `sign_text_versioned` — V2-default text signing with an explicit V1 override.
- `verify_text_versioned` — parses the record's declared version and verifies against a local account/contact, an explicit V2 trusted signer, or the record's self-asserted keys.
- `sign_file_versioned` — V2-default embedded signing with V1 compatibility.
- `sign_file_detached_versioned` — V2-default detached signing with V1 compatibility.
- `verify_file_versioned` — embedded V1/V2 auto-detection, or detached verification when an envelope and explicit protocol version are supplied.

The signing DTOs accept `protocolVersion`, plus a protocol-specific `v1` or `v2` options object. Omitting the selector defaults signing to V2. Verification can omit the selector for embedded inputs so the Rust orchestrator detects the record version. Detached verification must name version 1 or 2 because the detached envelope decoder is selected explicitly.

V2 responses carry the original V2 signature JSON and, for embedded signing, the logical V2 envelope. They do not narrow these records to the V1 `MajikSignatureJSON` type. The V2 verification result preserves per-signer results, key-source metadata, envelope policy integrity, revision-chain integrity, and seal integrity.

V2 signer references may identify a local account, a saved contact, or an independently supplied `ExpectedSignerV2` descriptor. Account/contact public keys are projected to the requested algorithm IDs where supplied. Embedded public keys are self-asserted; the default `allowEmbeddedSigners: true` supports compatibility verification but does not independently establish signer identity. Set it to false and supply independently trusted signers when identity trust is required.

This IPC surface is buffered and subject to the client input limits. Native-path streaming is a separate bounded-memory surface and defaults to V2; explicit `*_v1` operations preserve legacy V1 workflows. V2 detached timestamp attachment requires a separately supplied, independently trusted TSA signer.

## 11. Errors and trust handling

The crate-wide `Result<T>` uses `SignatureClientError`. The error enum wraps key-client, contact, signature, Majik File, and compressed-JSON errors, and has client-specific variants for allocation, file input/output, invalid arguments, storage, logs, missing accounts, and poisoned locks.

Use `SignatureClientError::kind()` for a stable machine-readable category. File-input kinds include `fileNotFound`, `fileNotAFile`, `fileUnreadable`, `fileEmpty`, `fileTooLarge`, `fileInvalid`, `fileExists`, `fileWriteFailed`, and `fileChanged`.

**Trust rule:** keys embedded in an envelope or record are not independently authenticated. Verify against a trusted key/contact/account whenever signer identity matters. For full-envelope V2 trust, supply keys for all signers and disallow embedded signer keys.

## 12. Complete module index

| Module | Responsibility |
|---|---|
| `backup` | Backup frames, snapshots, selective restore |
| `bus` | Synchronous event bus |
| `client` | `SignatureClient`, hydration, persistence orchestration, contacts/events/preferences |
| `contacts` | Contact/group managers, codecs, repositories |
| `error` | Client error enum and result alias |
| `events` | Key/signature event payloads |
| `file_identity` | Majik File identity and encrypted envelopes |
| `files` | V1 embedded/detached byte-slice file API |
| `hooks` | Key-client lifecycle hooks |
| `ipc` | Transport-agnostic DTO/input/operation adapter |
| `logs` | History and activity log types/managers/repositories |
| `mjks` | V1 MJKSMAP buffered helpers |
| `prefs` | User preferences |
| `shared` | Shared managers and synchronization state |
| `signing` | V1 content API and common operation/trust types |
| `stamps`, `stamps_api` | Encrypted stamp models, repositories, and client operations |
| `streaming` | Format-aware native-path operations |
| `tsa` | Pending and completed TSA workflows |
| `v2` | V2-first and protocol-dispatched operations |


## 13. Majik File integration

The client depends on Majik File 2.0.0. New encrypted application envelopes use MJKB V4
by default. The V4 binary retains its authenticated deterministic-CBOR metadata, while the
client persists a full schema-v1 `MajikFileRecordJson` alongside it. This matches the TypeScript
`MajikFileJSON` contract; `schema_version` describes the JSON record shape and is independent
of the MJKB wire version (4).

- `file_identity::identity_from_key` delegates Majik Key conversion to Majik File's
  `majik_key_to_decryption_identity` adapter. The returned ML-KEM secret material is held
  in zeroizing storage and requires an unlocked account.
- `file_identity::MajikFileRecordJson` is the complete snake_case JSON record model. It carries
  the ID, schema version, kind, owner, names/MIME type, original/stored sizes, SHA-256 hash,
  header nonce, participants, crypto suite, optional compression settings, timestamps, and
  nullable signature field. It converts to/from Majik File's legacy `MajikFileJson` model.
- `file_identity::encrypt_envelope` returns base64 container bytes, the stable application
  `record_id`, MJKB `format_version`, and the complete `file_json` record for V4 and V1–V3.
- New signature stamps persist complete V4 `fileJson` metadata. The field remains optional in
  `StampJson` so older persisted V1–V3 stamp records continue to deserialize and decrypt.
- SignRoom encryption uses a single shared V4 container for the issuer and pinned recipients.
  Its IPC result returns the complete `fileJson` record and `recordId`; decryption uses Majik
  File's version-dispatched API, which reads legacy V1–V3 and V4.
- History/log envelopes serialize the same full record into `fileJson`, matching the
  TypeScript hydration path. This JSON is application metadata and does not replace or claim
  authority over the V4 container's authenticated CBOR metadata.

The signature protocol version (V1/V2) is independent from the MJKB container version (V1–V4).
Do not infer the signature record version from the encrypted container header, or vice versa.
Client-native-path single-file streaming defaults to signature protocol V2. Explicit `*_v1`
methods retain legacy V1 behavior; V4 support in the buffered Majik File envelope/stamp/SignRoom
paths remains independent from the signature protocol version.

