# Changelog

## 2.3.2 (unreleased)

- Raise the minimum `majik-signature` core dependency to 2.3.0 and align the client package version at 2.3.2.
- Derive the Rust client's default V2 signing algorithms from the core's canonical Hybrid Standard profile preset instead of duplicating algorithm identifiers.
- Add version-aware parsing for raw JSON, canonical Base64 serialized records, and standalone CBOR records; expose protocol-version inspection.
- Add client wrappers for version-aware commitment and digest verification using explicit, version-matched trusted signer inputs.
- Add regression coverage for V1/V2 JSON, Base64, and CBOR parsing, protocol dispatch, commitment/digest checks, malformed inputs, and unsupported schema versions.
- Update the README and API reference for the 2.3.2 client API and its 2.3.0 core dependency.

## 2.3.1

- Add V2-native prior-file-path embedded and detached streaming revisions. Prior files are verified from bounded readers before their V2 envelope is continued.
- Add format-aware native-path V2 MJKSMAP/batch streaming signing and verification using the existing canonical file readers.
- Preserve bounded-memory processing, cancellation, per-file progress, size limits, source-change detection, and V2-aware signing/verification history for native-path batches.
- Align native-path V2 MJKSMAP verification options with the TypeScript client: global MIME fallback, forced generic canonicalization, and exact required signature-algorithm policy.


## 2.3.0

- Make unsuffixed native-path single-file embedded/detached signing and verification V2-default, matching the V2-default client API. Preserve V1 compatibility through explicit `*_v1` methods.
- Add V2-native embedded and detached single-file streaming operations over the existing format-aware native-path readers and atomic writers.
- Add V2 native-path verification with algorithm-tagged content hashing, signer trust-source reporting, revision/policy/seal integrity checks, cancellation, progress, and caller-configurable size limits.
- Generate protocol timestamps in the same canonical millisecond-precision UTC ISO 8601 form used by the TypeScript implementation.
- This major release updates the unsuffixed streaming verification method signatures and return types; callers retaining legacy V1 behavior should migrate to the explicit `*_v1` methods.

## 2.2.0

- Add a version-aware IPC adapter for V2-default text signing, V1/V2 text verification, embedded/detached file signing, and V1/V2-aware file verification.
- Preserve the established V1 IPC commands and DTO shapes; expose new protocol-specific DTOs and operations additively, retaining complete V2 signature/envelope data instead of coercing it into V1 JSON models.
- Resolve V2 signer references from local accounts and contacts or caller-supplied algorithm-tagged trusted public keys. Keep detached verification protocol-explicit and embedded verification auto-detectable.

## 2.0.0 (unreleased)

- Prepare the Rust client for the 2.0.0 package line and publish complete crate metadata for crates.io/docs.rs.
- Replace the oversized README with a focused installation, quick-start, protocol-selection, storage, streaming, and trust guide.
- Add a dedicated `API_REFERENCE.md` covering the public crate modules, V1 compatibility surface, V2/versioned facade, streaming, MJKSMAP, persistence, backups, stamps, IPC, and security boundaries.
- Add `CONTRIBUTING.md` with local setup, MSRV, CI commands, examples, fuzzing, API conventions, and a release checklist.
- Add a compile-checked `examples/quickstart.rs` showing account creation, unlock, V2-default signing, and trusted local-account verification.
- Carry forward the client-boundary input, decompression, filesystem-output, regression-test, and cargo-fuzz hardening from the security hardening change.
- Make unsuffixed content, buffered-file, client batch, SignRoom session, and detached MJKSMAP batch signing methods V2-default (Ed25519 + ML-DSA-87 where applicable). Preserve legacy V1 signing through explicit `*_v1` methods and `Versioned*Options::V1` overrides; keep version-dispatched verification for both record versions. Native-path single-file and path-based batch streaming methods are explicitly suffixed `_v1` until V2 format-aware equivalents are available. Legacy MJKSMAP cosigning and the two-step V1 TSA workflow are also explicitly identified as V1.
- Keep the existing IPC signing DTO commands on explicit V1 methods until a separately versioned V2 DTO surface is introduced.
- Clarify that crate release version and on-wire signature protocol version are independent. Both V1 and V2 records remain supported.
- Upgrade the Majik File dependency to 2.0.0 and make new encrypted application envelopes, stamps, and SignRoom files use MJKB V4 by default.
- Use Majik File's first-party Majik Key decryption-identity adapter and preserve zeroizing ML-KEM secret handling.
- Persist a complete TypeScript-compatible schema-v1 `MajikFileJSON` record alongside V4 containers for envelopes, stamps, logs, and SignRoom; keep JSON schema versioning independent from MJKB V4 and preserve legacy V1–V3 restoration.
- Keep legacy V1–V3 decryption and log-envelope restoration compatible while preserving SignRoom's shared-recipient and plaintext-integrity checks.
- Add integration coverage for V4 envelopes, V4 stamps, legacy V3 stamp restore/decryption, and shared multi-recipient SignRoom V4 containers.

## 1.6.0 - 2026-11-28

- Align the Rust client crate and `majik-signature` dependency at 1.6.0.
- Add native-path `sign_batch_detached_paths_stream()` using format-aware canonical readers and the core streaming batch API.
- Add trusted-key `verify_mjks_map_paths_stream()` using the core streaming MJKSMAP verifier.
- Expose batch progress, per-file byte limits, cancellation, and failure-continuation settings.
- Preserve both MJKSMAP and separate MJKSIG batch output modes.
- Align native chunk overrides at 64 MiB maximum to match the core 1.6.0 limit.
- Add preflight bounds for batch count, normalized manifest paths, and MIME metadata before opening any native sources.
- Add adversarial tests for traversal/control characters, normalized duplicate paths, overlong metadata, and oversized batch lists.
- Document public streaming fields/helpers and crate-level modules, correct the TypeScript package link, and add the repository security policy.
- Add tests for multi-file canonical reader preparation and supported chunk boundaries.

## 1.5.1 - 2026-11-27

- Raise the configurable native-path streaming chunk ceiling to 128 MiB.
- Allocate file-copy buffers with fallible reservation and expose a stable `memoryAllocation` error kind.
- Map allocation failures from the core streaming hasher to the same stable client error kind.
- Add streaming-buffer initialization coverage.
