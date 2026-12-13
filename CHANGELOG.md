# Changelog

## Unreleased

- Align direct crypto dependencies with the published `majik-key 1.4.0`, `majik-key-client 1.4.0`, `majik-signature 2.2.0`, and `majik-file 1.2.1` crates.
- Migrate contact persistence, events, IPC DTOs, and backups to the versioned Majik Contact V2 model while normalizing legacy V1 contact cards at import.
- Add explicit algorithm-agile V2 client APIs for content and file operations, envelope/policy inspection, revision chains, signing order, seals, chain anchors, MJKSMAP batch and streaming workflows, SignRoom sessions, and TSA tokens.
- Restrict V2 algorithm selection to registered signature algorithms; contacts default to all registered signature public keys they contain, while KEM/key-agreement identifiers cannot be used as signing algorithms.
- Preserve algorithm-tagged V2 digests in history records and V2 sign/verify event payloads, with regression coverage for legacy wire compatibility.
- Align Office streaming ZIP canonicalization with the core handler by rejecting duplicate entry names.
- Add V2-default versioned content and file facades with explicit V1 overrides; embedded file verification detects its record version, while detached verification requires a versioned envelope input. Detached V2 file signing can attach a supplied TSA token and rebuild the `.mjksig` envelope. Embedded V2 file signing also exposes metadata-only history retention.
- Add trusted version-dispatched V1/V2 content, embedded-file, and detached-file verification helpers for caller-held keys, local accounts, and saved contacts; V2 signer projection follows algorithms declared by each record.
- Normalize legacy V1 contacts during SQLite hydration and backup deserialization; strictly parse imported contact-card JSON and reject duplicate object keys.
- Preserve V1 behavior on existing unsuffixed Rust APIs for 1.x compatibility; additive versioned content/file facades default to V2, with any unsuffixed-default change deferred to a future major release.
- Keep legacy unsuffixed signing and file methods on their V1 compatibility surface while the additive versioned facades default to V2; add version-aware batch file verification with per-item failure isolation.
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

