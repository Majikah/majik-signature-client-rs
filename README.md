# Majik Signature Client

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-signature-client?logo=rust)](https://crates.io/crates/majik-signature-client) ![crates downloads](https://img.shields.io/crates/d/majik-signature-client?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature-client)](https://badge.socket.dev/cargo/package/majik-signature-client) [![Documentation](https://docs.rs/majik-signature-client/badge.svg)](https://docs.rs/majik-signature-client) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.92%2B-D34516)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature Client** is the synchronous Rust application layer for [Majik Signature](https://github.com/Majikah/majik-signature-rs). It composes the Majik Key account client with signature-aware contacts, file operations, encrypted stamps, history, preferences, backups, and native-path streaming.

The 2.x release line makes protocol V2 the default for new content, buffered-file, client batch, SignRoom-session, and detached MJKSMAP signatures. It preserves explicit V1 signing paths and version-dispatched verification for both protocol generations.

The main entry point is `SignatureClient`. It composes a `KeyClient<SigHooks>` and exposes it through `keys()` / `keys_mut()`.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

---

## Install

> **Upcoming release:** `majik-signature-client 2.3.2` aligns the client with `majik-signature 2.3.0`, including canonical signing-profile presets and version-aware Base64, JSON, and CBOR record handling. It retains the V1 compatibility workflows and the V2-native streaming capabilities introduced in 2.3.1.

```sh
cargo add majik-signature-client --version 2.3.2
```

Or declare it in `Cargo.toml`:

```toml
[dependencies]
majik-signature-client = "2.3.2"
```

The minimum supported Rust version is **1.92**.

## Quick start

This example creates an ephemeral client, generates a mnemonic, creates and unlocks an account, signs content through the unsuffixed API (V2 by default), and verifies against that local account.

```rust
use std::error::Error;

use majik_signature_client::{majik_key_client::MnemonicLanguage, OpContext, SignatureClient};

fn main() -> Result<(), Box<dyn Error>> {
    let mut client = SignatureClient::in_memory();

    // Replace this placeholder with a passphrase collected by your application.
    let passphrase = "replace-with-a-user-supplied-passphrase";

    let mnemonic = client
        .keys_mut()
        .generate_mnemonic(128, MnemonicLanguage::En)?;

    let account = client.keys_mut().create_account(
        &mnemonic,
        passphrase,
        Some("Example account"),
        None,
        MnemonicLanguage::En,
    )?;

    client
        .keys_mut()
        .unlock_account(&account.id, passphrase)?;

    let context = OpContext::default();

    // Unsuffixed signing defaults to V2 with the default hybrid profile.
    let signed = client.sign(b"Hello, Majik!", None, &context)?;

    // Resolve trust from the local account instead of using embedded keys.
    let verification = client.verify_versioned_for_account(
        b"Hello, Majik!",
        &signed.signature,
        None,
        None,
        &context,
    )?;

    assert!(verification.is_valid());
    Ok(())
}
```

This is a functional example, not a production key-management recipe. Do not hard-code passphrases, log mnemonics, or persist recovery material in application logs or ordinary configuration files. `in_memory()` is volatile: its accounts, contacts, logs, and stamps are lost when the client is dropped.

A runnable version is kept in [`examples/quickstart.rs`](examples/quickstart.rs).

## Protocol versions and API compatibility

There are two independent version numbers:

- **Crate version** (currently `2.3.2` for the planned release) versions this Rust library's public API and package.
- **Signature protocol version** (V1 or V2) identifies the signature record and wire format being processed.

The crate supports both protocol generations. The unsuffixed content, buffered-file, batch, SignRoom session, and detached MJKSMAP signing methods use V2 by default:

The client delegates signature record schema validation and protocol dispatch to the
`majik-signature 2.3.0` core dependency. Use `parse_versioned_signature_str()`
for raw JSON or canonical Base64 input, `parse_versioned_signature_cbor()`
for standalone CBOR records, and `get_signature_protocol_version()` after parsing.
Malformed or unsupported V2 records are not retried as V1. The core namespace is
also re-exported for lower-level operations such as version-aware commitment and
digest verification; those require independently trusted signer keys and,
for digest verification, an independently established digest.


- `sign(..., None, ...)`, `sign_text(..., None, ...)`, `sign_content(...)`, `sign_and_serialize(...)`, `sign_to_json(...)`, and `sign_and_detach(...)` create or serialize V2 records using the default Ed25519 + ML-DSA-87 profile.
- `sign_file(..., None, ...)` and `sign_file_detached(..., None, ...)` create V2 file records/envelopes.
- `batch_sign_files(...)` and `sign_session_file(...)` use the V2 client batch and SignRoom session APIs.
- `sign_batch_detached(...)` creates a V2 MJKSMAP or separate V2 detached sidecars; use `sign_batch_detached_v1(...)` only for legacy V1 MJKSMAP output.
- Pass `VersionedSignOptions::V1(...)`, `VersionedFileSignOptions::V1(...)`, or `VersionedDetachedFileSignOptions::V1(...)` for legacy V1 output.
- The prior V1 content, buffered-file, batch, and SignRoom session signing methods remain available with explicit `*_v1` names, including `sign_v1`, `sign_text_v1`, `sign_file_v1`, `sign_file_detached_v1`, `batch_sign_files_v1`, `sign_session_file_v1`, and `sign_batch_detached_v1`.
- Native-path single-file streaming follows the same default: unsuffixed sign/verify methods use V2; legacy V1 operations end in `_v1`. `cosign_mjks_map_v1` and the two-step TSA methods ending in `_v1` remain legacy workflows.
- `verify_versioned(...)` and `verify_file_versioned(...)` dispatch according to the declared record version. Detached verification takes an explicit V1 or V2 envelope input.
- The older unsuffixed verification functions such as `verify` and `verify_file` are still V1-specific; use version-dispatched verification for V2 records.

`sign_versioned` and the `*_versioned` file methods remain available as explicit version-dispatch entry points. See [API_REFERENCE.md](API_REFERENCE.md) for the method map and migration notes.

## Choose the right file API

| Need | Use | Memory behavior |
|---|---|---|
| Sign or verify bytes already in memory | `files` or `v2` methods | Caller owns the input buffer; operations are byte-slice based. |
| Sign/verify a native file with a format-aware handler and return bytes | Buffered file methods | Uses in-memory byte buffers. |
| Sign/verify very large files by native path | `streaming` methods | Fixed-size chunks; source file is not converted to a full `Vec<u8>` or Base64 payload. |
| Sign a file set into an MJKSMAP manifest | `mjks` or V2 streaming batch methods | Buffered and path-backed variants are available. |

Native-path single-file streaming follows the same V2-default convention as the rest of the client. Use unsuffixed `sign_file_embedded_stream`, `sign_file_detached_stream`, `verify_file_embedded_stream`, and `verify_file_detached_stream` for V2. Equivalent explicit `*_v2` aliases remain available, while legacy V1 signing and verification use `*_v1` names. The V1 path-based MJKSMAP batch function remains `sign_batch_detached_paths_stream_v1`; V2 streaming batch input is reader-based through `sign_batch_detached_v2_stream`. Native-path single-file operations use the same format-aware canonical readers, fixed-size chunks, cancellation, progress, optional size ceilings, and atomic output publication. V2 retains algorithm-tagged content hashes and checks policy, revision-chain, signature-revision, and seal integrity without converting the file to a full `Vec<u8>` or Base64 payload. Default chunk size is 1 MiB and supported overrides are 64 KiB through 64 MiB. Format-aware path streaming covers PDF, MP4/MOV, PNG/JPEG, MP3, FLAC, WAV, Office/ODF, and Matroska/WebM handlers; unsupported formats or layouts are rejected rather than silently treated as equivalent. See [API_REFERENCE.md](API_REFERENCE.md#6-native-path-streaming) for support notes.

The IPC `FileInput` boundary has its own limits: 1 GiB for a path-backed file by default, 64 MiB for inline Base64 input/output, and a 1 GiB aggregate limit for client IPC batch/revision inputs. These limits do not mean every direct byte-slice API silently reads a path or allocates the same way.

## Encrypted file storage

The client uses [Majik File 2.x](https://github.com/Majikah/majik-file-rust) for encrypted
application data. New stamps, log envelopes, and SignRoom documents are created as **MJKB V4**
containers by default. V4's authenticated wire metadata remains deterministic CBOR, and the
client also persists a complete schema-v1 `MajikFileJSON` record alongside the binary to match
the TypeScript SDK. The JSON record includes the file ID, owner, names/MIME type, sizes, SHA-256
hash, nonce, participants, algorithms, compression metadata, timestamps, and signature slot.

The JSON `schema_version` versions the record shape and is independent of the MJKB wire version
(the binary format version is 4). This makes Rust-created V4 envelopes and stamps restorable
through TypeScript's `MajikFile.fromJSON(..., binary)` hydration path without treating the
application JSON as a replacement for the authenticated CBOR metadata. Existing V1–V3
containers and persisted legacy stamp `fileJson` records remain readable.

The current SignRoom in-memory workflow intentionally creates one shared V4 container for the
issuer and session-pinned recipients. Its IPC result includes both the full `fileJson` record and
the record ID alongside the encrypted bytes. Its plaintext size and integrity commitments
remain enforced by the client. For large native-path operations, use the separate streaming
APIs; the bounded in-memory Majik File facade is not a replacement for streaming.

## Storage and lifecycle

- **Ephemeral:** `SignatureClient::in_memory()` is useful for tests, demonstrations, and intentionally volatile sessions.
- **SQLite:** `SignatureClient::with_sqlite(shared_connection)` creates the key, state, contacts, groups, stamp, and log tables on an application-supplied shared SQLite connection. Call `hydrate()` after constructing a persistent client.
- **Custom repositories:** `SignatureClient::new(...)` accepts the key/state repositories and contact, history, activity, and stamp managers for custom storage integrations.

Account creation, import, unlock, lock, and active-account operations are exposed through `client.keys_mut()`. Contact access that needs direct manager queries is available through `client.with_contacts(|contacts| ...)`.

## Verification and trust

A valid signature proves that the supplied signature verifies for the public key used in verification. It does **not** establish that the key belongs to a claimed person or organization.

For identity-sensitive verification, resolve a key or contact from an independently authenticated source and use the trusted-key/account/contact helpers. The convenience versioned verifier can verify against public keys embedded in a record when no trusted signer is supplied; embedded keys are self-asserted and must not be treated as an identity trust decision. For a multi-signer V2 envelope, provide every trusted participant and set `allow_embedded_signers: false` when the complete signer set must be independently trusted.

The crate is an application integration layer, not a replacement for host authorization, secure secret input, encrypted-at-rest storage, OS sandboxing, or an independent cryptographic audit.

## Documentation

- [API_REFERENCE.md](API_REFERENCE.md) — public API map, V1/V2 behavior, streaming, persistence, limits, and migration notes.
- [CONTRIBUTING.md](CONTRIBUTING.md) — local setup, test/lint/docs/fuzz commands, project layout, and release checklist.
- [SECURITY.md](SECURITY.md) — threat assumptions, input boundaries, fuzzing, and vulnerability reporting.
- [CHANGELOG.md](CHANGELOG.md) — release history.
- [Generated Rust API docs](https://docs.rs/majik-signature-client) — complete signatures, fields, trait implementations, and source links.

## License

Apache-2.0. See [LICENSE](LICENSE).
