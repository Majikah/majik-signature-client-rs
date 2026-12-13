# Contributing and Development Guide

This guide describes how to work on the Rust client repository. For public application APIs, see [API_REFERENCE.md](API_REFERENCE.md). For threat assumptions and vulnerability reporting, see [SECURITY.md](SECURITY.md).

## Toolchain

- Minimum supported Rust: **1.92** (MSRV).
- Stable Rust with `rustfmt` and `clippy` for normal development.
- Nightly Rust plus `cargo-fuzz` for the libFuzzer harnesses.

Install the toolchains and components:

```sh
rustup toolchain install stable --component rustfmt --component clippy
rustup toolchain install 1.92.0
rustup toolchain install nightly
cargo install cargo-fuzz --locked
```

The crate targets Rust 2021. Use the repository's declared MSRV when adding language features or dependencies.

## Repository map

```text
.
├── Cargo.toml
├── README.md
├── API_REFERENCE.md
├── CONTRIBUTING.md
├── SECURITY.md
├── CHANGELOG.md
├── examples/
│   └── quickstart.rs
├── src/
│   ├── client.rs          # SignatureClient construction and orchestration
│   ├── signing.rs         # Explicit V1 content signing and V1 verification
│   ├── files.rs           # Explicit V1 buffered file operations
│   ├── v2.rs              # V2-default signing and version-dispatched APIs
│   ├── streaming.rs       # Native-path streaming and atomic output
│   ├── mjks.rs            # Buffered MJKSMAP operations
│   ├── contacts/          # Contact/group managers and repositories
│   ├── logs/              # History and activity logging
│   ├── stamps.rs          # Encrypted stamp models and repositories
│   ├── stamps_api.rs      # SignatureClient stamp methods
│   ├── backup.rs          # Backup/restore
│   ├── ipc/               # Transport-agnostic inputs, DTOs, and operations
│   └── ...
├── tests/
│   └── manager.rs
├── fuzz/
│   ├── Cargo.toml
│   └── fuzz_targets/
└── .github/workflows/
    ├── ci.yml
    ├── fuzz.yml
    └── publish.yml
```

The crate is synchronous and does not depend on Tauri. Tauri command registration and webview permissions belong in the separate host/plugin layer.

## Local quality gates

Run the same core checks used by pull-request CI from the repository root:

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
cargo doc --workspace --no-deps
cargo publish --dry-run --package majik-signature-client
```

Check the minimum supported compiler separately:

```sh
cargo +1.92.0 check --workspace --all-targets --all-features
```

Build the runnable example:

```sh
cargo run --example quickstart
```

The quickstart creates an in-memory account and prints no secret material. It is an executable API example, not a recommendation to hard-code a mnemonic or passphrase in a real application.

## Testing guidance

Add tests at the layer where the behavior is implemented:

- Unit tests beside a private helper when behavior is local to one module.
- Integration tests under `tests/` when behavior crosses managers, persistence adapters, or the `SignatureClient` facade.
- Regression tests for every bug/security finding. Prefer a minimized deterministic test case over a one-off manual reproduction.
- Cross-platform tests for filesystem behavior. Avoid Unix-only assumptions unless the test is explicitly gated to Unix.
- Protocol-level cryptographic, malformed-key, envelope, CBOR, Office archive, and canonicalization cases should reuse or complement the corresponding `majik-key` / `majik-signature` suites. Do not copy the same core parser tests into the client if the client adds no distinct behavior.

The client-specific security tests cover input transport, client-level aggregate limits, contact/backup compression boundaries, and native output behavior. Keep the limits documented in [API_REFERENCE.md](API_REFERENCE.md#10-ipc-integration) in sync with implementation changes.

## Fuzzing

The standalone cargo-fuzz package is under `fuzz/`. It contains:

| Target | Boundary exercised |
|---|---|
| `client_file_input` | IPC JSON/Base64 file input decoding; fuzz input never opens a caller-supplied path |
| `contact_import` | Contact-card JSON and compressed share-string imports |
| `signature_containers` | MJKSIG and MJKSMAP container byte parsers |

Run a target locally:

```sh
cargo +nightly fuzz run client_file_input
cargo +nightly fuzz run contact_import
cargo +nightly fuzz run signature_containers
```

Short smoke runs are part of pull-request CI. A weekly/manual workflow provides longer smoke runs. For a longer local session:

```sh
cargo +nightly fuzz run signature_containers -- -max_total_time=300
```

When a crash is found:

1. Keep the reproducer private if it may expose a security issue.
2. Minimize it with the libFuzzer workflow and identify the exact client/core boundary involved.
3. Add a deterministic regression test in the main crate.
4. Commit a small, reviewed corpus seed only when it is useful and safe to publish.
5. Report security-sensitive findings through the private channel described in [SECURITY.md](SECURITY.md).

Fuzz smoke results are not a substitute for sustained fuzzing, code review, or an independent cryptographic audit.

## Design and API conventions

- Make the unsuffixed content, buffered-file, batch, and SignRoom session signing APIs default to V2. Keep V1 signing available through explicit `*_v1` methods and `Versioned*Options::V1` variants; do not coerce V2 records into V1 structs or drop algorithm/hash identifiers. Specialized operations without a V2 implementation (including native-path streaming and the two-step TSA workflow) must use explicit `*_v1` names rather than implying a V2 default.
- New version-aware helpers should dispatch from an explicit record/envelope version. Detached envelopes should carry an explicit version input rather than relying on ambiguous fallback parsing.
- Resolve identity-sensitive verification against independently trusted public keys, accounts, or contacts. Embedded keys are self-asserted.
- Do not treat key-agreement/KEM algorithms as signing algorithms.
- Keep IO at the edge. Core operations should receive byte slices, readers, or explicit native-path inputs according to their resource profile.
- Bound attacker-controlled strings, collections, compressed input, decompressed output, and buffered aggregate sizes at the boundary that allocates or processes them.
- For output files, preserve atomic publication, no-clobber semantics, and symlink protections. Do not reintroduce a check-then-open race.
- Treat event payloads and serialized DTOs as compatibility surfaces. Add tests when changing casing, omission, enum serialization, or error kinds. The current `ipc::ops` signing commands intentionally use explicit V1 methods because their DTOs retain the legacy `MajikSignatureJSON` shape; introduce a separately versioned DTO surface before changing that transport.
- Update README, API_REFERENCE, CHANGELOG, and Rustdoc when public behavior changes.

## Documentation workflow

For every public API addition or behavior change:

1. Update the Rustdoc on the public item and relevant fields.
2. Add or update a runnable example or a focused snippet where it materially improves usage.
3. Update [API_REFERENCE.md](API_REFERENCE.md) with the item and its semantics.
4. Keep [README.md](README.md) focused on onboarding and link to the detailed reference.
5. Add an entry to [CHANGELOG.md](CHANGELOG.md).

Before opening a documentation-focused PR, run at least formatting, Clippy, tests, and Rustdoc so examples remain valid.

## Release checklist

The repository's `.github/workflows/publish.yml` workflow is tag-triggered. A tag matching `v*` starts the reusable CI workflow and then the crates.io publish job. The workflow requires the repository's `CARGO_REGISTRY_TOKEN` secret.

Before publishing:

- [ ] Confirm the package version in `Cargo.toml` is the intended, unused crates.io version.
- [ ] Update the matching `CHANGELOG.md` section and verify docs/badges/links.
- [ ] Check the published dependency versions and MSRV.
- [ ] Run the local quality gates above, including `cargo publish --dry-run`.
- [ ] Review the package contents with `cargo package --list`.
- [ ] Merge the release PR and confirm required CI/fuzz checks.
- [ ] Create and push the matching tag (for example, `v2.0.0`) from the intended release commit.
- [ ] Verify the publish workflow and crates.io package page after it completes.

Do not publish from an unreviewed branch or assume that a successful dry-run has published the crate.

## Pull requests

Keep PRs focused, explain compatibility/security consequences, identify the public methods and formats affected, and include exact test commands/results. Avoid bundling unrelated dependency upgrades with API or protocol changes unless the change specifically requires them.
