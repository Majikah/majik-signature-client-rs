# Rust fuzz targets

These cargo-fuzz harnesses focus on the Rust client ingress and container parsing boundaries.
They intentionally avoid loading filesystem paths supplied by fuzz input and do not perform
account unlocks or signature verification.

Install the nightly toolchain and cargo-fuzz, then run from the repository root:

    cargo +nightly fuzz run client_file_input
    cargo +nightly fuzz run contact_import
    cargo +nightly fuzz run signature_containers

The scheduled/manual GitHub Actions workflow runs short smoke sessions. Longer local sessions can
use a higher duration. Reproducers should be minimized and committed as regression tests rather
than relying only on corpus files.
