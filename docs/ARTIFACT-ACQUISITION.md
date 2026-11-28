# Artifact acquisition

Release discovery on 2026-11-13 used GitHub's releases/latest and git/ref/tags APIs:
v0.37.2 resolves to fe6bcb95192e8a83c29e2b525bf4960933bea3bd. Fetches use the commit
archive URL and verify a recorded SHA-256; this is integrity pinning, not a publisher
signature. Rust hashes come from channel-rust-1.95.0.toml; Node hashes from its
SHASUMS256.txt; wasm-bindgen hashes from GitHub release asset metadata. The
cargo-auditable 0.7.7 crate hash is the crates.io registry checksum; its own
published Cargo.lock is fetched with `--locked` and built offline with `--frozen`.

Runtime RPMs were resolved with weak dependencies disabled against UBI 9 BaseOS,
AppStream, and CodeReady Builder, per architecture. NEVRAs and hashes are recorded
in each lock. The image builder checks checksums, queries exact RPM identities,
and verifies Red Hat signatures before installation. No other repository is
allowed in the vulnerability availability query. Base OCI indexes are pinned by
digest. The same builder repository configuration is captured before installing
query tools for the vulnerability gate.

Lock updates are code changes: regenerate both architectures, inspect upstream
release/security notes, verify tag/commit association and all checksums, run the
full native workflow. Do not handwave unavailable artifacts or replace hashes to
make downloads pass. Build-stage RPMs are separately locked and checksum/signature verified.
The repository resolver is an explicit maintenance operation, never part of builds.

Borrowed security gate and tests come from datopsis/postgresql-lakekeeper-ubi.
The gate records vendor-fixed RPM findings deferred for lack of a UBI fix and keeps
unfixed findings in full reports. Deferral is a repository availability result,
not an exemption or exploitability judgment. Missing scanner reports fail closed.

The source archive does not contain the required FIDO MDS dataset. Its raw JWT
feed is separately checksum-pinned, then transformed offline by upstream's debug
`fido-mds-prep` bootstrap tool. The final release build still enforces a nonempty
dataset. Upstream's transformer authenticates download transport but does **not**
verify the JWT signature. This repository does not claim stronger publisher
verification. The feed URL is mutable: preserve the verified bundle for historical
rebuilds; a changed feed must fail checksum validation until an explicit lock
refresh. FIDO metadata freshness/attestation policy is not production-qualified.

## RustSec CI tool and evidence

`artifacts/cargo-audit.lock.json` pins the official cargo-audit 0.23.0 Linux GNU
release archives for native amd64 and arm64 by SHA-256. CI downloads the archive,
checks its bytes before extracting only the executable, and checks its version.
No cargo-audit compilation or unpinned tool installation is used. To refresh the
tool, review the [official releases](https://github.com/rustsec/rustsec/releases),
verify both asset hashes against publisher release metadata, update both pins in a
normal PR, and require both native CI jobs. A checksum pin records integrity over
HTTPS; it is not a release signature verification claim.

The audited input is the binary copied from the freshly built image. Its
cargo-auditable `.dep-v0` section supplies the runtime crate set. The original
upstream Cargo.lock is read from the acquired source archive and rechecked against
the architecture lock before use. Generated runtime-only Cargo.lock files are
audit inputs only; no upstream/build lock is modified. Both inventories use one
fresh HTTPS clone of the official [RustSec advisory database](https://github.com/RustSec/advisory-db).
The exact database commit, tool/archive hashes, binary hash and lock hash are
retained in each architecture's `rustsec-*` evidence artifact.

See [the RustSec gate policy](../SECURITY.md#shipped-binary-rustsec-gate) for the
patched-field rule and scheduled report-only issue. The issue records the evidence
run; it never updates dependency locks or opens PRs. Native build, runtime,
provenance and scanner validation run only in GitHub Actions. Missing build output
means the RustSec gate cannot establish coverage, not that it found no advisories.
