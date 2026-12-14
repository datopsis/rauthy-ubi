# Rauthy on Red Hat UBI 9

[![upstream advisories: 12](https://img.shields.io/badge/upstream_advisories-12-orange)](docs/RUSTSEC-UPSTREAM.md)

First increment of Datopsis's Phase B OpenID Connect provider. Rauthy **0.38.2**
is built from source, including its frontend and WASM modules, natively on amd64
and arm64. This is a qualification candidate, not a production qualification claim.
See [validation evidence](docs/VALIDATION.md) for the actual results and limits.

## Support contract

Supported profile: one Rauthy instance, HTTPS on 8443, mounted certificates and
secrets, external PostgreSQL with verified TLS, persistent `/data` for Hiqlite's
cache, non-root UID/GID 10001, read-only root, no capabilities, and
no-new-privileges. Bootstrap uses upstream declarative JSON. Identity data lives
in PostgreSQL; cache persistence is still required. Admin MFA remains enabled.

Embedded Hiqlite identity storage is **test-only**, outside this image's enforced
production profile. Upstream documents Raft HA, but this repository has not proved
multi-node availability, partitions, recovery, or upgrades. HA, automatic migration
rollback, FIPS certification, SCAP compliance, production backup/restore and
unrestricted upstream configuration are not supported by this increment.
No claim is made that the image or dependencies are vulnerability-free.

## Why is this not zero?

We ship Rauthy as its pinned release publishes it and do not patch upstream locks.
The [upstream advisory report](docs/RUSTSEC-UPSTREAM.md) lists fixable advisories
waiting for a Rauthy release. Both native image jobs verify the exact release lock
and embedded inventory, then compare the live advisory set with that report and
the badge count. Scheduled tracking assigns the owner and comments when the set
changes. Our tooling and any crates we add, override or patch remain blocking;
OS/RPM findings keep the existing UBI rule. No-patch findings remain separately
report-only under the 2026-11-27 decision.

## Build

Use Docker/BuildKit on the native architecture:

```sh
TEST_IMAGE=rauthy-ubi:test bash scripts/build.sh
```

`artifacts/locks/{amd64,arm64}.json` pins the source tag and commit, source SHA-256,
Rust 1.98.0, Node 22.23.5 (bundled npm), wasm-bindgen 0.2.130, UBI image digests,
and runtime RPM NEVRAs and SHA-256. Acquisition verifies downloads; Rust uses
`cargo fetch --locked` followed by `cargo build --frozen`; npm uses the unchanged
upstream package-lock for acquisition and `npm ci --offline` in a network-disabled
build stage. Rauthy's upstream locks are unchanged. Our cargo-auditable build tool uses a
separately hash-pinned [owned tooling lock](docs/ARTIFACT-ACQUISITION.md#owned-cargo-auditable-tooling-lock-2026-12-14)
to fix its dependencies; it remains blocking under RustSec. FIDO metadata is a separately SHA-256-pinned, signature/chain/CRL-verified feed snapshot, transformed offline
by upstream's `fido-mds-prep` tool before the release build. The public feed is
mutable: retain the verified acquisition bundle as evidence after it rotates. Rebuilds
also require current certificates, CRLs and feed nextUpdate. Optional
`FIDO_MDS_CACHE_DIR` reuses only matching feed bytes and always re-verifies them;
see the acquisition guide for the Actions cache and downstream workflow snippet.

Build-stage and runtime RPM closures are separately locked. Dependency acquisition
is online; compilation is network-disabled. Upstream 0.38 removes OpenSSL from
the application dependency graph; the locked OpenSSL CLI remains required for FIDO metadata verification. The RPM closure is
retained for this measurement. Bit reproducibility is not yet proved. Source tarball checksums
are recorded locally over HTTPS, not an upstream signature. Toolchain checksums
come from the publishers' release metadata. See [artifact acquisition](docs/ARTIFACT-ACQUISITION.md).

## Runtime

The 0.38 storage upgrade requires a cold restart and backups; rollback requires
restoring a backup. See [0.38.2 evaluation and upgrade notes](docs/RAUTHY-0.38.2.md).

See [configuration](docs/CONFIGURATION.md) for the exact mount and environment
contract. Never expose ports 8100/8200 publicly: the internal cache uses TLS on
both. No HTTP, redirect, or metrics listener is enabled. The compiled launcher
ignores arbitrary upstream environment overrides and requires every secret before
starting. Root filesystem and capability restrictions must also be supplied by
the container orchestrator; image metadata alone cannot enforce those flags.

```sh
docker run --read-only --cap-drop=ALL --security-opt=no-new-privileges:true \
  --pids-limit=256 --memory=2g --cpus=2 \
  --tmpfs=/tmp:rw,noexec,nosuid,size=64m,uid=10001,gid=10001 \
  -v /srv/rauthy/data:/data:rw \
  -v /srv/rauthy/secrets:/run/secrets:ro \
  -v /srv/rauthy/bootstrap:/bootstrap:ro \
  --env-file /srv/rauthy/nonsecret.env \
  -p 8443:8443 rauthy-ubi:test
```

A shell is not needed by the entrypoint. UBI RPM scriptlet dependencies may retain
a shell in the runtime closure; this is not advertised as a shell-free image.
Do not mount configuration over the enforced profile or override the entrypoint.
Such changes leave this support contract.

## Security and CI

Required checks are exactly `lint`, `configuration security`, and `image`.
The aggregate requires **both** `image (amd64)` and `image (arm64)`.
Every native job builds the pinned datopsis/postgresql-ubi source, checks both
images' revision and lock labels, and runs identical assertions with fresh PKI.
Trivy and Grype independently block fixable High/Critical findings. An RPM vendor
fix is actionable only when it is available from the native UBI repositories;
query errors block. Our-fixable non-RPM fixes block; upstream-only Rust uses the
ownership split below. No exemption lists are accepted.
Full scanner JSON, sanitized assertions, SPDX, provenance and sizes are retained
as CI artifacts. Rust is scanned from the crate list cargo-auditable 0.7.8 embeds in
the `rauthy` binary: the crates actually linked, excluding build-only dependencies.
A separate RustSec gate blocks our-fixable crate advisories with a patched version,
regardless of type or severity. Exact upstream-only shipped advisories are reported;
report or badge drift blocks CI. No-patch and upstream build-only findings remain reported and tracked. See [the RustSec policy](SECURITY.md#shipped-binary-rustsec-gate).
The bundled frontend has no such record, so `/usr/share/rauthy/inventory` keeps the
package.json of every npm package installed from the upstream lock, development
tooling included. That JS inventory is conservative, not proof each package shipped.
The non-required `build-time dependencies` job reports High/Critical findings in the
full upstream lockfiles that are not shipped. It never blocks the image gate. See
[SECURITY.md](SECURITY.md#build-time-dependency-audit-non-blocking).

Install pre-commit using `.github/requirements/pre-commit.txt`, then run
`pre-commit install --install-hooks`. All text uses LF. See [SECURITY.md](SECURITY.md)
and [roadmap](docs/ROADMAP.md).
