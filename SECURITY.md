# Security policy

This initial image is under qualification. Only the pinned release and enforced
single-node PostgreSQL/TLS profile are in scope; no production support SLA or FIPS
certification is promised. Report vulnerabilities through the repository's private
GitHub vulnerability reporting channel when available, or upstream Rauthy's security
contact. Never put tokens, passwords, keys or identifying production logs in issues.

Both Trivy and Grype must execute successfully. Fixable High/Critical findings
block: UBI-installable RPM fixes, our-fixable non-RPM findings, and repository query
errors. Rust scanner findings can be reported only when crate/version and advisory
ID or alias match the verified upstream-only RustSec inventory below; unknown
classifications still block. There are no exemptions or suppression files. Unfixed/deferred findings
remain visible and must be monitored. Rust findings come from the binary's embedded
cargo-auditable crate list, so build-only crates (for example the `zip` used by the
utoipa-swagger-ui build script) are outside the image scan. The JS inventory
conservatively includes development tooling.

## Build-time dependency audit (non-blocking)

The separate `build-time dependencies` CI job keeps build-time findings visible
without changing the image gate. It Trivy-scans the full pinned upstream
`Cargo.lock` and `frontend/package-lock.json`, build and development dependencies
included. It lists every High/Critical finding whose package and version are in
neither architecture's shipped image inventory. Each finding shows its package,
version, fixed version, and the build step that uses it. Build steps come from
`cargo metadata` for linux amd64/arm64 and wasm32, and from the package-lock flags.
It also flags crates linked into the WASM modules: those ship inside the binary but
are not in its cargo-auditable list. The job never blocks a release. It errors if
the source, lockfile scan, Cargo graphs or image inventories are missing, or if
scan coverage is too low. Scheduled and manual runs on `main` comment on the
tracking issue "Build-time dependency vulnerabilities (scheduled tracking)" only
when the finding set changes. Pull requests preview that update read-only.
Do not modify upstream lockfiles without explicitly flagging the dependency change
for the owner. Do not relax TLS, runtime, or CI checks to make a release pass.

## FIDO metadata acquisition

The MDS snapshot is now authenticated independently of upstream's transformer.
`scripts/fido_mds.py` verifies RS256 (RSA PKCS#1 v1.5/SHA-256), the signing key,
RFC5280 certificate path and validity at verification time, and authenticated,
current CRLs for the leaf and intermediate. Trust is exclusively the checked-in
SHA-256-pinned GlobalSign Root R46 documented by FIDO; system trust is disabled.
The leaf must be a non-CA with digitalSignature usage and match
`mds.fidoalliance.org`. A lower serial, changed bytes at the same serial, malformed
or expired `nextUpdate`, unsupported algorithm/header, or missing/stale/invalid
CRL fails closed. Acquisition and the network-disabled build use the same code;
the build uses the already hash-locked OpenSSL/Python RPMs. No new Python or cryptographic dependency was added.

Builds may use an optional `FIDO_MDS_CACHE_DIR/fido-mds.jwt` only when its bytes
match the locked SHA-256. A missing or wrong-hash entry falls back to the live URL;
a live hash mismatch is fatal. Cache hits still fetch fresh CRLs and run the full
signature, pinned-root chain, revocation, serial and freshness verification on
every acquisition. Matching-hash bytes that fail any of those checks are rejected.
Only successfully verified bytes populate the bundle and a new cache file. A
cache is a byte transport, never a stored authentication or freshness verdict.

GitHub Actions restores the exact hash key in a single warm-up job, always
verifies, then explicitly saves before native builds. Both native jobs restore
and re-verify. This reduces FIDO HTTP 429s and avoids two cold matrix downloads.
The temporary Actions cache is not Git/LFS content; the 1 MiB added-file gate,
upstream npm lock and vulnerability gates are unchanged. No cached CRLs or
verification results bypass live revocation/freshness checks.

The live FIDO URL serves only the latest feed. After publication, a cold or
missing cache pinned to an older serial fails SHA-256 until the locks are
refreshed, even if that older feed has not expired. The owner accepts regular
verified release-cadence refreshes (2026-11-25) and temporary caching (2026-11-26).
Cached bytes may remain usable only while every current verification check passes;
cache eviction or access restrictions can still make older serials unavailable.
No feed is vendored in Git or LFS.
The daily/manual main-only workflow fully verifies the live feed and opens or
updates one tracking issue for a newer serial; it never updates locks or opens
a PR. Release maintenance must review that evidence and refresh the locks, not
bypass verification. On or after nextUpdate at 00:00 UTC, builds also fail closed
with no freshness grace period. Existing running instances are not automatically
updated or stopped by this build-time policy.

See [acquisition](docs/ARTIFACT-ACQUISITION.md#fido-mds-verification-and-refresh)
for specification references and maintenance. This authenticates the published
snapshot; it does not independently validate vendor assertions, authenticator
attestation roots/revocation or runtime attestation decisions. No OCSP check is
made: revocation uses CRLs. Trust-anchor revocation is an owner-reviewed pin
change, not an automatic network trust update. This is not full production
qualification of FIDO metadata freshness or attestation policy.

## Shipped-binary RustSec gate

The native jobs also audit the actual `/usr/local/bin/rauthy` ELF. This separate
blocking check uses the `.dep-v0` cargo-auditable inventory (format 2 or newer),
not an inferred source dependency graph or panic-string recovery. Runtime
packages are matched to the checksum-verified, unchanged upstream Cargo.lock;
build-kind entries are excluded from the shipped set. Missing metadata,
ambiguous identities, source mismatches, tool errors and incomplete reports fail
closed. Both the full lock and generated runtime-only audit inventory are scanned
against the same fresh RustSec database snapshot, whose commit is recorded.

The owner decision of 2026-12-14 splits fixable shipped advisories by ownership.
An upstream-only crate must exactly match the checksum-verified, unmodified
Cargo.lock of the pinned Rauthy release. These findings are reported in
[docs/RUSTSEC-UPSTREAM.md](docs/RUSTSEC-UPSTREAM.md), with advisory, version,
patch requirement, CVSS/aliases, an actual embedded dependency path and upstream
tracking link where recorded. Both native jobs require the complete generated
report (including count and IDs) and README badge count/color to match the live
image result. New advisories and resolved advisories both fail on report drift.

Every our-fixable shipped crate with a patched version blocks, regardless of type
or severity: crates we add, override or patch cannot use the upstream-only class.
Inventory absence, ambiguous identity, disagreement with the release lock, missing
dependency paths, unknown classification and audit errors fail closed. The
cargo-auditable build tool's checksum-pinned owned build lock is also audited; its
fixable findings block because we choose that tool version. New Rust tooling must
be included in the blocking audit before use. Prebuilt cargo-audit retains its
existing publisher/archive integrity checks; this is not a source audit of its
executable. No-patch (including unmaintained) and upstream build-only/unselected
findings keep the 2026-11-27 report-only policy. There are no advisory ignore lists.
Cargo-audit's finding exit code is parsed; the final mandatory gate applies this
policy after runtime/scanner collection. The Trivy/Grype UBI rule remains
independent and blocking for our-fixable findings.

Cargo-audit 0.23.0 is downloaded as an official prebuilt native executable using
`artifacts/cargo-audit.lock.json` SHA-256 pins; it is never compiled in CI. These
pins follow lakekeeper-ubi #28. The embedded-inventory approach follows
datopsis-authz #9; their older warning policies do not override this policy.
Reports retain tool/archive hash, binary hash, upstream lock hash, database commit,
embedded inventory, both audit inputs and raw JSON. Yanked-version registry checks
are disabled in this RustSec check: yanking is not a RustSec advisory. Existing
scanner checks remain intact.

Scheduled/manual runs on main maintain one issue titled "RustSec report-only
advisories (scheduled tracking)" with the default GITHUB_TOKEN. Only that job has
issue write access; PR runs never write issues. It assigns `joey-huckabee`, reuses
the issue on recurrence and closes it when the tracked report-only set is empty. It requires both native reports,
even when the image gate is red, and never treats missing evidence as a clean
set. It comments only when report-only identities, patched requirements, shipped
status or advisory remediation text change. It flags newly available fixes,
including our-fixable advisories promoted to blocking, and flags changed advisory
text for review of replacement guidance. It reuses a closed tracking issue instead
of creating another. It does not independently discover replacements outside the
RustSec advisory text; reviewers must assess replacement suitability.

This checks the embedded Rust runtime inventory, which can be conservative under
Cargo metadata's known limitations. It does not prove absence of vulnerabilities,
scan native C code, or reconstruct Rust dependencies of embedded WASM/frontend
assets. The existing image scans and build-time audit retain their coverage and
limitations. Updating upstream dependencies remains a separate reviewed change.

Cargo-auditable 0.7.8 is the unmodified official publisher crate archive, pinned by
SHA-256 in both architecture locks. Its bundled Cargo.lock has a separate recorded
SHA-256, checked before tool dependency resolution. Our separate
`artifacts/cargo-auditable.Cargo.lock` replaces only this build tool's lock;
its `build_cargo_lock_sha256` is pinned in both architecture locks, checked during
acquisition, included in the bundle checksum manifest and checked by the RustSec
gate. Both release locks from Rauthy remain unchanged. Acquisition uses `--locked`,
offline installation uses `--frozen`, and the final build checks all three locks
for mutation. This release includes the
[upstream proc-macro classification correction and format bump](https://github.com/rust-secure-code/cargo-auditable/commit/b81dabf6be3f25f1217e078fee7a502ef6c2b423),
so it emits format 2 natively. There is no local source patch. The RustSec format
>=2 guard and ownership/patch admission rule remain enforced. Cargo-audit itself
still uses only the checksum-pinned prebuilt executables.

Acquisition retries are limited to three attempts for connection errors, timeouts,
HTTP 429 and 5xx, with 2 s / 8 s backoff and capped Retry-After (60 s). Every attempt
uses a fresh temporary file; incomplete transfers are discarded. Complete locked
artifacts, including the locked FIDO feed, must pass size and SHA-256 checks before
publication. Hash mismatch and non-429 HTTP 4xx fail immediately; 404 is never
retried. FIDO publisher verification remains mandatory and unchanged. There is
no artifact mirror or alternate-source fallback (owner decision #15, 2026-11-28).
