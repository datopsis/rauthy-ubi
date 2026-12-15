# Artifact acquisition

Release discovery on 2026-12-13 used the official release and git/ref/tags APIs:
v0.38.2 resolves to 20f0c20dad27639f4237028a7b33008b0bd026e5. Fetches use the commit
archive URL and verify a recorded SHA-256; this is integrity pinning, not a publisher
signature. Rust hashes come from channel-rust-1.98.0.toml; Node hashes from its
SHASUMS256.txt; wasm-bindgen hashes from GitHub release asset metadata. The
cargo-auditable 0.7.8 crate hash is the crates.io registry checksum; its own
published Cargo.lock is hash-verified, then replaced only for this tool with our
separately pinned owned lock. Its dependencies are fetched with `--locked` and
built offline with `--frozen`; Rauthy release locks remain unchanged.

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

## FIDO MDS verification and refresh

The source archive omits the required FIDO dataset. The separately pinned raw
JWT is verified by `scripts/fido_mds.py` before upstream's offline `fido-mds-prep`
transformation. The nonempty release dataset requirement remains enforced.

The verifier follows the [MDS3 processing rules, §3.2](https://fidoalliance.org/specs/mds/fido-metadata-service-v3.1-ps-20250521.html#metadata-blob-object-processing-rules)
and [payload/JOSE definitions, §§3.1.6–3.1.7](https://fidoalliance.org/specs/mds/fido-metadata-service-v3.1-ps-20250521.html#metadata-blob-payload-dictionary):

- Explicit RS256 allowlist and RSA key binding; verify the original compact JWS
  signing input with PKCS#1 v1.5/SHA-256. Reject other algorithms, `x5u`, critical
  extensions and unknown header fields rather than interpreting them partially.
- Verify the x5c RFC5280 path, certificate signatures, CA/path/key usage
  constraints, validity periods and signing hostname with OpenSSL strict mode.
  No system CA trust is used. `artifacts/fido-mds/root.pem` is the GlobalSign
  Root R46 documented on the [official FIDO MDS page](https://fidoalliance.org/metadata/).
  `trust.json` records its official download URL and DER SHA-256
  `4fa3126d8d3a11d1c4855a4f807cbad6cf919d3a5a88b03bea2c6372d93c40c9`.
  The cross-signed R46 supplied in x5c is untrusted input; the path terminates
  at the independently pinned self-signed R46.
- Fetch CRLs from the two reviewed HTTPS endpoints in `trust.json`, not from
  arbitrary JWT URLs. OpenSSL `-crl_check_all` verifies their signatures,
  issuers, validity and revocation status across the leaf/intermediate path.
  Missing, stale or invalid CRLs block. OCSP is not checked. The trust anchor's
  withdrawal/replacement requires an owner-reviewed pin change. An issuer or
  algorithm rotation may require reviewed verifier/configuration changes.
- Require a positive integer `no` at least as high as the current lock; reject
  same-serial content changes. Require ISO date `nextUpdate` strictly after
  today's UTC date (the deadline is UTC midnight). No grace period is allowed.

Acquisition checks SHA-256 and publisher verification, including fresh CRLs.
Those CRLs accompany the bundle; the build rechecks it using the hash-locked
OpenSSL/Python RPMs immediately before offline transformation. Old bundles stop
working when certificates, CRLs or `nextUpdate` expire; retaining bytes preserves
integrity evidence, not indefinite permission to consume stale metadata.
The maintenance/host checks use installed OpenSSL 3 and Python's standard library;
there is no new Python or cryptographic dependency. Upstream lockfiles are unchanged.

The verified refresh on 2026-12-15 is serial **310**, `nextUpdate` **2027-01-01**, SHA-256
`11854a57d0ebe260f45fd365aa34cb65303b3f678e187f20f6e57757c6974716`.
`artifacts/fido-mds/refresh-evidence.json` records the verification time and
exact change from serial 309. This authenticates publisher bytes, not the truth
of vendor assertions, entry attestation roots/revocation, or runtime attestation
policy. Full production qualification remains outstanding.

To refresh both architecture locks only after all verification succeeds:

```sh
python3 scripts/fido_mds.py refresh --crl-dir /tmp/mds-crls --fetch-crls --output /tmp/mds-evidence.json
```

Review the lock diff and evidence, run lightweight tests/pre-commit, then submit
one PR for existing native amd64/arm64 Actions builds, scans and runtime tests.
The FIDO URL serves **only the latest feed**, not historical serials. A live
fetch pinned to an older serial fails the checksum check after each publication,
even while that older feed is still fresh. A temporary, hash-keyed CI cache can
supply the locked bytes without contacting that URL, but cannot authorize stale
or otherwise invalid metadata. On a cache miss or eviction, an older serial may
be unavailable until the locks are refreshed. No feed is vendored in Git or LFS,
and there is no checksum or freshness exemption. The owner accepts verified
refreshes as part of the regular release cadence (2026-11-25) and temporary CI
caching to reduce HTTP 429 responses (2026-11-26). The scheduled tracking issue
prompts refreshes; it never changes locks automatically.

On or after `nextUpdate` at 00:00 UTC, the verifier also rejects the feed even if
the URL has not changed; there is no grace period. Refresh to a newer verified
feed before that deadline. This build-time policy does not refresh or stop
existing running instances.

The daily (07:17 UTC)/manual `FIDO MDS refresh tracking` workflow runs only on `main`, never
on pull requests. It uses the same verifier in read-only report mode, fails on
any verification error and only reports higher serials. With the default
GITHUB_TOKEN and job-scoped `issues: write`, it opens or updates one marked
tracking issue, reopening it if necessary, with verification evidence and the
exact lock patch. Workflow concurrency prevents duplicate creates. It never
writes a lock, creates a branch or opens a PR. PR-based automation would require
the repository setting **Allow GitHub Actions to create and approve pull requests**;
enabling that is an owner decision. No repository setting is changed here.


### Temporary CI feed cache

`FIDO_MDS_CACHE_DIR=/path/to/cache bash scripts/build.sh` enables an optional
pre-fetched feed directory. The only candidate is `fido-mds.jwt` in that directory.
A locked SHA-256 match supplies the bytes; an absent file or wrong hash causes a
live download. A live hash mismatch fails closed. Every invocation fetches fresh
CRLs and performs the full signature, pinned-root chain, certificate validity,
revocation, serial, nextUpdate and exact lock comparison, even on a cache hit.
A matching hash whose signature, certificate/CRLs, serial or freshness fails is
rejected, with no fallback that could bypass that failure. The build also retains
its offline verification with the locked OpenSSL/Python RPMs.

Only after successful verification are feed bytes written to the acquisition
bundle and a newly populated cache file (atomic replacement). Nothing from the
cache is trusted merely because GitHub restored it. No CRLs, verification verdicts
or expiry grace periods are cached. Cached bytes become unusable on nextUpdate
at 00:00 UTC, or earlier if certificate/CRL verification fails.

CI uses one `FIDO metadata` job to restore `fido-mds-<locked SHA-256>`, verify it on
**every run**, and save only the verified JWT. It runs before the two native jobs,
which restore the same portable bytes and verify again. This avoids concurrent
live feed fetches on a cold CI run. Restore and save use separately pinned
`actions/cache` actions; save follows verification explicitly so the later,
honestly red SvelteKit gate does not discard a verified cache entry. There are no
prefix restore keys and no change to the 1 MiB Git added-file gate. Cache files
are temporary, ignored CI data, not repository content or a permanent archive.
The scheduled live-feed tracking job deliberately does not use this cache.

#### Downstream source builds

For `datopsis-authz`, `lakehouse-integration`, or another Linux workflow, paste
these steps **after the existing checkout of the approved rauthy-ubi revision
into `rauthy-ubi/`**. That revision must contain this cache support. Python 3 and
OpenSSL 3 must be available, as for the source build itself. The example saves
immediately after successful verification, before the image build or later gates:

```yaml
- name: Read locked Rauthy FIDO cache key
  id: rauthy-fido-key
  working-directory: rauthy-ubi
  run: |
    python3 - <<'PYCODE' >> "${GITHUB_OUTPUT}"
    import json, re
    digest = json.load(open('artifacts/locks/amd64.json'))['downloads']['fido-mds']['sha256']
    assert re.fullmatch('[0-9a-f]{64}', digest)
    print(f'key=fido-mds-{digest}')
    PYCODE
- name: Restore Rauthy FIDO feed bytes
  id: rauthy-fido-cache
  uses: actions/cache/restore@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
  with:
    path: .fido-mds-cache/fido-mds.jwt
    key: ${{ steps.rauthy-fido-key.outputs.key }}
- name: Verify Rauthy FIDO feed (always, including cache hits)
  id: rauthy-fido-verified
  working-directory: rauthy-ubi
  env:
    FIDO_MDS_CACHE_DIR: ${{ github.workspace }}/.fido-mds-cache
  run: python3 scripts/artifacts.py acquire-fido artifacts/locks/amd64.json --output "${RUNNER_TEMP}/rauthy-fido-check"
- name: Save verified Rauthy FIDO feed bytes
  if: ${{ success() && steps.rauthy-fido-verified.outcome == 'success' && steps.rauthy-fido-cache.outputs.cache-hit != 'true' }}
  uses: actions/cache/save@55cc8345863c7cc4c66a329aec7e433d2d1c52a9 # v6.1.0
  with:
    path: .fido-mds-cache/fido-mds.jwt
    key: ${{ steps.rauthy-fido-key.outputs.key }}
- name: Build Rauthy from the pinned source
  working-directory: rauthy-ubi
  env:
    FIDO_MDS_CACHE_DIR: ${{ github.workspace }}/.fido-mds-cache
    TEST_IMAGE: rauthy-ubi:test
  run: bash scripts/build.sh
```

The build step re-verifies the cached feed; do not skip it based on `cache-hit`.
For parallel consumers, put the restore/verify/save sequence in one warm-up job,
then have build jobs `needs` that job and restore its key, as this repository's
CI does. Each workflow should share the exact same cache path and key pattern.
[GitHub caches are scoped by repository, branch, key and cache version](https://github.com/actions/cache#cache-scopes):
the same digest key reuses bytes within eligible runs in that repository; it does
not share storage between datopsis-authz and lakehouse-integration. Caches are
subject to eviction and branch access rules, and fork runs may be unable to save.
A cold, rate-limited download still fails closed; the cache does not remove the
need for verified release-cadence lock refreshes.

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

## Bounded download retries

Owner decision #15 (2026-11-28): retries only; no artifact mirror. Artifact
acquisition and live FIDO downloads share `scripts/artifact_download.py`.
Each download gets at most three attempts, with 2 s then 8 s backoff, for
connection failures, timeouts, HTTP 429 and HTTP 5xx. Retry-After seconds or HTTP
dates can extend that delay, capped at 60 s. Other HTTP 4xx, including 404, fail
immediately with the status and URL. Certificate trust errors are not retried.

Each attempt streams into a fresh temporary file. Content-Length, when present,
is checked against the actual byte count; an optional exact size pin and the
existing 32 MiB MDS/CRL limit are enforced. Interrupted/short transfers are
discarded before retrying. A complete transfer must pass its locked SHA-256
before atomic publication. Hash mismatches, empty/oversize bodies and other
integrity errors are fatal, without retry. Existing cached artifact hashes remain
mandatory. No download failure changes a pin or chooses an alternate URL.

Locked FIDO acquisition uses the same retry/hash checks before the unchanged full
publisher verification and cache publication. MDS refresh/report fetches cannot
know a new feed's hash in advance: they compute its digest and still require the
existing signature, root/chain, CRLs, serial and freshness checks before recording
it. CRLs likewise retain signature/revocation validation; retries never cache or
substitute a verification verdict. This does not make a 404 or a republished,
changed feed recoverable without an owner-reviewed lock refresh.


## Owned cargo-auditable tooling lock (2026-12-14)

The first upstream-only policy run correctly blocked four advisories in the
publisher's tooling lock: serde_json 1.0.145 (RUSTSEC-2026-0649, -0650, -0659)
and rustix 1.1.2 (RUSTSEC-2026-0486). These are ours to fix, outside the
upstream-only Rauthy policy. Cargo-auditable 0.7.8 remains the publisher source;
its code and format-2 inventory implementation are unpatched.

[Actions resolution and audit](https://github.com/datopsis/rauthy-ubi/actions/runs/49310884138)
used the pinned Rust 1.98.0 toolchain and the verified official tool archive.
Cargo updated serde_json to 1.0.157 and rustix to 1.1.6. Required transitive
changes were libc 0.2.177 → 0.2.191, linux-raw-sys 0.11.0 → 0.12.1, and
replacement of ryu 1.0.20 with zmij 1.0.23. No other packages changed.
`cargo metadata --locked` verified resolution; RustSec reported zero findings
against database `b6851d9804ea3ce4912c3075151cab06c5697a65`.
The committed tool lock SHA-256 is
`b7806834bf54df82bf1fa257870bafea6fdb4c4d22e122ab58716c2a60b799cf`.
This is a tool-only dependency change, not a patch to Rauthy's Cargo.lock or
frontend lock. Both native builds must still compile, scan and test this input.
