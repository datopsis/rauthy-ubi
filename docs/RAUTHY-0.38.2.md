# Rauthy 0.38.2 evaluation

This candidate is stacked on PR #4 and includes PR #3's current FIDO
verification, retry helper and cache. It upgrades the pinned source release,
without modifying upstream Cargo.lock or npm lock contents, without adding CI
checks, and without changing downstream pins. It is not a production upgrade or
a merge authorization. Required job names are unchanged. The 2026-12-14 owner
decision approves 0.38.2 and the upstream-only RustSec split documented in SECURITY.md.

## Source and tooling

Official tag `v0.38.2` resolves directly to commit
`20f0c20dad27639f4237028a7b33008b0bd026e5` (published 2026-12-06).
The commit-addressed HTTPS source archive SHA-256 is
`cba977a36ba69df18c722f753138c184917d54f9970f5aa5469cbfa7ffd58925`.
This retains the existing integrity-over-HTTPS trust model, not a publisher
signature verification claim. The archive's unmodified locks are pinned:

- Cargo.lock: `c03c840fa39b46914458e85fadd0ed0a6ae3c6351c24594bbd8fe3e09dd830db`
- frontend/package-lock.json: `c7a04d30f6c0133246bae17f4406904533efbf2c870bc3ed6bb451977d6f5ee5`

The npm lock selects SvelteKit **3.4.0**, above the known 3.1.1 fix. Clearing the
specific scanner finding is measured by CI, not assumed from that version alone.
Wasm-bindgen CLI advances to 0.2.130 to match the upstream Cargo.lock; both official
native archive hashes were checked against GitHub release asset digests. Rust
1.98.0 is required in practice: the first native CI build failed on Rust 1.95.0
(the declared MSRV) because the release uses `map_or_default`, stabilized in
[Rust 1.98.0](https://doc.rust-lang.org/stable/core/option/enum.Option.html#method.map_or_default).
Both native compiler archives and the wasm standard library were checked against
the official 1.98.0 channel manifest (2026-08-20). No unstable-feature override or
upstream source patch is used. Node 22.23.5 satisfies the SvelteKit and Vite
engine constraints. Existing UBI/RPM pins and cargo-auditable
0.7.8 / prebuilt cargo-audit 0.23.0 pins are retained. The upstream development
rust-toolchain.toml says nightly; no upstream file is patched to change it.

The live FIDO URL has advanced beyond the inherited serial-304 pin. This branch
also pins serial 309 (nextUpdate 2027-01-01), fully verified by the unchanged
report command against serial 304, SHA-256
`8e70fff154924c541323a88f0140c9f48d404904564eb2457537c8262bfcaeb9`.
The existing report copies optional size metadata from the previous pin instead
of measuring the new body. That stale serial-304 byte count is not carried into
309. A second byte-count acquisition exhausted its three allowed attempts on
HTTP 429; exact feed size is not claimed. The existing Content-Length check,
32 MiB bound, whole-blob SHA-256, signature/chain/CRLs, rollback and freshness
checks are unchanged. No feed data is committed or mirrored. PRs #3/#4 and the
Actions cache logic are untouched.

## Operational changes from the release notes

Sources: [0.38.0](https://github.com/sebadob/rauthy/releases/tag/v0.38.0),
[0.38.1](https://github.com/sebadob/rauthy/releases/tag/v0.38.1),
[0.38.2](https://github.com/sebadob/rauthy/releases/tag/v0.38.2).

- Upgrade only from 0.37; take backups of PostgreSQL and mounted state/secrets.
  Hiqlite moves to 0.17 with incompatible storage. Stop all old nodes before
  starting new nodes; no rolling mixed-version upgrade. Downgrade requires a
  restored backup. Our single-node PostgreSQL profile still uses Hiqlite for its
  persistent cache, so `/data` is also part of upgrade planning. Do not silently
  delete it. Native CI uses fresh state; it cannot qualify an in-place upgrade.
- The PostgreSQL migration set adds V31–V35: refresh-token client binding and
  client generation timestamps/indexes; user_consents; client consent;
  actor_same_client (default false); provider claim mappings / hide_login.
  Existing V1–V30 migration files are unchanged from the pinned 0.37.2 archive.
  Startup runs the release migrations. MIGRATE_DB_FROM is a separate backend-copy
  mechanism and rejects a different major/minor version; it is not the 0.37 to
  0.38 upgrade route. No production database is touched here.
- Hiqlite defaults change WAL to 8 MiB and snapshot interval to 100,000 logs.
  Shutdown delay defaults to 9.5 s and is skipped on a single instance; cluster
  shutdown adds up to 10.5 s teardown. The image's existing 40 s stop allowance
  remains. HA and rolling upgrades remain outside this image's qualification.
- Startup now rejects invalid MIGRATE_DB_FROM schemes or multi-node use, invalid
  PoW difficulty, invalid JWK/GeoIP cron schedules, and incomplete SMTP/custom-CA
  settings. The fixed image profile does not expose migration/SMTP overrides;
  existing secret names, TLS paths and PG_TLS=require semantics remain accepted
  by the tagged source. No launcher or production.toml change is proposed.
- Application RSA signing/verification moves from the rsa crate to aws-lc-rs;
  existing JWKs remain usable without key migration. RSA validation accepts
  2048–8192-bit keys. WebAuthn 0.6 uses RustCrypto and rejects malformed DER more
  strictly; existing passkeys remain compatible, while malformed attestation
  roots may be skipped. OpenSSL remains needed by our independent MDS verifier.
- Forward Auth cookies are separated by purpose/client. Deployments using it
  need session invalidation after upgrading to remove old replayable cookies.
  The enforced image profile does not enable Forward Auth.

## Token, JWKS and lakehouse-integration implications

- 0.38.1 adds opt-in `access.pqc_signatures_enabled` /
  `PQC_SIGNATURES_ENABLED` (default false). The fixed launcher does not pass this
  override and the production profile leaves the default false. No ML-DSA / AKP
  JWK is generated by this change. If explicitly enabled elsewhere, strict JWKS
  clients must support AKP or request `skip_akp=true`; rauthy-client needs >=0.16.
  Rotating to generate those keys makes downgrade to <=0.38.0 incompatible even
  if the switch is later disabled. PQC interoperability is not tested here.
- The refresh-token nbf rule becomes the earlier of access-token exp minus 150 s
  and iat plus 70% of its lifetime (new REFRESH_NBF_SKEW_DURATION / PERCENT).
  For a 900 s token it moves from 840 s to 630 s. Earlier use still invalidates
  the affected token/session chain; it is not a refresh grace exception. Device
  refreshes retain device binding. Refresh/auth-code errors use invalid_grant.
- Token exchange intersects subject scopes with the exchanging client's allowed
  scopes, rejects explicitly requested unauthorized scopes, and caps lifetime by
  subject/user expiry. It inherits the subject session and delegation act chain;
  dual act chains are rejected, chains are limited to 32 actors, and optional
  actor_same_client restricts actor issuance. Lakehouse clients need explicit
  full-URN token-exchange flow, allowed resources and allowed scopes; group/custom
  claims must not rely on the former scope widening. Exchanges can now be revoked
  with the source session when token_revoke_on_logout is enabled.
- **Yes, issued_token_type is now present for RFC 8693 exchange responses.** The
  tagged source's [TokenSet](https://github.com/sebadob/rauthy/blob/20f0c20dad27639f4237028a7b33008b0bd026e5/src/service/src/token_set.rs)
  sets it to `urn:ietf:params:oauth:token-type:access_token` in the access-token
  exchange constructor. ID-JAG exchange sets the ID-JAG type. The field is omitted
  for ordinary token grants. The source also returns granted scope explicitly.
- This does **not** demonstrate that all of
  [lakehouse-integration #37](https://github.com/datopsis/lakehouse-integration/pull/37)
  is fixed. In the same tag,
  [try_get_client_id_secret](https://github.com/sebadob/rauthy/blob/20f0c20dad27639f4237028a7b33008b0bd026e5/src/api_types/src/oidc.rs)
  still base64-decodes any Authorization header without validating the scheme.
  A Bearer header can therefore still override body client credentials and hit
  the reported B64 error. Use client authentication as expected by the endpoint
  (Basic, or body credentials without a Bearer Authorization header); the subject
  token belongs in subject_token. This is a source finding, not a downstream fix
  or a measured exchange trace. No upstream issue or comment is posted.
- Existing JWKs survive the RSA backend change; JWK cleanup now retains the newest
  key per algorithm. at_hash uses the ID-token algorithm, clock-skew validation
  is corrected, and email_verified is again emitted only with the email scope in
  0.38.1. Strict clients should recheck token/JWKS behavior in their own tests.
- 0.38.2 fixes the sponsor-reminder scheduler regression from the 0.38 line.
  It adds no further documented configuration change.

## Measurement and limits

The first CI run failed compilation on both architectures with Rust 1.95.0;
measurements use the corrected, checksum-pinned 1.98.0 toolchain. Final native
results and evidence links are recorded in PR #6. The historical 0.37.2
shipped-code baseline is **43 unique
fixable blocking advisory IDs (44 package/advisory matches) + 2 shipped no-patch
report-only IDs**. Its nine build-only/unselected report-only findings are a
separate category. Counts for this candidate will come from the existing native
cargo-auditable / cargo-audit jobs and retain the advisory database commit.
No contemporaneous 0.37.2 rebuild/scan is added; the baseline is historical.

Only the existing native fresh-database functional/provenance and scanner checks
run. In-place 0.37 -> 0.38 PostgreSQL/Hiqlite migration, backup/restore/downgrade,
real lakehouse/Sail exchange renewal and bearer traces, ID-JAG, PQC, device flows,
Forward Auth and sustained revocation behavior are not qualified by these jobs.
The issued_token_type and Basic/Bearer conclusions above are source inspection;
the existing suite does not exercise RFC 8693 exchange on the wire.

## Upgrade guide: 0.37.2 to 0.38.2

This is an operator procedure for a planned maintenance window. No destructive
step is executed by this repository or this documentation change. Rehearse the
whole upgrade and restore on an isolated copy first; native CI uses fresh state
and does not qualify migration or recovery.

1. Before changing anything, back up PostgreSQL, persistent `/data`, encryption
   keys and active key ID, all mounted secrets, bootstrap/configuration and the
   exact 0.37.2 image digest. Verify the backup can be restored and retain an
   isolated pre-upgrade copy. Coordinate the final consistent backup with a
   write-free maintenance window; a stale snapshot is not a rollback plan.
2. Stop the 0.37.2 instance cleanly (allow the existing 40-second stop interval).
   Confirm every old process is stopped before starting 0.38.2. Use a cold
   stop/start, never a rolling or mixed-version upgrade. Do not delete `/data`:
   Hiqlite 0.17 storage is incompatible and cache-state handling must follow the
   upstream release procedure rehearsed on the copy.
3. Start the approved 0.38.2 image with the existing PostgreSQL/TLS profile and
   retained keys/secrets. Startup applies PostgreSQL migrations V31–V35. Monitor
   migration/startup results before reopening traffic; do not use MIGRATE_DB_FROM
   as an upgrade mechanism. Check login, clients, token/JWKS consumers and the
   integration's exchange/renewal path before ending maintenance.
4. If rollback is needed, stop 0.38.2, restore the consistent pre-upgrade database,
   mounted state and secrets from backup, and start the retained 0.37.2 image.
   Rollback means restore backup, not running the old binary on migrated state.
   Changes made after the backup require an explicit recovery plan.
