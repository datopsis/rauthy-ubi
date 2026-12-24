# Changelog

## Unreleased

- Refresh UBI runtime and build RPM locks for amd64 and arm64, including
  expat 2.5.0-9.el9_9.11 and glibc 2.34-290.el9_9.3.

- Refresh both FIDO MDS locks from serial 310 to 312 (nextUpdate 2027-01-01),
  verified on 2026-12-20 with the pinned JWT/x5c chain and full signing-path CRLs.

- Initial UBI 9 Rauthy 0.37.2 source-build profile for amd64 and arm64.
- Mandatory verified TLS, mounted secrets, non-root runtime, PostgreSQL persistence.
- Native OIDC/PKCE, hardening and negative TLS tests; independent vulnerability gates.
- Architecture-specific artifact locks and checked provenance labels.
- Rust scanned from the cargo-auditable crate list embedded in the binary; installed
  npm package manifests retained so Trivy and Grype both see the frontend inventory.
- Native PostgreSQL fixture provisions a least-privileged `rauthy` role and database.
- Non-blocking `build-time dependencies` CI report: High/Critical findings in the
  full upstream lockfiles that are not shipped, with fixed version and build step.
  It is in the job summary, and scheduled runs keep a tracking issue current.
