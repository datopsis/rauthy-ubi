# Upstream RustSec advisories

Upstream release commit: `20f0c20dad27639f4237028a7b33008b0bd026e5`.
Cargo.lock SHA-256: `c03c840fa39b46914458e85fadd0ed0a6ae3c6351c24594bbd8fe3e09dd830db`.
Upstream advisories: 13

These fixable advisories affect crates shipped from the unmodified Rauthy release lock.
They are reported under the owner decision of 2026-12-14. Our-fixable findings block.
No-patch findings retain the 2026-11-27 report-only policy and appear in CI evidence
and scheduled tracking separately. Counts below exclude those no-patch findings.

| Advisory | Crate | Shipped | Patched | Severity (CVSS) / aliases | Dependency path | Upstream tracking |
| --- | --- | --- | --- | --- | --- | --- |
| [RUSTSEC-2026-0258](https://rustsec.org/advisories/RUSTSEC-2026-0258.html) | h2 | 0.3.27 | >=0.4.16 | not assigned; GHSA-q83h-524g-xf6h | rauthy 0.38.2 → actix-web 4.21.0 → actix-http 3.22.3 → h2 0.3.27 | https://github.com/hyperium/h2/pull/935 |
| [RUSTSEC-2026-0387](https://rustsec.org/advisories/RUSTSEC-2026-0387.html) | crypto-bigint | 0.5.5 | >=0.7.6 | not assigned; no aliases | rauthy 0.38.2 → rauthy-data 0.38.2 → atrium-oauth 0.2.0 → elliptic-curve 0.13.8 → crypto-bigint 0.5.5 | https://github.com/RustCrypto/crypto-bigint/pull/1365 |
| [RUSTSEC-2026-0594](https://rustsec.org/advisories/RUSTSEC-2026-0594.html) | cookie | 0.16.2 | >=0.18.3 | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:H/A:N; CVE-2026-140014, GHSA-8wcq-xq25-7fhm | rauthy 0.38.2 → actix-web 4.21.0 → cookie 0.16.2 | https://github.com/rwf2/cookie-rs/commit/98de6032defb10ad5e49d83fa1a9bbed1873cbe4 |
| [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html) | serde_json | 1.0.154 | >=1.0.157 | not assigned; no aliases | rauthy 0.38.2 → serde_json 1.0.154 | https://github.com/serde-rs/json/issues/1382 |
| [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html) | serde_json | 1.0.154 | >=1.0.157 | not assigned; no aliases | rauthy 0.38.2 → serde_json 1.0.154 | https://github.com/serde-rs/json/issues/1383 |
| [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html) | serde_json | 1.0.154 | >=1.0.156 | not assigned; no aliases | rauthy 0.38.2 → serde_json 1.0.154 | https://github.com/serde-rs/json/issues/1364 |
| [RUSTSEC-2026-0662](https://rustsec.org/advisories/RUSTSEC-2026-0662.html) | p521 | 0.14.0 | >=0.14.1 | not assigned; no aliases | rauthy 0.38.2 → rauthy-data 0.38.2 → webauthn-rs 0.6.2 → webauthn-rs-core 0.6.2 → crypto-glue 0.2.3 → p521 0.14.0 | https://github.com/RustCrypto/elliptic-curves/pull/2010 |
| [RUSTSEC-2026-0665](https://rustsec.org/advisories/RUSTSEC-2026-0665.html) | lettre | 0.11.25 | >=0.11.26 | not assigned; no aliases | rauthy 0.38.2 → rauthy-data 0.38.2 → lettre 0.11.25 | https://github.com/lettre/lettre/commit/a7e5c9119315e1cde8a0bd0763fec0613afd00a9 |
| [RUSTSEC-2026-0666](https://rustsec.org/advisories/RUSTSEC-2026-0666.html) | lettre | 0.11.25 | >=0.11.26 | not assigned; GHSA-gmj6-vvh3-fc3j | rauthy 0.38.2 → rauthy-data 0.38.2 → lettre 0.11.25 | https://github.com/lettre/lettre/commit/77556cb3c355b15e0b85bc34a5dd257540aed738 |
| [RUSTSEC-2026-0667](https://rustsec.org/advisories/RUSTSEC-2026-0667.html) | lettre | 0.11.25 | >=0.11.26 | not assigned; GHSA-8wxc-r622-4fhx | rauthy 0.38.2 → rauthy-data 0.38.2 → lettre 0.11.25 | https://github.com/lettre/lettre/commit/5fe0d818c17b0680139969720bfa40ec0885b8e8 |
| [RUSTSEC-2026-0668](https://rustsec.org/advisories/RUSTSEC-2026-0668.html) | lettre | 0.11.25 | >=0.11.26 | not assigned; GHSA-78ph-rwjq-v9cp | rauthy 0.38.2 → rauthy-data 0.38.2 → lettre 0.11.25 | https://github.com/lettre/lettre/commit/5d9518476d5e8eb78bda82db7fad71302562d1eb |
| [RUSTSEC-2026-0669](https://rustsec.org/advisories/RUSTSEC-2026-0669.html) | lettre | 0.11.25 | >=0.11.26 | not assigned; no aliases | rauthy 0.38.2 → rauthy-data 0.38.2 → lettre 0.11.25 | https://github.com/lettre/lettre/commit/7e8c6d78f9a7b2b1ba827a465638f4b0d3b60e82 |
| [RUSTSEC-2026-0675](https://rustsec.org/advisories/RUSTSEC-2026-0675.html) | ecdsa | 0.17.0 | >=0.17.1 | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N; no aliases | rauthy 0.38.2 → rauthy-data 0.38.2 → webauthn-rs 0.6.2 → webauthn-rs-core 0.6.2 → crypto-glue 0.2.3 → ecdsa 0.17.0 | https://github.com/RustCrypto/signatures/issues/1450 |
