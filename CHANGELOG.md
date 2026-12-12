# Changelog

All notable changes to this crate are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the crate
follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.3] - 2026-12-12

### Added

- A `prebuilt-nasm` feature that enables aws-lc-rs's `prebuilt-nasm`
  feature, so x86_64 Windows builds without NASM need no
  `AWS_LC_SYS_PREBUILT_NASM` environment variable.

## [0.1.2] - 2026-12-11

### Added

- A `fips` feature that enables aws-lc-rs's `fips` feature, and tests that
  `PRAGMA cipher_fips_status` returns 1 with it and 0 without it. CI runs
  them on Linux.

## [0.1.1] - 2026-12-11

No changes to the crate. This is the first version published from CI with
crates.io trusted publishing, and this changelog now records 0.1.0.

## [0.1.0] - 2026-12-11

Initial release.

### Added

- An AWS-LC crypto provider for the SQLCipher that rusqlite 0.44
  (libsqlite3-sys 0.41) bundles: AES-256-CBC, HMAC and PBKDF2 with SHA-1,
  SHA-256 or SHA-512, and random bytes, through aws-lc-rs.
- Build-time checks that SQLCipher was compiled with this provider and that
  the provider table declaration matches the bundled SQLCipher.
- A cargo-fuzz target that checks the provider against the RustCrypto
  implementations.
