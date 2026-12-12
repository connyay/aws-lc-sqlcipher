# aws-lc-sqlcipher

[![crates.io](https://img.shields.io/crates/v/aws-lc-sqlcipher.svg)](https://crates.io/crates/aws-lc-sqlcipher)

An [AWS-LC] crypto provider for the [SQLCipher] that [rusqlite] bundles.

This crate is not affiliated with or endorsed by Zetetic LLC. SQLCipher is a
registered trademark of Zetetic LLC.

rusqlite's `bundled-sqlcipher` feature normally links OpenSSL, LibreSSL or
macOS CommonCrypto. A program that already uses AWS-LC through [aws-lc-rs]
(the rustls default) can use this crate instead: SQLCipher then encrypts with
the same AWS-LC, and the build needs no other crypto library. To cross-compile,
use `cargo build --target` with a Rust target and a C toolchain for that target.

Requires rusqlite 0.44 (libsqlite3-sys 0.41). Cargo allows one libsqlite3-sys
in a build, and this crate depends on 0.41, so another rusqlite release does
not resolve.

## Use

1. Add the dependencies:

   ```toml
   [dependencies]
   rusqlite = { version = "0.44", features = ["bundled-sqlcipher"] }
   aws-lc-sqlcipher = "0.1"
   ```

2. Tell bundled SQLCipher to call the provider. In `.cargo/config.toml`:

   ```toml
   [env]
   LIBSQLITE3_FLAGS = "-DSQLCIPHER_CRYPTO_CUSTOM=aws_lc_sqlcipher_setup -DSQLITE_EXTRA_INIT_MUTEXED=sqlcipher_extra_init"
   ```

   If you already set `LIBSQLITE3_FLAGS`, append both flags. The second flag
   initializes SQLCipher under SQLite's initialization mutex before another
   thread can open a keyed connection.

   `[env]` reaches every crate Cargo builds in this tree, build scripts and
   proc-macros included. One that compiles plain SQLite (rusqlite's `bundled`
   feature) then fails to link `sqlcipher_extra_init`. In that case leave out
   the second flag, and open one connection (or call
   `rusqlite::ffi::sqlite3_initialize()`) before other threads use SQLite.
   Otherwise a connection keyed on another thread while SQLCipher initializes
   can fail.

3. Link the provider. In each binary (or in a library all of them use):

   ```rust
   use aws_lc_sqlcipher as _;
   ```

Then use rusqlite as usual. After setting the database key,
`PRAGMA cipher_provider` returns `aws-lc`.

## Things to know

### The flag is required

Without the custom-provider flag from step 2, libsqlite3-sys compiles SQLCipher
with a stock provider. This crate's build script then fails with an error
that names the flag to set. On Windows without `OPENSSL_DIR`, and on
Linux without OpenSSL's headers, libsqlite3-sys cannot build a stock provider
at all. Its own build then fails first, with an OpenSSL error, and the fix is
the same flag.

Cargo applies `[env]` only to builds started inside that directory tree. For
`cargo install`, or a build started somewhere else, set the environment
variable yourself.

### NASM on Windows

On x86_64 Windows, aws-lc-sys assembles AWS-LC with NASM, and the build fails
if `nasm` is not installed. The `prebuilt-nasm` feature links the prebuilt
assembly objects that aws-lc-sys ships instead:

```toml
aws-lc-sqlcipher = { version = "0.1", features = ["prebuilt-nasm"] }
```

This does what setting `AWS_LC_SYS_PREBUILT_NASM=1` does, without the
environment variable. With NASM installed, aws-lc-sys still uses it. Other
targets ignore the feature, and so do FIPS builds, which always need NASM.

### One copy of AWS-LC

This crate calls AWS-LC through aws-lc-rs 1.17.2 or later. Cargo resolves it
and your aws-lc-rs to one 1.x release, so both use the one AWS-LC that release
builds.

### File format

The provider supplies what SQLCipher's own providers do: AES-256-CBC, HMAC
and PBKDF2 with SHA-1, SHA-256 or SHA-512, and random bytes. Databases
written with it and with the CommonCrypto provider open with each other. I
checked that by hand on macOS; the test suite does not cover it.

### FIPS

This provider is not FIPS validated, and by default `PRAGMA
cipher_fips_status` returns 0. With the `fips` feature, aws-lc-rs builds on
the AWS-LC FIPS module, the provider calls that module as the rest of
aws-lc-rs does, and the pragma returns 1:

```toml
aws-lc-sqlcipher = { version = "0.1", features = ["fips"] }
```

Enabling aws-lc-rs's own `fips` feature anywhere in the build does the same.
The FIPS module needs CMake and Go to build, and on Windows also NASM and
Ninja. CI runs the tests with the feature on Linux only.

This crate also enables aws-lc-rs's `aws-lc-sys` feature, so a FIPS build
compiles the non-FIPS AWS-LC as well. aws-lc-rs calls only the FIPS module.

## How it works

`src/provider.rs` fills in SQLCipher's `sqlcipher_provider` table with calls
to aws-lc-rs. SQLCipher's amalgamation does not
ship a header for that table, so `src/sqlcipher_provider.h` holds a copy of
its declaration. `build.rs` extracts the same declaration from the
`sqlcipher.c` that libsqlite3-sys compiles, and the build fails if the two
differ.

The build also checks the compiled SQLCipher archive for a reference to the
provider's setup function. For C toolchains that emit LTO bytecode, set
`NM` to the toolchain's `nm` if the default `nm` cannot read the archive.

## Fuzzing

The provider is `unsafe` code, so `fuzz/` holds a [cargo-fuzz] target for it.
The target calls the provider's table as SQLCipher does, with arbitrary
arguments, and checks every result against the RustCrypto implementations:

```sh
cargo +nightly fuzz run provider
```

CI runs it for a minute on each push to main and each pull request.

## License

MIT, except `src/sqlcipher_provider.h`. That file is copied from SQLCipher,
Copyright (c) 2008, ZETETIC LLC, and keeps SQLCipher's BSD-style license; the
notice is at the top of the file.

[AWS-LC]: https://github.com/aws/aws-lc
[SQLCipher]: https://www.zetetic.net/sqlcipher/
[rusqlite]: https://github.com/rusqlite/rusqlite
[aws-lc-rs]: https://github.com/aws/aws-lc-rs
[cargo-fuzz]: https://github.com/rust-fuzz/cargo-fuzz
