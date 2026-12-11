//! A [SQLCipher] crypto provider built on [AWS-LC], for the SQLCipher that
//! [rusqlite] bundles.
//!
//! This crate has no Rust API. It links a provider into your binary;
//! `LIBSQLITE3_FLAGS` tells SQLCipher to call it. See the README for the three
//! steps a consumer takes.
//!
//! [SQLCipher]: https://www.zetetic.net/sqlcipher/
//! [AWS-LC]: https://github.com/aws/aws-lc
//! [rusqlite]: https://github.com/rusqlite/rusqlite

// Public only to the fuzz target in fuzz/: cargo-fuzz builds with
// `--cfg fuzzing`.
#[cfg(not(fuzzing))]
mod provider;
#[cfg(fuzzing)]
pub mod provider;
