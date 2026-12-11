use std::path::Path;

use aws_lc_sqlcipher as _;
use rusqlite::{Connection, ErrorCode};

/// Long enough that random ciphertext does not hold it by chance.
const VALUE: &str = "kept only as ciphertext";

fn open(path: &Path, passphrase: &str) -> rusqlite::Result<Connection> {
    let db = Connection::open(path)?;
    db.pragma_update(None, "key", passphrase)?;
    // SQLCipher checks the key on the first read of an existing file.
    db.query_row("SELECT count(*) FROM sqlite_master", [], |row| {
        row.get::<_, i64>(0)
    })?;
    Ok(db)
}

/// A passphrase key runs every provider slot: random (salt), kdf, hmac, cipher.
#[test]
fn encrypts_with_aws_lc_and_reopens_only_with_the_key() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("provider.db");

    let db = open(&path, "correct horse").unwrap();
    let provider: String = db
        .pragma_query_value(None, "cipher_provider", |row| row.get(0))
        .unwrap();
    assert_eq!(provider, "aws-lc");
    db.execute_batch(&format!(
        "CREATE TABLE items(value TEXT); INSERT INTO items VALUES('{VALUE}');"
    ))
    .unwrap();
    drop(db);

    let bytes = std::fs::read(&path).unwrap();
    assert_ne!(&bytes[..16], b"SQLite format 3\0");
    assert!(!bytes.windows(VALUE.len()).any(|w| w == VALUE.as_bytes()));

    let value: String = open(&path, "correct horse")
        .unwrap()
        .query_row("SELECT value FROM items", [], |row| row.get(0))
        .unwrap();
    assert_eq!(value, VALUE);
    assert_eq!(
        open(&path, "wrong horse").unwrap_err().sqlite_error_code(),
        Some(ErrorCode::NotADatabase)
    );

    // With SQLCipher 4 defaults, the SHA-512 tag ends at the page boundary.
    // Changing only the tag leaves the ciphertext and its plaintext intact.
    let mut damaged = bytes;
    damaged[4095] ^= 1;
    std::fs::write(&path, damaged).unwrap();
    assert_eq!(
        open(&path, "correct horse")
            .unwrap_err()
            .sqlite_error_code(),
        Some(ErrorCode::NotADatabase)
    );
}

/// The pragma reads the provider's fips_status, which only a keyed connection
/// has.
#[test]
fn reports_fips_status_for_the_build() {
    let dir = tempfile::tempdir().unwrap();
    let db = open(&dir.path().join("fips.db"), "correct horse").unwrap();
    let status: String = db
        .pragma_query_value(None, "cipher_fips_status", |row| row.get(0))
        .unwrap();
    let expected = if cfg!(feature = "fips") { "1" } else { "0" };
    assert_eq!(status, expected);
}
