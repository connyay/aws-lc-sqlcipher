//! Checks the provider in src/provider.rs against the SQLCipher that
//! libsqlite3-sys bundles: no C compiler sees both, so nothing else would.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use object::read::archive::ArchiveFile;
use object::{Object, ObjectSection, ObjectSymbol};

/// The function `SQLCIPHER_CRYPTO_CUSTOM` must name, defined in src/provider.rs.
const SETUP: &str = "aws_lc_sqlcipher_setup";

/// The declarations src/provider.rs was written against.
const EXPECTED: &str = include_str!("src/sqlcipher_provider.h");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // libsqlite3-sys sets this only when it compiles its bundled sources.
    let sqlite_dir = PathBuf::from(env::var_os("DEP_SQLITE3_INCLUDE").expect(
        "libsqlite3-sys must build its bundled SQLCipher, not link a system library: unset \
         LIBSQLITE3_SYS_USE_PKG_CONFIG and rusqlite's loadable_extension feature",
    ));
    let source = sqlite_dir.join("sqlcipher.c");
    println!("cargo:rerun-if-changed={}", source.display());
    let amalgamation = fs::read_to_string(&source)
        .unwrap_or_else(|err| panic!("read bundled SQLCipher source {}: {err}", source.display()));
    let provider = provider_header(&amalgamation).expect(
        "bundled SQLCipher no longer declares its provider the way provider_header expects",
    );
    let expected = provider_header(EXPECTED)
        .expect("src/sqlcipher_provider.h declares the provider the way provider_header expects");
    // Whitespace aside (a Windows checkout has CRLF), any change could be to
    // the layout or the signatures src/provider.rs hand-copies.
    assert!(
        provider.split_whitespace().eq(expected.split_whitespace()),
        "bundled SQLCipher declares its provider differently from src/sqlcipher_provider.h, \
         which this version of aws-lc-sqlcipher implements:\n{provider}"
    );
    // Fail the build, not the shipped binary: without the flag SQLCipher is
    // compiled with a stock provider (CommonCrypto on macOS, OpenSSL where its
    // headers are found) and never calls this one.
    let lib_dir =
        PathBuf::from(env::var_os("DEP_SQLITE3_LIB_DIR").expect("libsqlite3-sys lib dir"));
    let archive = lib_dir.join(
        if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
            "sqlcipher.lib"
        } else {
            "libsqlcipher.a"
        },
    );
    println!("cargo:rerun-if-changed={}", archive.display());
    let decorated = env::var("CARGO_CFG_TARGET_VENDOR").as_deref() == Ok("apple")
        || (env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows")
            && env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("x86"));
    let symbol = if decorated {
        format!("_{SETUP}")
    } else {
        SETUP.to_owned()
    };
    assert!(
        references_provider(&archive, &symbol),
        "libsqlite3-sys compiled SQLCipher without this provider. Set \
         LIBSQLITE3_FLAGS=\"-DSQLCIPHER_CRYPTO_CUSTOM={SETUP} \
         -DSQLITE_EXTRA_INIT_MUTEXED=sqlcipher_extra_init\" in the environment or under \
         [env] in .cargo/config.toml"
    );
}

/// Check the undefined symbol table. Debug paths, macro definitions and other
/// providers with the same prefix can all contain SETUP as ordinary bytes.
fn references_provider(path: &Path, symbol: &str) -> bool {
    let bytes = fs::read(path).unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
    let archive = ArchiveFile::parse(&*bytes).expect("read SQLCipher archive members");
    for member in archive.members() {
        let data = member
            .expect("read archive member")
            .data(&*bytes)
            .expect("read object data");
        let Ok(file) = object::File::parse(data) else {
            // Clang LTO stores LLVM bitcode in the archive.
            return nm_references_provider(path, symbol);
        };
        if file
            .symbol_by_name(symbol)
            .is_some_and(|s| s.is_undefined())
        {
            return true;
        }
        // GCC's slim LTO objects require its linker plugin to read symbols.
        if file
            .sections()
            .any(|s| s.name().is_ok_and(|n| n.starts_with(".gnu.lto_")))
        {
            return nm_references_provider(path, symbol);
        }
    }
    false
}

fn nm_references_provider(path: &Path, symbol: &str) -> bool {
    println!("cargo:rerun-if-env-changed=NM");
    let nm = env::var_os("NM").unwrap_or_else(|| "nm".into());
    let output = Command::new(&nm)
        .arg("-u")
        .arg(path)
        .output()
        .expect("set NM to an nm executable that supports the SQLCipher object format");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "nm could not inspect {}: {stderr}",
        path.display(),
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    // An nm that cannot read LTO objects may exit 0 and list only member names.
    // SQLCipher always has undefined symbols, so an empty listing is a misread.
    assert!(
        stdout
            .lines()
            .map(str::trim)
            .any(|line| !line.is_empty() && !line.ends_with(':')),
        "{} listed no symbols in {}. Set NM to the C toolchain's nm, such as gcc-nm \
         or llvm-nm. {stderr}",
        nm.to_string_lossy(),
        path.display()
    );
    stdout
        .lines()
        .any(|line| line.split_whitespace().last() == Some(symbol))
}

/// SQLCipher's provider declarations, from the `SQLCIPHER_ENCRYPT`/`DECRYPT`,
/// `SQLCIPHER_HMAC_*` and `SQLCIPHER_PBKDF2_HMAC_*` constants through the end
/// of `struct sqlcipher_provider`.
fn provider_header(source: &str) -> Option<&str> {
    let start = source.find("#define SQLCIPHER_DECRYPT")?;
    let typedef =
        start + source[start..].find("typedef struct sqlcipher_provider sqlcipher_provider;")?;
    let end = typedef + source[typedef..].find("};")? + "};".len();
    Some(&source[start..end])
}
