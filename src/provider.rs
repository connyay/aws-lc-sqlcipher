//! The provider: SQLCipher's `sqlcipher_provider` table, filled in with calls
//! to aws-lc-rs. SQLCipher's own OpenSSL provider cannot use AWS-LC: it needs
//! OpenSSL 3's `EVP_MAC`, which AWS-LC lacks.

use std::ffi::{CString, c_char, c_int, c_void};
use std::mem::MaybeUninit;
use std::num::NonZeroU32;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::LazyLock;
use std::{ptr, slice};

use aws_lc_rs::cipher::{
    AES_256, AES_256_KEY_LEN, AES_CBC_IV_LEN, DecryptingKey, DecryptionContext, EncryptingKey,
    EncryptionContext, UnboundCipherKey,
};
use aws_lc_rs::{hmac, pbkdf2, rand};
use libsqlite3_sys::{SQLITE_ERROR, SQLITE_OK};

/// The two cipher modes in sqlcipher_provider.h.
const DECRYPT: c_int = 0;
const ENCRYPT: c_int = 1;

/// `struct sqlcipher_provider` in sqlcipher_provider.h. No compiler checks
/// this against SQLCipher's declaration: build.rs fails the build unless the
/// bundled SQLCipher still declares what that file holds, and this must match
/// that file.
#[repr(C)]
pub struct Provider {
    pub init: Option<unsafe extern "C" fn() -> c_int>,
    pub shutdown: Option<unsafe extern "C" fn()>,
    pub get_provider_name: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub add_random: Option<
        unsafe extern "C" fn(ctx: *mut c_void, buffer: *const c_void, length: c_int) -> c_int,
    >,
    pub random:
        Option<unsafe extern "C" fn(ctx: *mut c_void, buffer: *mut c_void, length: c_int) -> c_int>,
    pub hmac: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            algorithm: c_int,
            hmac_key: *const u8,
            key_sz: c_int,
            input: *const u8,
            in_sz: c_int,
            in2: *const u8,
            in2_sz: c_int,
            out: *mut u8,
        ) -> c_int,
    >,
    pub kdf: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            algorithm: c_int,
            pass: *const u8,
            pass_sz: c_int,
            salt: *const u8,
            salt_sz: c_int,
            workfactor: c_int,
            key_sz: c_int,
            key: *mut u8,
        ) -> c_int,
    >,
    pub cipher: Option<
        unsafe extern "C" fn(
            ctx: *mut c_void,
            mode: c_int,
            key: *const u8,
            key_sz: c_int,
            iv: *const u8,
            input: *const u8,
            in_sz: c_int,
            out: *mut u8,
        ) -> c_int,
    >,
    pub get_cipher: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub get_key_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_iv_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_block_sz: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_hmac_sz: Option<unsafe extern "C" fn(ctx: *mut c_void, algorithm: c_int) -> c_int>,
    pub ctx_init: Option<unsafe extern "C" fn(ctx: *mut *mut c_void) -> c_int>,
    pub ctx_free: Option<unsafe extern "C" fn(ctx: *mut *mut c_void) -> c_int>,
    pub fips_status: Option<unsafe extern "C" fn(ctx: *mut c_void) -> c_int>,
    pub get_provider_version: Option<unsafe extern "C" fn(ctx: *mut c_void) -> *const c_char>,
    pub next: *mut Provider,
}

fn status(ok: bool) -> c_int {
    if ok { SQLITE_OK } else { SQLITE_ERROR }
}

/// aws-lc-rs's HMAC and PBKDF2 panic where AWS-LC reports a failure, and a
/// panic that leaves an `extern "C"` function aborts the process. A binary
/// built with `panic = "abort"` aborts all the same.
fn or_error(f: impl FnOnce()) -> c_int {
    status(catch_unwind(AssertUnwindSafe(f)).is_ok())
}

/// sqlcipher_provider.h numbers `SQLCIPHER_HMAC_*` and
/// `SQLCIPHER_PBKDF2_HMAC_*` alike: SHA-1, SHA-256, SHA-512.
fn hmac_algorithm(algorithm: c_int) -> Option<hmac::Algorithm> {
    match algorithm {
        0 => Some(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY),
        1 => Some(hmac::HMAC_SHA256),
        2 => Some(hmac::HMAC_SHA512),
        _ => None,
    }
}

fn pbkdf2_algorithm(algorithm: c_int) -> Option<pbkdf2::Algorithm> {
    match algorithm {
        0 => Some(pbkdf2::PBKDF2_HMAC_SHA1),
        1 => Some(pbkdf2::PBKDF2_HMAC_SHA256),
        2 => Some(pbkdf2::PBKDF2_HMAC_SHA512),
        _ => None,
    }
}

/// A null pointer can only describe an empty buffer. The caller owns the
/// allocation and must supply its actual length.
fn valid_buffer(buffer: *const u8, length: c_int) -> bool {
    length == 0 || (length > 0 && !buffer.is_null())
}

/// Whether two buffers overlap. Input and output buffers that become Rust
/// shared and mutable slices must not alias, even though the C declarations
/// cannot express that requirement. A zero or negative length never becomes
/// a slice over its pointer, so it overlaps nothing.
fn buffers_overlap(
    first: *const u8,
    first_len: c_int,
    second: *const u8,
    second_len: c_int,
) -> bool {
    if first_len <= 0 || second_len <= 0 {
        return false;
    }
    let (first, second) = (first.addr(), second.addr());
    let first_end = first.saturating_add(first_len as usize);
    let second_end = second.saturating_add(second_len as usize);
    first < second_end && second < first_end
}

/// The buffer SQLCipher describes, or `None` if it is not a `valid_buffer`.
/// A slice may not hold a null pointer, so an empty buffer gets its own.
///
/// # Safety
///
/// A non-null `buffer` must point to `length` bytes that stay readable, and
/// that nothing writes, while the slice is in use.
unsafe fn bytes<'a>(buffer: *const u8, length: c_int) -> Option<&'a [u8]> {
    if !valid_buffer(buffer, length) {
        return None;
    }
    Some(if length == 0 {
        &[]
    } else {
        // SAFETY: the caller's contract.
        unsafe { slice::from_raw_parts(buffer, length as usize) }
    })
}

/// [`bytes`] for an output.
///
/// # Safety
///
/// A non-null `buffer` must point to `length` writable bytes that nothing
/// else reads or writes while the slice is in use.
unsafe fn bytes_mut<'a>(buffer: *mut u8, length: c_int) -> Option<&'a mut [u8]> {
    if !valid_buffer(buffer, length) {
        return None;
    }
    Some(if length == 0 {
        &mut []
    } else {
        // SAFETY: the caller's contract.
        unsafe { slice::from_raw_parts_mut(buffer, length as usize) }
    })
}

extern "C" fn name(_ctx: *mut c_void) -> *const c_char {
    c"aws-lc".as_ptr()
}

/// "AWS-LC" and its version number.
extern "C" fn version(_ctx: *mut c_void) -> *const c_char {
    static VERSION: LazyLock<CString> = LazyLock::new(|| {
        CString::new(format!("AWS-LC {}", aws_lc_rs::awslc_version())).unwrap_or_default()
    });
    VERSION.as_ptr()
}

/// AWS-LC reseeds from the OS itself; its `RAND_add` is a no-op too.
extern "C" fn add_random(_ctx: *mut c_void, _buffer: *const c_void, _length: c_int) -> c_int {
    SQLITE_OK
}

unsafe extern "C" fn random(_ctx: *mut c_void, buffer: *mut c_void, length: c_int) -> c_int {
    // SAFETY: SQLCipher passes a buffer of the size it names.
    let buffer = unsafe { bytes_mut(buffer.cast(), length) };
    status(buffer.is_some_and(|b| rand::fill(b).is_ok()))
}

unsafe extern "C" fn hmac(
    _ctx: *mut c_void,
    algorithm: c_int,
    key: *const u8,
    key_sz: c_int,
    input: *const u8,
    in_sz: c_int,
    in2: *const u8,
    in2_sz: c_int,
    out: *mut u8,
) -> c_int {
    if input.is_null() || out.is_null() {
        return SQLITE_ERROR;
    }
    // SAFETY: SQLCipher passes buffers of the sizes it names.
    let (Some(algorithm), Some(key), Some(input), Some(in2)) = (
        hmac_algorithm(algorithm),
        unsafe { bytes(key, key_sz) },
        unsafe { bytes(input, in_sz) },
        unsafe { bytes(in2, in2_sz) },
    ) else {
        return SQLITE_ERROR;
    };
    or_error(|| {
        let mut h = hmac::Context::with_key(&hmac::Key::new(algorithm, key));
        h.update(input);
        h.update(in2);
        let tag = h.sign();
        let tag = tag.as_ref();
        // SAFETY: SQLCipher passes an `out` that holds the digest.
        unsafe { ptr::copy_nonoverlapping(tag.as_ptr(), out, tag.len()) };
    })
}

/// SQLCipher does not validate `PRAGMA kdf_iter`, so the work factor can be
/// zero or negative.
unsafe extern "C" fn kdf(
    _ctx: *mut c_void,
    algorithm: c_int,
    pass: *const u8,
    pass_sz: c_int,
    salt: *const u8,
    salt_sz: c_int,
    workfactor: c_int,
    key_sz: c_int,
    key: *mut u8,
) -> c_int {
    if buffers_overlap(pass, pass_sz, key, key_sz) || buffers_overlap(salt, salt_sz, key, key_sz) {
        return SQLITE_ERROR;
    }
    // SAFETY: SQLCipher passes buffers of the sizes it names.
    let (Some(algorithm), Some(pass), Some(salt), Some(rounds), Some(key)) = (
        pbkdf2_algorithm(algorithm),
        unsafe { bytes(pass, pass_sz) },
        unsafe { bytes(salt, salt_sz) },
        u32::try_from(workfactor).ok().and_then(NonZeroU32::new),
        unsafe { bytes_mut(key, key_sz) },
    ) else {
        return SQLITE_ERROR;
    };
    let rc = or_error(|| pbkdf2::derive(algorithm, rounds, salt, pass, key));
    if rc != SQLITE_OK {
        // AWS-LC does not promise that a failed derivation leaves no partial
        // key material in the output.
        key.fill(0);
    }
    rc
}

/// SQLCipher uses AES-256-CBC on whole blocks with padding disabled.
unsafe extern "C" fn cipher(
    ctx: *mut c_void,
    mode: c_int,
    key: *const u8,
    key_len: c_int,
    iv: *const u8,
    input: *const u8,
    in_sz: c_int,
    out: *mut u8,
) -> c_int {
    if !matches!(mode, DECRYPT | ENCRYPT)
        || key_len != key_sz(ctx)
        || key.is_null()
        || iv.is_null()
        || !valid_buffer(input, in_sz)
        || !valid_buffer(out, in_sz)
        || in_sz % block_sz(ctx) != 0
        || buffers_overlap(key, key_len, out, in_sz)
        || buffers_overlap(iv, iv_sz(ctx), out, in_sz)
    {
        return SQLITE_ERROR;
    }
    if in_sz == 0 {
        return SQLITE_OK;
    }
    // SAFETY: SQLCipher passes a key and an IV of the sizes this provider
    // reports, and `input` and `out` of `in_sz` bytes. aws-lc-rs ciphers work
    // in place, so `out` gets the input first; `input` never becomes a slice,
    // which `out` could not overlap.
    let (key, iv, out) = unsafe {
        ptr::copy(input, out, in_sz as usize);
        (
            slice::from_raw_parts(key, AES_256_KEY_LEN),
            iv.cast::<[u8; AES_CBC_IV_LEN]>().read(),
            slice::from_raw_parts_mut(out, in_sz as usize),
        )
    };
    let ok = UnboundCipherKey::new(&AES_256, key)
        .and_then(|key| {
            if mode == ENCRYPT {
                EncryptingKey::cbc(key)?
                    .less_safe_encrypt(out, EncryptionContext::Iv128(iv.into()))
                    .map(drop)
            } else {
                DecryptingKey::cbc(key)?
                    .decrypt(out, DecryptionContext::Iv128(iv.into()))
                    .map(drop)
            }
        })
        .is_ok();
    if !ok {
        // Do not leave the copy of a plaintext page behind.
        out.fill(0);
    }
    status(ok)
}

/// The name SQLCipher's CommonCrypto and libtomcrypt providers report. Its
/// OpenSSL provider reports OpenSSL's short name, "AES-256-CBC".
extern "C" fn get_cipher(_ctx: *mut c_void) -> *const c_char {
    c"aes-256-cbc".as_ptr()
}

extern "C" fn key_sz(_ctx: *mut c_void) -> c_int {
    AES_256_KEY_LEN as c_int
}

extern "C" fn iv_sz(_ctx: *mut c_void) -> c_int {
    AES_CBC_IV_LEN as c_int
}

extern "C" fn block_sz(_ctx: *mut c_void) -> c_int {
    AES_256.block_len() as c_int
}

extern "C" fn hmac_sz(_ctx: *mut c_void, algorithm: c_int) -> c_int {
    hmac_algorithm(algorithm).map_or(0, |a| a.tag_len() as c_int)
}

extern "C" fn ctx_init(_ctx: *mut *mut c_void) -> c_int {
    SQLITE_OK
}

extern "C" fn ctx_free(_ctx: *mut *mut c_void) -> c_int {
    SQLITE_OK
}

/// 1 only when aws-lc-rs is built with its `fips` feature, which this
/// crate's `fips` feature enables.
extern "C" fn fips_status(_ctx: *mut c_void) -> c_int {
    c_int::from(aws_lc_rs::try_fips_mode().is_ok())
}

/// Named by `SQLCIPHER_CRYPTO_CUSTOM` in `LIBSQLITE3_FLAGS`. Only SQLCipher's
/// C code calls this, yet rustc links it into every binary: it keeps
/// `no_mangle` symbols of the crates a binary uses. `init` and `shutdown`
/// stay null, as in SQLCipher's own providers; SQLCipher checks those two
/// before it calls them.
///
/// SQLCipher passes the table it has just allocated, or null. The parameter
/// has the ABI of `sqlcipher_provider *`.
#[unsafe(no_mangle)]
pub extern "C" fn aws_lc_sqlcipher_setup(p: Option<&mut MaybeUninit<Provider>>) -> c_int {
    let Some(p) = p else {
        return SQLITE_ERROR;
    };
    p.write(Provider {
        init: None,
        shutdown: None,
        get_provider_name: Some(name),
        add_random: Some(add_random),
        random: Some(random),
        hmac: Some(hmac),
        kdf: Some(kdf),
        cipher: Some(cipher),
        get_cipher: Some(get_cipher),
        get_key_sz: Some(key_sz),
        get_iv_sz: Some(iv_sz),
        get_block_sz: Some(block_sz),
        get_hmac_sz: Some(hmac_sz),
        ctx_init: Some(ctx_init),
        ctx_free: Some(ctx_free),
        fips_status: Some(fips_status),
        get_provider_version: Some(version),
        next: ptr::null_mut(),
    });
    SQLITE_OK
}

#[cfg(test)]
mod tests {
    use std::ffi::CStr;

    use super::*;

    /// The slots that take no input, through the table SQLCipher would get.
    #[test]
    fn setup_fills_the_fixed_slots() {
        let mut p = MaybeUninit::uninit();
        assert_eq!(aws_lc_sqlcipher_setup(Some(&mut p)), SQLITE_OK);
        let ctx = ptr::null_mut();
        // SAFETY: setup wrote the whole table. None of the slots called reads
        // its arguments; the strings are static.
        unsafe {
            let p = p.assume_init();
            assert_eq!(CStr::from_ptr(p.get_provider_name.unwrap()(ctx)), c"aws-lc");
            assert_eq!(CStr::from_ptr(p.get_cipher.unwrap()(ctx)), c"aes-256-cbc");
            let version = CStr::from_ptr(p.get_provider_version.unwrap()(ctx));
            assert!(version.to_bytes().starts_with(b"AWS-LC"));
            assert_eq!(p.get_key_sz.unwrap()(ctx), 32);
            assert_eq!(p.get_iv_sz.unwrap()(ctx), 16);
            assert_eq!(p.get_block_sz.unwrap()(ctx), 16);
            assert_eq!(
                p.fips_status.unwrap()(ctx),
                c_int::from(cfg!(feature = "fips"))
            );
            assert_eq!(p.add_random.unwrap()(ctx, ptr::null(), 0), SQLITE_OK);
            let mut provider_ctx = ptr::null_mut();
            assert_eq!(p.ctx_init.unwrap()(&mut provider_ctx), SQLITE_OK);
            assert_eq!(p.ctx_free.unwrap()(&mut provider_ctx), SQLITE_OK);
            assert!(p.init.is_none() && p.shutdown.is_none() && p.next.is_null());
        }
    }

    #[test]
    fn setup_rejects_a_null_table() {
        assert_eq!(aws_lc_sqlcipher_setup(None), SQLITE_ERROR);
    }

    #[test]
    fn invalid_cipher_parameters_leave_output_untouched() {
        let key = [0; 33];
        let iv = [0; 16];
        let input = [0; 32];
        for (mode, key_len, input_len) in [
            (ENCRYPT, 16, 32),
            (DECRYPT, 33, 32),
            (2, 32, 32),
            (ENCRYPT, 32, 17),
        ] {
            let mut out = [0xa5; 32];
            // SAFETY: the backing arrays cover all declared lengths.
            let rc = unsafe {
                cipher(
                    ptr::null_mut(),
                    mode,
                    key.as_ptr(),
                    key_len,
                    iv.as_ptr(),
                    input.as_ptr(),
                    input_len,
                    out.as_mut_ptr(),
                )
            };
            assert_eq!(rc, SQLITE_ERROR);
            assert_eq!(out, [0xa5; 32]);
        }
    }

    #[test]
    fn cipher_rejects_output_that_overlaps_key_or_iv() {
        let input = [0; 32];

        let mut key = [0xa5; AES_256_KEY_LEN];
        let iv = [0; AES_CBC_IV_LEN];
        // SAFETY: every pointer covers its declared length. The overlap is
        // deliberate and must be rejected before slices are made.
        let rc = unsafe {
            cipher(
                ptr::null_mut(),
                ENCRYPT,
                key.as_ptr(),
                key.len() as c_int,
                iv.as_ptr(),
                input.as_ptr(),
                input.len() as c_int,
                key.as_mut_ptr(),
            )
        };
        assert_eq!(rc, SQLITE_ERROR);
        assert_eq!(key, [0xa5; AES_256_KEY_LEN]);

        let key = [0; AES_256_KEY_LEN];
        let mut iv_and_output = [0xa5; 32];
        let iv = iv_and_output.as_ptr();
        // SAFETY: every pointer covers its declared length. As above, the
        // deliberately overlapping IV and output must be rejected.
        let rc = unsafe {
            cipher(
                ptr::null_mut(),
                ENCRYPT,
                key.as_ptr(),
                key.len() as c_int,
                iv,
                input.as_ptr(),
                input.len() as c_int,
                iv_and_output.as_mut_ptr(),
            )
        };
        assert_eq!(rc, SQLITE_ERROR);
        assert_eq!(iv_and_output, [0xa5; 32]);
    }

    #[test]
    fn kdf_rejects_output_that_overlaps_an_input() {
        let mut pass_and_key = [0xa5; 32];
        let salt = [0; 16];
        // SAFETY: every pointer covers its declared length. The overlap is
        // deliberate and must be rejected before slices are made.
        let rc = unsafe {
            kdf(
                ptr::null_mut(),
                2,
                pass_and_key.as_ptr(),
                pass_and_key.len() as c_int,
                salt.as_ptr(),
                salt.len() as c_int,
                1,
                pass_and_key.len() as c_int,
                pass_and_key.as_mut_ptr(),
            )
        };
        assert_eq!(rc, SQLITE_ERROR);
        assert_eq!(pass_and_key, [0xa5; 32]);
    }

    #[test]
    fn hmac_rejects_a_missing_second_fragment_with_a_nonzero_length() {
        let input = b"page";
        let mut out = [0xa5; 64];
        // SAFETY: the first fragment and output are valid. The provider checks
        // the optional pointer and length before passing them to AWS-LC.
        let rc = unsafe {
            hmac(
                ptr::null_mut(),
                2,
                b"key".as_ptr(),
                3,
                input.as_ptr(),
                4,
                ptr::null(),
                4,
                out.as_mut_ptr(),
            )
        };
        assert_eq!(rc, SQLITE_ERROR);
        assert_eq!(out, [0xa5; 64]);
    }
}
