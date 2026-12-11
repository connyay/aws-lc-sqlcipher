//! Calls the provider's table as SQLCipher does, with arbitrary arguments over
//! valid memory, and checks every result against RustCrypto.
//!
//! AWS-LC is not built with a sanitizer, so ASan sees only the Rust side. What
//! catches the provider handing AWS-LC a wrong pointer or length is the
//! comparison (a wrong input length changes the result) and the guard bytes
//! after each output.

#![no_main]

use std::ffi::c_int;
use std::mem::MaybeUninit;
use std::ptr;

use aes::Aes256;
use aes::cipher::block_padding::NoPadding;
use aes::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use aws_lc_sqlcipher::provider::{Provider, aws_lc_sqlcipher_setup};
use hmac::{Hmac, KeyInit, Mac};
use libfuzzer_sys::arbitrary::{self, Arbitrary};
use libfuzzer_sys::fuzz_target;
use pbkdf2::pbkdf2_hmac;
use sha1::Sha1;
use sha2::{Sha256, Sha512};

const SQLITE_OK: c_int = 0;
const SQLITE_ERROR: c_int = 1;
/// `SQLCIPHER_ENCRYPT`; SQLCipher passes 0 to decrypt.
const ENCRYPT: c_int = 1;

/// Bytes after each output that the provider must leave alone.
const GUARD: usize = 64;
const UNTOUCHED: u8 = 0xa5;

/// A buffer and the length to pass for it.
#[derive(Arbitrary, Debug)]
struct Buf<'a> {
    bytes: &'a [u8],
    /// Pass a negative length, which the provider must reject.
    negative: bool,
}

impl Buf<'_> {
    fn len(&self) -> c_int {
        let len = self.bytes.len() as c_int;
        if self.negative { -len - 1 } else { len }
    }
}

/// The pointer, length and bytes to pass for an optional buffer: `None` is a
/// null pointer of length 0.
fn optional<'a>(buf: &Option<Buf<'a>>) -> (*const u8, c_int, &'a [u8]) {
    match buf {
        Some(b) => (b.bytes.as_ptr(), b.len(), b.bytes),
        None => (ptr::null(), 0, &[]),
    }
}

/// One call. The narrow integers keep the valid values likely and the work
/// factor small; they still cover the negative and unknown ones.
#[derive(Arbitrary, Debug)]
enum Call<'a> {
    Hmac {
        algorithm: i8,
        key: Buf<'a>,
        /// `None` passes a null pointer, which the provider rejects.
        input: Option<Buf<'a>>,
        /// `None` passes a null pointer, as SQLCipher does for one input.
        in2: Option<Buf<'a>>,
    },
    Kdf {
        algorithm: i8,
        pass: Buf<'a>,
        salt: Buf<'a>,
        workfactor: i8,
        key_sz: i8,
    },
    Cipher {
        /// Generate both supported modes frequently and sample other values.
        mode: Result<bool, i8>,
        key: Result<[u8; 32], Buf<'a>>,
        iv: [u8; 16],
        input: Buf<'a>,
    },
    Random {
        length: i16,
    },
}

fn hmac(algorithm: c_int, key: &[u8], input: &[u8], in2: &[u8]) -> Option<Vec<u8>> {
    fn mac<M: Mac + KeyInit>(key: &[u8], input: &[u8], in2: &[u8]) -> Vec<u8> {
        let mut mac = <M as KeyInit>::new_from_slice(key).unwrap();
        mac.update(input);
        mac.update(in2);
        mac.finalize().into_bytes().to_vec()
    }
    match algorithm {
        0 => Some(mac::<Hmac<Sha1>>(key, input, in2)),
        1 => Some(mac::<Hmac<Sha256>>(key, input, in2)),
        2 => Some(mac::<Hmac<Sha512>>(key, input, in2)),
        _ => None,
    }
}

fn kdf(algorithm: c_int, pass: &[u8], salt: &[u8], rounds: u32, len: usize) -> Option<Vec<u8>> {
    let mut key = vec![0; len];
    match algorithm {
        0 => pbkdf2_hmac::<Sha1>(pass, salt, rounds, &mut key),
        1 => pbkdf2_hmac::<Sha256>(pass, salt, rounds, &mut key),
        2 => pbkdf2_hmac::<Sha512>(pass, salt, rounds, &mut key),
        _ => return None,
    }
    Some(key)
}

/// AES-256-CBC without padding, of whole blocks.
fn cipher(encrypt: bool, key: [u8; 32], iv: [u8; 16], input: &[u8]) -> Vec<u8> {
    let mut buf = input.to_vec();
    if encrypt {
        cbc::Encryptor::<Aes256>::new(&key.into(), &iv.into())
            .encrypt_padded::<NoPadding>(&mut buf, input.len())
            .unwrap();
    } else {
        cbc::Decryptor::<Aes256>::new(&key.into(), &iv.into())
            .decrypt_padded::<NoPadding>(&mut buf)
            .unwrap();
    }
    buf
}

/// The table SQLCipher would get.
fn provider() -> Provider {
    let mut p = MaybeUninit::uninit();
    assert_eq!(aws_lc_sqlcipher_setup(Some(&mut p)), SQLITE_OK);
    // SAFETY: setup wrote the whole table.
    unsafe { p.assume_init() }
}

/// Room for `len` bytes of output, then the guard.
fn output(len: usize) -> Vec<u8> {
    vec![UNTOUCHED; len + GUARD]
}

/// Checks a call that had to write `expected`, or to fail and write nothing.
fn check(rc: c_int, out: &[u8], expected: Option<&[u8]>) {
    let written = expected.unwrap_or_default();
    assert_eq!(
        rc,
        if expected.is_some() {
            SQLITE_OK
        } else {
            SQLITE_ERROR
        }
    );
    assert_eq!(&out[..written.len()], written);
    assert!(out[written.len()..].iter().all(|&b| b == UNTOUCHED));
}

fuzz_target!(|call: Call| {
    let p = provider();
    let ctx = ptr::null_mut();
    // SAFETY: each pointer is null or to a buffer of at least the length
    // passed with it, and each output has room for what its call may write.
    match call {
        Call::Hmac {
            algorithm,
            key,
            input,
            in2,
        } => unsafe {
            let algorithm = c_int::from(algorithm);
            let valid = !key.negative
                && input.as_ref().is_some_and(|b| !b.negative)
                && in2.as_ref().is_none_or(|b| !b.negative);
            let (input_ptr, in_sz, input) = optional(&input);
            let (in2_ptr, in2_sz, in2) = optional(&in2);
            let expected = valid
                .then(|| hmac(algorithm, key.bytes, input, in2))
                .flatten();
            let hmac_sz = p.get_hmac_sz.unwrap()(ctx, algorithm);
            if valid {
                assert_eq!(hmac_sz as usize, expected.as_ref().map_or(0, Vec::len));
            }
            let mut out = output(hmac_sz as usize);
            let rc = p.hmac.unwrap()(
                ctx,
                algorithm,
                key.bytes.as_ptr(),
                key.len(),
                input_ptr,
                in_sz,
                in2_ptr,
                in2_sz,
                out.as_mut_ptr(),
            );
            check(rc, &out, expected.as_deref());
        },
        Call::Kdf {
            algorithm,
            pass,
            salt,
            workfactor,
            key_sz,
        } => unsafe {
            let (algorithm, workfactor) = (c_int::from(algorithm), c_int::from(workfactor));
            let len = usize::try_from(key_sz).unwrap_or(0);
            let expected = (!pass.negative && !salt.negative && workfactor >= 1 && key_sz >= 0)
                .then(|| kdf(algorithm, pass.bytes, salt.bytes, workfactor as u32, len))
                .flatten();
            let mut out = output(len);
            let rc = p.kdf.unwrap()(
                ctx,
                algorithm,
                pass.bytes.as_ptr(),
                pass.len(),
                salt.bytes.as_ptr(),
                salt.len(),
                workfactor,
                c_int::from(key_sz),
                out.as_mut_ptr(),
            );
            check(rc, &out, expected.as_deref());
        },
        Call::Cipher {
            mode,
            key,
            iv,
            input,
        } => unsafe {
            let mode = match mode {
                Ok(encrypt) => c_int::from(encrypt),
                Err(mode) => c_int::from(mode),
            };
            let (key, key_sz) = match &key {
                Ok(key) => (key.as_slice(), 32),
                Err(buf) => (buf.bytes, buf.len()),
            };
            let len = input.bytes.len();
            let mut out = output(len);
            let rc = p.cipher.unwrap()(
                ctx,
                mode,
                key.as_ptr(),
                key_sz,
                iv.as_ptr(),
                input.bytes.as_ptr(),
                input.len(),
                out.as_mut_ptr(),
            );
            if matches!(mode, 0 | ENCRYPT) && key_sz == 32 && !input.negative && len % 16 == 0 {
                let expected = cipher(mode == ENCRYPT, key.try_into().unwrap(), iv, input.bytes);
                check(rc, &out, Some(&expected));
            } else {
                check(rc, &out, None);
            }
        },
        Call::Random { length } => unsafe {
            let len = usize::try_from(length).unwrap_or(0);
            let mut out = output(len);
            let rc = p.random.unwrap()(ctx, out.as_mut_ptr().cast(), c_int::from(length));
            assert_eq!(rc, if length >= 0 { SQLITE_OK } else { SQLITE_ERROR });
            assert!(out[len..].iter().all(|&b| b == UNTOUCHED));
            // 16 random bytes all equal to the fill: once in 2^128 runs.
            assert!(len < 16 || out[..len].iter().any(|&b| b != UNTOUCHED));
        },
    }
});
