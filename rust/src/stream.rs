use std::slice;

use chacha20::ChaCha20;
use cipher::{KeyIvInit, StreamCipher};
use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};

const KEY_BYTES: usize = 32;
const NONCE_BYTES: usize = 12;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Produce a ChaCha20 keystream for one `(key, nonce)` domain.
///
/// This is a stateless primitive. Callers must guarantee that a key/nonce pair
/// is never reused for separate plaintexts or protocol records.
pub fn chacha20_keystream(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    output: *mut u8,
    output_len: usize,
) -> NativeResult {
    if key_len != KEY_BYTES
        || nonce_len != NONCE_BYTES
        || output_len == 0
        || output_len > MAX_OUTPUT_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if key.is_null() || nonce.is_null() || output.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: validation established exact, non-null input/output regions.
    let key = unsafe { slice::from_raw_parts(key, key_len) };
    let nonce = unsafe { slice::from_raw_parts(nonce, nonce_len) };
    let output = unsafe { slice::from_raw_parts_mut(output, output_len) };
    output.zeroize();
    let mut cipher =
        ChaCha20::new_from_slices(key, nonce).map_err(|_| NativeError::InvalidParameter)?;
    cipher.apply_keystream(output);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keystream_is_deterministic_and_domain_separated_by_nonce() {
        let key = [0x11_u8; KEY_BYTES];
        let first_nonce = [0x22_u8; NONCE_BYTES];
        let second_nonce = [0x23_u8; NONCE_BYTES];
        let mut first = [0_u8; 128];
        let mut repeated = [0_u8; 128];
        let mut second = [0_u8; 128];
        chacha20_keystream(
            key.as_ptr(),
            key.len(),
            first_nonce.as_ptr(),
            first_nonce.len(),
            first.as_mut_ptr(),
            first.len(),
        )
        .unwrap();
        chacha20_keystream(
            key.as_ptr(),
            key.len(),
            first_nonce.as_ptr(),
            first_nonce.len(),
            repeated.as_mut_ptr(),
            repeated.len(),
        )
        .unwrap();
        chacha20_keystream(
            key.as_ptr(),
            key.len(),
            second_nonce.as_ptr(),
            second_nonce.len(),
            second.as_mut_ptr(),
            second.len(),
        )
        .unwrap();
        assert_eq!(first, repeated);
        assert_ne!(first, second);
    }
}
