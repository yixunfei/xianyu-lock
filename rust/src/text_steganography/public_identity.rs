//! Explicit public-key handoff from a protected payload. Only the exact CVK1
//! schema can leave native memory; this is not a credential/plaintext getter.

use crate::error::{NativeError, NativeResult};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use zeroize::Zeroizing;

const TOKEN_BYTES: usize = 91;
const KEY_BYTES: usize = 64;

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_public_identity(
    payload: u64,
    output: *mut u8,
    capacity: usize,
) -> i32 {
    crate::ffi_support::catch_result(|| read_public_identity(payload, output, capacity))
}

fn read_public_identity(payload: u64, output: *mut u8, capacity: usize) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    if capacity != KEY_BYTES {
        return Err(NativeError::InvalidLength);
    }
    crate::protected_secret::with_credential_bytes(payload, |text| {
        if text.len() != TOKEN_BYTES || !text.starts_with(b"CVK1.") {
            return Err(NativeError::InvalidParameter);
        }
        let mut keys = Zeroizing::new([0_u8; KEY_BYTES]);
        let length = URL_SAFE_NO_PAD
            .decode_slice(&text[5..], keys.as_mut_slice())
            .map_err(|_| NativeError::InvalidParameter)?;
        if length != KEY_BYTES
            || keys[..32].iter().all(|b| *b == 0)
            || keys[32..].iter().all(|b| *b == 0)
        {
            return Err(NativeError::InvalidParameter);
        }
        // No partial output on any rejection. These are untrusted public keys;
        // signature and native trust admission are deliberately not implied.
        unsafe {
            output.copy_from_nonoverlapping(keys.as_ptr(), KEY_BYTES);
        }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(text: &str, expected: i32) -> [u8; KEY_BYTES] {
        let mut handle = 0;
        let mut protection = 0;
        crate::protected_secret::create_credential_utf8(
            text.as_ptr(),
            text.len(),
            256,
            &mut handle,
            &mut protection,
        )
        .unwrap();
        let mut output = [0xa5; KEY_BYTES];
        let status = cvt_stego_text_public_identity(handle, output.as_mut_ptr(), KEY_BYTES);
        crate::protected_secret::destroy(handle).unwrap();
        assert_eq!(status, expected);
        output
    }

    #[test]
    fn exports_only_exact_nonzero_public_key_tokens() {
        let keys = [7_u8; KEY_BYTES];
        let token = format!("CVK1.{}", URL_SAFE_NO_PAD.encode(keys));
        assert_eq!(check(&token, 0), keys);
        for invalid in [
            "a private message".to_owned(),
            format!("{token}="),
            format!("{token}\n"),
            format!("CVK2.{}", &token[5..]),
            format!("CVK1.{}", URL_SAFE_NO_PAD.encode([0_u8; KEY_BYTES])),
        ] {
            assert_eq!(
                check(&invalid, NativeError::InvalidParameter.code()),
                [0xa5; KEY_BYTES]
            );
        }
    }

    #[test]
    fn rejects_stale_handles_without_writing_output() {
        let mut output = [0xa5; KEY_BYTES];
        assert_eq!(
            cvt_stego_text_public_identity(0, output.as_mut_ptr(), KEY_BYTES),
            NativeError::InvalidHandle.code()
        );
        assert_eq!(output, [0xa5; KEY_BYTES]);
    }
}
