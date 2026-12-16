use std::slice;

use crate::error::{NativeError, NativeResult};

pub fn fill(output: *mut u8, output_len: usize) -> NativeResult {
    if output_len == 0 {
        return Ok(());
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the FFI caller provides a writable output_len-byte region.
    let output = unsafe { slice::from_raw_parts_mut(output, output_len) };
    getrandom::getrandom(output).map_err(|_| NativeError::CryptoFailure)
}

pub(crate) fn fill_slice(output: &mut [u8]) -> NativeResult {
    getrandom::getrandom(output).map_err(|_| NativeError::CryptoFailure)
}
