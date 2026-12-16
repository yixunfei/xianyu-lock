use crate::error::{NativeError, NativeResult};

pub(crate) fn require_disjoint(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> NativeResult {
    if input.is_null() || output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let input_start = input as usize;
    let output_start = output as usize;
    let input_end = input_start
        .checked_add(input_len)
        .ok_or(NativeError::InvalidLength)?;
    let output_end = output_start
        .checked_add(output_len)
        .ok_or(NativeError::InvalidLength)?;
    if input_start < output_end && output_start < input_end {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}
