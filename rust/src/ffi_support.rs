use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::error::{NativeError, NativeResult, ResultCode};

pub fn catch_result(operation: impl FnOnce() -> NativeResult) -> i32 {
    match catch_unwind(AssertUnwindSafe(operation)) {
        Ok(result) => result.code(),
        Err(_) => NativeError::InternalPanic.code(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn panic_is_converted_to_stable_error_code() {
        let result = catch_result(|| panic!("ffi test panic"));

        assert_eq!(result, NativeError::InternalPanic.code());
    }
}
