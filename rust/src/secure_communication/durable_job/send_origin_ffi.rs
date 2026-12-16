use crate::error::{NativeError, NativeResult};

/// Read-only origin export v1; only a completed, untaken job can supply it.
/// # Safety
/// Output and length must reference distinct writable regions of the declared sizes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_job_send_origin(
    handle: u64,
    output: *mut u8,
    capacity: usize,
    length: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { read(handle, output, capacity, length) })
}

unsafe fn read(handle: u64, output: *mut u8, capacity: usize, length: *mut usize) -> NativeResult {
    if output.is_null() || length.is_null() {
        return Err(NativeError::NullPointer);
    }
    if capacity != 160 || !(length as usize).is_multiple_of(align_of::<usize>()) {
        return Err(NativeError::InvalidLength);
    }
    unsafe {
        length.write(0);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        if let Some(origin) = super::executor::get(handle)?.send_origin()? {
            unsafe {
                std::ptr::copy_nonoverlapping(origin.as_ptr(), output, origin.len());
                length.write(origin.len());
            }
        }
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = handle;
        Err(NativeError::Unavailable)
    }
}
