//! Separate memory-only ABI; it cannot accept or mint durable session handles.
use crate::error::{NativeError, NativeResult};
use crate::ffi_support;
use std::panic::{AssertUnwindSafe, catch_unwind};

/// The complete memory-only pairing/message ABI, independent of the strict
/// protected pairing surface and durable confirmation handles.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_ephemeral_abi_version() -> u32 {
    catch_unwind(AssertUnwindSafe(|| {
        u32::from(cfg!(feature = "secure-communication-openmls-provider"))
    }))
    .unwrap_or(0)
}

#[cfg(feature = "secure-communication-openmls-provider")]
mod provider {
    use super::*;
    use crate::handle_table::HandleTable;
    use crate::secure_communication::ffi::map_error;
    use cipher_vault_secure_comm_core::secure_communication::ephemeral::EphemeralEndpoint;
    use std::sync::{Arc, Mutex, OnceLock};

    type Endpoint = Mutex<Option<EphemeralEndpoint>>;
    static ENDPOINTS: OnceLock<Mutex<HandleTable<Endpoint>>> = OnceLock::new();

    pub fn execute(
        operation: u32,
        handle: &mut u64,
        slot: u64,
        input: &[u8],
    ) -> NativeResult<zeroize::Zeroizing<Vec<u8>>> {
        if operation != 16 {
            crate::secure_communication::clock_guard::validate_slot(slot)?;
        }
        let registry = ENDPOINTS.get_or_init(|| Mutex::new(HandleTable::new(8)));
        let mut table = registry
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if operation == 0 {
            if *handle != 0 || !input.is_empty() {
                return Err(NativeError::InvalidParameter);
            }
            let endpoint = EphemeralEndpoint::create(slot).map_err(map_error)?;
            *handle = table.insert(Arc::new(Mutex::new(Some(endpoint))))?;
            return Ok(zeroize::Zeroizing::new(vec![]));
        }
        let cell = table.get(*handle)?;
        if operation == 16 {
            cell.lock()
                .map_err(|_| NativeError::ThreadPoolFailure)?
                .take();
            table.destroy(*handle)?;
            *handle = 0;
            return Ok(zeroize::Zeroizing::new(vec![]));
        }
        drop(table);
        let mut endpoint = cell.lock().map_err(|_| NativeError::ThreadPoolFailure)?;
        let result = endpoint
            .as_mut()
            .ok_or(NativeError::InvalidHandle)?
            .execute(operation, slot, input)
            .map_err(map_error);
        // Irrecoverable by design. Keep only an empty tombstone until destroy.
        if result.is_err() {
            endpoint.take();
        }
        result
    }
}

/// Executes a bounded memory-only operation (0=create, 16=destroy).
///
/// # Safety
/// Handle/length pointers must be aligned writable u64/usize values. Input and
/// output must be valid, non-overlapping regions and must not overlap these
/// pointers. Output capacity must be 524417 bytes; this preflight occurs before
/// any mutation, avoiding re-execution to discover a stateful output length.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_ephemeral_execute_v1(
    operation: u32,
    handle: *mut u64,
    slot: u64,
    input: *const u8,
    input_length: usize,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| unsafe {
        execute(
            operation,
            handle,
            slot,
            input,
            input_length,
            output,
            output_capacity,
            output_length,
        )
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn execute(
    operation: u32,
    handle: *mut u64,
    slot: u64,
    input: *const u8,
    input_length: usize,
    output: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
) -> NativeResult {
    const CAPACITY: usize = 524417;
    if handle.is_null() || output_length.is_null() || output.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !handle.is_aligned() || !output_length.is_aligned() {
        return Err(NativeError::InvalidParameter);
    }
    unsafe { output_length.write(0) };
    if output_capacity != CAPACITY {
        return Err(NativeError::InvalidLength);
    }
    let input = unsafe {
        crate::secure_communication::ffi::input_slice(input, input_length, CAPACITY, true)?
    };
    #[cfg(feature = "secure-communication-openmls-provider")]
    {
        let bytes = provider::execute(operation, unsafe { &mut *handle }, slot, input)?;
        if bytes.len() > CAPACITY {
            return Err(NativeError::InvalidLength);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), output, bytes.len());
            output_length.write(bytes.len());
        }
        Ok(())
    }
    #[cfg(not(feature = "secure-communication-openmls-provider"))]
    {
        let _ = (operation, handle, slot, input);
        Err(NativeError::Unavailable)
    }
}
