use super::{
    WORK,
    config::{Config, MAX_BATCH, MAX_CONFIG_BYTES},
    engine, recovery, sampling,
};
use crate::error::{NativeError, NativeResult};
use crate::{ffi_support::catch_result, protected_secret};

// Pointers refer to disjoint, caller-owned live buffers for the duration of the
// synchronous call. No secret data is serialized into the public JSON buffers.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_generate(
    config: *const u8,
    config_len: usize,
    short: u64,
    master: u64,
    factor: u64,
    count: u32,
    output: *mut u64,
    capacity: usize,
) -> i32 {
    catch_result(|| {
        let count = count as usize;
        if count == 0 || count > MAX_BATCH || capacity < count {
            return Err(NativeError::InvalidLength);
        }
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        // SAFETY: the FFI caller provides capacity writable handle slots.
        let output = unsafe { std::slice::from_raw_parts_mut(output, count) };
        output.fill(0);
        let config = Config::parse(input(config, config_len, MAX_CONFIG_BYTES)?)?;
        let _work = WORK.try_lock().map_err(|_| NativeError::Conflict)?;
        let root = engine::derive_root(&config, short, master, factor)?;
        let mut pending = PendingHandles(Vec::with_capacity(count));
        for index in 0..count {
            let seed = engine::item_seed(&root, &config, index as u32)?;
            let password = sampling::password(&seed, &config)?;
            pending
                .0
                .push(protected_secret::insert_credential_region(password)?.0);
        }
        output.copy_from_slice(&pending.0);
        pending.0.clear();
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_random_secret(output: *mut u64) -> i32 {
    catch_result(|| {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        // SAFETY: the caller owns the writable handle slot.
        unsafe {
            output.write(0);
        }
        let handle = protected_secret::insert_credential_region(recovery::random_secret()?)?.0;
        unsafe {
            output.write(handle);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_export(
    factor: u64,
    salt: *const u8,
    salt_len: usize,
    output: *mut u8,
    capacity: usize,
    written: *mut usize,
    recovery_handle: *mut u64,
) -> i32 {
    catch_result(|| {
        if output.is_null() || written.is_null() || recovery_handle.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            written.write(0);
            recovery_handle.write(0);
        }
        let salt = std::str::from_utf8(input(salt, salt_len, 43)?)
            .map_err(|_| NativeError::InvalidParameter)?;
        let (envelope, key) = recovery::export(factor, salt)?;
        if capacity < envelope.len() {
            return Err(NativeError::BufferTooSmall);
        }
        let handle = protected_secret::insert_credential_region(key)?.0;
        // All fallible operations precede transferring ownership.
        unsafe {
            std::ptr::copy_nonoverlapping(envelope.as_ptr(), output, envelope.len());
            written.write(envelope.len());
            recovery_handle.write(handle);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_password_derivation_restore(
    recovery_handle: u64,
    salt: *const u8,
    salt_len: usize,
    envelope: *const u8,
    envelope_len: usize,
    output: *mut u64,
) -> i32 {
    catch_result(|| {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        unsafe {
            output.write(0);
        }
        let salt = std::str::from_utf8(input(salt, salt_len, 43)?)
            .map_err(|_| NativeError::InvalidParameter)?;
        let restored =
            recovery::restore(recovery_handle, salt, input(envelope, envelope_len, 1024)?)?;
        let handle = protected_secret::insert_credential_region(restored)?.0;
        unsafe {
            output.write(handle);
        }
        Ok(())
    })
}

fn input<'a>(pointer: *const u8, length: usize, maximum: usize) -> NativeResult<&'a [u8]> {
    if length == 0 || length > maximum {
        return Err(NativeError::InvalidLength);
    }
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: FFI contract requires length readable bytes for the live call.
    Ok(unsafe { std::slice::from_raw_parts(pointer, length) })
}

pub(super) struct PendingHandles(pub(super) Vec<u64>);

impl Drop for PendingHandles {
    fn drop(&mut self) {
        for handle in self.0.drain(..) {
            let _ = protected_secret::destroy(handle);
        }
    }
}
