//! Native-only platform device-key capability boundary.
//!
//! A trusted platform runner registers one process-lifetime callback. Rust
//! supplies an opaque key identifier and receives exactly one 32-byte secret
//! directly into Rust-owned zeroizing storage. Dart never sees the callback,
//! capability handle, identifier, or key bytes.

use std::mem::size_of;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;

pub const ABI_VERSION: u32 = 1;
pub const KEY_ID_BYTES: usize = 32;
pub const DEVICE_KEY_BYTES: usize = 32;

pub const PURPOSE_STORAGE_ROOT: u32 = 1;
pub const PURPOSE_IDENTITY_RECOVERY: u32 = 2;
pub const PURPOSE_RUNTIME_PROBE: u32 = 255;

pub const PROTECTION_OS_BOUND: u32 = 1;
pub const PROTECTION_HARDWARE_BOUND: u32 = 2;

const MAX_NATIVE_HOSTS: usize = 1;

/// Callback status values are intentionally independent from the product C
/// ABI. The platform must set both output metadata fields to zero on failure.
pub const CALLBACK_READY: i32 = 0;
pub const CALLBACK_UNAVAILABLE: i32 = 1;
pub const CALLBACK_CORRUPT: i32 = 2;
pub const CALLBACK_INDETERMINATE: i32 = 3;

pub type LoadOrCreateCallback = unsafe extern "C" fn(
    context: usize,
    key_id: *const u8,
    key_id_len: usize,
    purpose: u32,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    protection: *mut u32,
) -> i32;

#[repr(C)]
pub struct HostRegistrationV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub context: usize,
    pub load_or_create: Option<LoadOrCreateCallback>,
}

#[repr(C)]
pub struct HostRegistrationResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub capability_handle: u64,
}

#[repr(C)]
pub struct ProbeRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub capability_handle: u64,
    pub key_id: *const u8,
    pub key_id_len: usize,
    pub purpose: u32,
    pub minimum_protection: u32,
}

#[repr(C)]
pub struct ProbeResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub protection: u32,
    pub reserved_u32: u32,
}

struct NativeDeviceKeyHost {
    context: usize,
    load_or_create: LoadOrCreateCallback,
}

struct LoadedDeviceKey {
    bytes: Zeroizing<[u8; DEVICE_KEY_BYTES]>,
    protection: u32,
}

static HOSTS: OnceLock<Mutex<HandleTable<NativeDeviceKeyHost>>> = OnceLock::new();
static DEFAULT_HOST_HANDLE: OnceLock<u64> = OnceLock::new();

#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_device_key_host_abi_version() -> u32 {
    ABI_VERSION
}

#[unsafe(no_mangle)]
/// Registers the process-lifetime platform device-key callback.
///
/// # Safety
///
/// Both pointers must reference complete, initialized, non-overlapping ABI v1
/// structures. The callback and its context must remain valid until process
/// exit, be thread-safe, and must not unwind.
pub unsafe extern "C" fn cvt_secure_communication_device_key_host_register(
    request: *const HostRegistrationV1,
    result: *mut HostRegistrationResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { register_host(request, result) })
}

#[unsafe(no_mangle)]
/// Loads the same platform key twice and returns only its verified protection
/// tier. Key bytes remain in Rust-owned zeroizing buffers.
///
/// # Safety
///
/// The request, result, and key-id region must be valid, complete,
/// non-overlapping, and live for the duration of this call.
pub unsafe extern "C" fn cvt_secure_communication_device_key_host_probe(
    request: *const ProbeRequestV1,
    result: *mut ProbeResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { probe_host(request, result) })
}

pub(crate) unsafe fn register_host(
    request: *const HostRegistrationV1,
    result: *mut HostRegistrationResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<HostRegistrationResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.capability_handle = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<HostRegistrationV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    let callback = request
        .load_or_create
        .ok_or(NativeError::InvalidParameter)?;
    let host = Arc::new(NativeDeviceKeyHost {
        context: request.context,
        load_or_create: callback,
    });
    let mut hosts = lock_hosts()?;
    let handle = hosts.insert(host)?;
    if DEFAULT_HOST_HANDLE.set(handle).is_err() {
        hosts.destroy(handle)?;
        return Err(NativeError::InvalidParameter);
    }
    result.capability_handle = handle;
    Ok(())
}

pub(crate) unsafe fn probe_host(
    request: *const ProbeRequestV1,
    result: *mut ProbeResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<ProbeResultV1>(result.struct_size, result.abi_version, result.reserved)?;
    result.protection = 0;
    result.reserved_u32 = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<ProbeRequestV1>(request.struct_size, request.abi_version, request.reserved)?;
    validate_purpose(request.purpose)?;
    validate_protection(request.minimum_protection)?;
    if request.key_id_len != KEY_ID_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let key_id = unsafe { read_key_id(request.key_id)? };
    let host = lock_hosts()?.get(request.capability_handle)?;
    let loaded =
        load_stable_from_host(&host, &key_id, request.purpose, request.minimum_protection)?;
    result.protection = loaded.protection;
    Ok(())
}

#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) fn load_registered(
    key_id: &[u8; KEY_ID_BYTES],
    purpose: u32,
    minimum_protection: u32,
) -> NativeResult<Zeroizing<[u8; DEVICE_KEY_BYTES]>> {
    validate_key_id(key_id)?;
    validate_purpose(purpose)?;
    validate_protection(minimum_protection)?;
    let handle = DEFAULT_HOST_HANDLE
        .get()
        .copied()
        .ok_or(NativeError::Unavailable)?;
    let host = lock_hosts()?.get(handle)?;
    Ok(load_stable_from_host(&host, key_id, purpose, minimum_protection)?.bytes)
}

fn load_stable_from_host(
    host: &NativeDeviceKeyHost,
    key_id: &[u8; KEY_ID_BYTES],
    purpose: u32,
    minimum_protection: u32,
) -> NativeResult<LoadedDeviceKey> {
    let first = load_from_host(host, key_id, purpose, minimum_protection)?;
    let second = load_from_host(host, key_id, purpose, minimum_protection)?;
    if first.protection != second.protection
        || !bool::from(first.bytes.ct_eq(second.bytes.as_ref()))
    {
        return Err(NativeError::CryptoFailure);
    }
    Ok(first)
}

fn load_from_host(
    host: &NativeDeviceKeyHost,
    key_id: &[u8; KEY_ID_BYTES],
    purpose: u32,
    minimum_protection: u32,
) -> NativeResult<LoadedDeviceKey> {
    let mut output = Zeroizing::new([0_u8; DEVICE_KEY_BYTES]);
    let mut output_len = 0_usize;
    let mut protection = 0_u32;
    let status = unsafe {
        (host.load_or_create)(
            host.context,
            key_id.as_ptr(),
            key_id.len(),
            purpose,
            output.as_mut_ptr(),
            output.len(),
            &mut output_len,
            &mut protection,
        )
    };
    match status {
        CALLBACK_READY if output_len != DEVICE_KEY_BYTES => Err(NativeError::InvalidLength),
        CALLBACK_READY if validate_protection(protection).is_err() => {
            Err(NativeError::InvalidParameter)
        }
        CALLBACK_READY if protection < minimum_protection => Err(NativeError::Unavailable),
        CALLBACK_READY if output.iter().all(|byte| *byte == 0) => Err(NativeError::CryptoFailure),
        CALLBACK_READY => Ok(LoadedDeviceKey {
            bytes: output,
            protection,
        }),
        CALLBACK_UNAVAILABLE | CALLBACK_INDETERMINATE if output_len == 0 && protection == 0 => {
            Err(NativeError::Unavailable)
        }
        CALLBACK_CORRUPT if output_len == 0 && protection == 0 => Err(NativeError::CryptoFailure),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn hosts() -> &'static Mutex<HandleTable<NativeDeviceKeyHost>> {
    HOSTS.get_or_init(|| Mutex::new(HandleTable::new(MAX_NATIVE_HOSTS)))
}

fn lock_hosts() -> NativeResult<MutexGuard<'static, HandleTable<NativeDeviceKeyHost>>> {
    hosts().lock().map_err(|_| NativeError::ThreadPoolFailure)
}

fn validate_purpose(purpose: u32) -> NativeResult {
    match purpose {
        PURPOSE_STORAGE_ROOT | PURPOSE_IDENTITY_RECOVERY | PURPOSE_RUNTIME_PROBE => Ok(()),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn validate_protection(protection: u32) -> NativeResult {
    match protection {
        PROTECTION_OS_BOUND | PROTECTION_HARDWARE_BOUND => Ok(()),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn validate_key_id(key_id: &[u8; KEY_ID_BYTES]) -> NativeResult {
    if key_id.iter().all(|byte| *byte == 0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

unsafe fn read_key_id(pointer: *const u8) -> NativeResult<[u8; KEY_ID_BYTES]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; KEY_ID_BYTES];
    unsafe {
        std::ptr::copy_nonoverlapping(pointer, output.as_mut_ptr(), output.len());
    }
    validate_key_id(&output)?;
    Ok(output)
}

fn validate_header<T>(struct_size: u32, abi_version: u32, reserved: u64) -> NativeResult {
    let expected_size = u32::try_from(size_of::<T>()).map_err(|_| NativeError::InvalidLength)?;
    if struct_size != expected_size {
        return Err(NativeError::InvalidLength);
    }
    if abi_version != ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

unsafe fn request_ref<'a, T>(pointer: *const T) -> NativeResult<&'a T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(unsafe { &*pointer })
}

unsafe fn result_mut<'a, T>(pointer: *mut T) -> NativeResult<&'a mut T> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(unsafe { &mut *pointer })
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::*;

    use std::sync::atomic::{AtomicU8, Ordering};

    const CONTEXT: usize = 0x4356_5444_4b45_5931;

    static TEST_HOST_HANDLE: OnceLock<u64> = OnceLock::new();
    static TEST_STATE_LOCK: Mutex<()> = Mutex::new(());
    static BEHAVIOR: AtomicU8 = AtomicU8::new(0);
    static CALLS: AtomicU8 = AtomicU8::new(0);
    // Production hosts are process-scoped.  The test runner uses a stable
    // selector to model two independent device installations without
    // weakening the single-host production ABI.
    static STORAGE_SCOPE: AtomicU8 = AtomicU8::new(0);

    pub(crate) fn host_handle() -> u64 {
        *TEST_HOST_HANDLE.get_or_init(|| {
            let request = HostRegistrationV1 {
                struct_size: size_of::<HostRegistrationV1>() as u32,
                abi_version: ABI_VERSION,
                reserved: 0,
                context: CONTEXT,
                load_or_create: Some(test_load_or_create),
            };
            let mut result = HostRegistrationResultV1 {
                struct_size: size_of::<HostRegistrationResultV1>() as u32,
                abi_version: ABI_VERSION,
                reserved: 0,
                capability_handle: 0,
            };
            unsafe { register_host(&request, &mut result) }.unwrap();
            result.capability_handle
        })
    }

    pub(crate) fn lock_state() -> MutexGuard<'static, ()> {
        TEST_STATE_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    pub(crate) fn configure(behavior: u8) {
        BEHAVIOR.store(behavior, Ordering::Relaxed);
        CALLS.store(0, Ordering::Relaxed);
        STORAGE_SCOPE.store(0, Ordering::Relaxed);
    }

    pub(crate) fn select_storage_scope(scope: u8) {
        STORAGE_SCOPE.store(scope, Ordering::Relaxed);
    }

    pub(crate) fn calls() -> u8 {
        CALLS.load(Ordering::Relaxed)
    }

    unsafe extern "C" fn test_load_or_create(
        context: usize,
        key_id: *const u8,
        key_id_len: usize,
        purpose: u32,
        output: *mut u8,
        output_capacity: usize,
        output_len: *mut usize,
        protection: *mut u32,
    ) -> i32 {
        if context != CONTEXT
            || key_id.is_null()
            || key_id_len != KEY_ID_BYTES
            || output.is_null()
            || output_capacity != DEVICE_KEY_BYTES
            || output_len.is_null()
            || protection.is_null()
        {
            return CALLBACK_UNAVAILABLE;
        }
        unsafe {
            *output_len = 0;
            *protection = 0;
        }
        if matches!(purpose, PURPOSE_STORAGE_ROOT | PURPOSE_IDENTITY_RECOVERY) {
            let scope = STORAGE_SCOPE.load(Ordering::Relaxed);
            let purpose_offset = if purpose == PURPOSE_STORAGE_ROOT {
                0x41
            } else {
                0x61
            };
            for index in 0..DEVICE_KEY_BYTES {
                let value = unsafe { *key_id.add(index) };
                unsafe {
                    *output.add(index) = value.wrapping_add(purpose_offset).wrapping_add(scope)
                };
            }
            unsafe {
                *output_len = DEVICE_KEY_BYTES;
                *protection = PROTECTION_HARDWARE_BOUND;
            }
            return CALLBACK_READY;
        }
        if purpose != PURPOSE_RUNTIME_PROBE {
            return CALLBACK_UNAVAILABLE;
        }
        match BEHAVIOR.load(Ordering::Relaxed) {
            1 => return CALLBACK_UNAVAILABLE,
            2 => return CALLBACK_CORRUPT,
            _ => {}
        }
        let call = CALLS.fetch_add(1, Ordering::Relaxed);
        let fill = if BEHAVIOR.load(Ordering::Relaxed) == 3 && call % 2 == 1 {
            0x72
        } else {
            0x71
        };
        unsafe {
            std::ptr::write_bytes(
                output,
                if BEHAVIOR.load(Ordering::Relaxed) == 4 {
                    0
                } else {
                    fill
                },
                DEVICE_KEY_BYTES,
            );
            *output_len = if BEHAVIOR.load(Ordering::Relaxed) == 5 {
                DEVICE_KEY_BYTES - 1
            } else {
                DEVICE_KEY_BYTES
            };
            *protection = if BEHAVIOR.load(Ordering::Relaxed) == 6 {
                PROTECTION_OS_BOUND
            } else {
                PROTECTION_HARDWARE_BOUND
            };
        }
        CALLBACK_READY
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::{calls, configure, host_handle, lock_state};
    use super::*;

    const TEST_ID: [u8; KEY_ID_BYTES] = [0x51; KEY_ID_BYTES];

    #[test]
    fn native_probe_requires_a_stable_non_exported_key() {
        let _test_state = lock_state();
        configure(0);
        let handle = host_handle();
        let mut result = probe_result();
        let request = probe_request(handle, &TEST_ID);

        assert_eq!(unsafe { probe_host(&request, &mut result) }, Ok(()));
        assert_eq!(result.protection, PROTECTION_HARDWARE_BOUND);
        assert_eq!(calls(), 2);
        assert_eq!(
            unsafe {
                probe_host(
                    &probe_request(handle ^ (1_u64 << 32), &TEST_ID),
                    &mut result,
                )
            },
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(result.protection, 0);
    }

    #[test]
    fn unavailable_corrupt_and_unstable_platform_results_fail_closed() {
        let _test_state = lock_state();
        let handle = host_handle();
        for (behavior, expected) in [
            (1, NativeError::Unavailable),
            (2, NativeError::CryptoFailure),
            (3, NativeError::CryptoFailure),
        ] {
            configure(behavior);
            let mut result = probe_result();
            assert_eq!(
                unsafe { probe_host(&probe_request(handle, &TEST_ID), &mut result) },
                Err(expected)
            );
            assert_eq!(result.protection, 0);
        }
        configure(0);
    }

    #[test]
    fn malformed_or_insufficient_ready_results_fail_closed() {
        let _test_state = lock_state();
        let handle = host_handle();
        for (behavior, minimum_protection, expected) in [
            (4, PROTECTION_OS_BOUND, NativeError::CryptoFailure),
            (5, PROTECTION_OS_BOUND, NativeError::InvalidLength),
            (6, PROTECTION_HARDWARE_BOUND, NativeError::Unavailable),
        ] {
            configure(behavior);
            let mut request = probe_request(handle, &TEST_ID);
            request.minimum_protection = minimum_protection;
            let mut result = probe_result();
            assert_eq!(unsafe { probe_host(&request, &mut result) }, Err(expected));
            assert_eq!(result.protection, 0);
        }
        configure(0);
    }

    #[test]
    fn probe_rejects_zero_ids_unknown_purposes_and_weak_tiers() {
        let _test_state = lock_state();
        let handle = host_handle();
        let zero = [0_u8; KEY_ID_BYTES];
        let mut result = probe_result();
        assert_eq!(
            unsafe { probe_host(&probe_request(handle, &zero), &mut result) },
            Err(NativeError::InvalidParameter)
        );
        let mut request = probe_request(handle, &TEST_ID);
        request.purpose = 7;
        assert_eq!(
            unsafe { probe_host(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
        request.purpose = PURPOSE_RUNTIME_PROBE;
        request.minimum_protection = PROTECTION_HARDWARE_BOUND + 1;
        assert_eq!(
            unsafe { probe_host(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn abi_v1_layout_is_fixed_for_64_bit_native_hosts() {
        assert_eq!(size_of::<HostRegistrationV1>(), 32);
        assert_eq!(std::mem::offset_of!(HostRegistrationV1, context), 16);
        assert_eq!(std::mem::offset_of!(HostRegistrationV1, load_or_create), 24);
        assert_eq!(size_of::<HostRegistrationResultV1>(), 24);
        assert_eq!(size_of::<ProbeRequestV1>(), 48);
        assert_eq!(std::mem::offset_of!(ProbeRequestV1, key_id), 24);
        assert_eq!(std::mem::offset_of!(ProbeRequestV1, purpose), 40);
        assert_eq!(size_of::<ProbeResultV1>(), 24);
    }

    fn probe_request(handle: u64, key_id: &[u8; KEY_ID_BYTES]) -> ProbeRequestV1 {
        ProbeRequestV1 {
            struct_size: size_of::<ProbeRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            capability_handle: handle,
            key_id: key_id.as_ptr(),
            key_id_len: key_id.len(),
            purpose: PURPOSE_RUNTIME_PROBE,
            minimum_protection: PROTECTION_OS_BOUND,
        }
    }

    fn probe_result() -> ProbeResultV1 {
        ProbeResultV1 {
            struct_size: size_of::<ProbeResultV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            protection: u32::MAX,
            reserved_u32: u32::MAX,
        }
    }
}
