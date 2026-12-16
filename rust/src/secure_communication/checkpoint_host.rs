//! Native-only checkpoint host capability boundary.
//!
//! This ABI is deliberately separate from the Dart-facing secure communication
//! ABI. A trusted platform runner registers one reverse callback, then creates
//! bounded one-shot operations whose handles are consumed before the callback
//! runs. No capability bit is advertised to the product.

use std::mem::size_of;
use std::slice;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;

pub const ABI_VERSION: u32 = 1;
pub const STORAGE_KEY_BYTES: usize = 32;
pub const JOURNAL_BYTES: usize = 136;
pub const READ_STATUS_FOUND: u32 = 0;
pub const READ_STATUS_MISSING: u32 = 1;
pub const READ_STATUS_CORRUPT: u32 = 2;
pub const READ_STATUS_UNAVAILABLE: u32 = 3;
pub const READ_STATUS_INVALID: u32 = u32::MAX;
pub const WRITE_STATUS_WRITTEN: u32 = 0;
pub const WRITE_STATUS_CONFLICT: u32 = 1;
pub const WRITE_STATUS_INDETERMINATE: u32 = 2;
pub const WRITE_STATUS_UNAVAILABLE: u32 = 3;
pub const WRITE_STATUS_INVALID: u32 = u32::MAX;

const MAX_NATIVE_HOSTS: usize = 1;
const MAX_PENDING_OPERATIONS: usize = 32;

pub type ReadCallback = unsafe extern "C" fn(
    context: usize,
    storage_key: *const u8,
    storage_key_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32;

pub type CompareAndWriteCallback = unsafe extern "C" fn(
    context: usize,
    storage_key: *const u8,
    storage_key_len: usize,
    expected_present: u8,
    expected: *const u8,
    expected_len: usize,
    replacement: *const u8,
    replacement_len: usize,
) -> i32;

#[repr(C)]
pub struct HostRegistrationV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub context: usize,
    pub read: Option<ReadCallback>,
    pub compare_and_write: Option<CompareAndWriteCallback>,
}

#[repr(C)]
pub struct HostRegistrationResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub capability_handle: u64,
}

#[repr(C)]
pub struct WriteOperationCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub capability_handle: u64,
    pub storage_key: *const u8,
    pub storage_key_len: usize,
    pub expected_present: u8,
    pub reserved_bytes: [u8; 7],
    pub expected: *const u8,
    pub expected_len: usize,
    pub replacement: *const u8,
    pub replacement_len: usize,
}

#[repr(C)]
pub struct OperationCreateResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation_handle: u64,
}

#[repr(C)]
pub struct OperationRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation_handle: u64,
}

#[repr(C)]
pub struct WriteOperationExecuteResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub write_status: u32,
    pub reserved_u32: u32,
}

#[repr(C)]
pub struct ReadOperationCreateRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub capability_handle: u64,
    pub storage_key: *const u8,
    pub storage_key_len: usize,
}

#[repr(C)]
pub struct ReadOperationExecuteRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub operation_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
}

#[repr(C)]
pub struct ReadOperationExecuteResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub read_status: u32,
    pub reserved_u32: u32,
    pub output_len: usize,
}

struct NativeCheckpointHost {
    context: usize,
    read: ReadCallback,
    compare_and_write: CompareAndWriteCallback,
}

enum PendingCheckpointOperation {
    Read {
        host: Arc<NativeCheckpointHost>,
        storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
    },
    CompareAndWrite(Box<PendingCompareAndWrite>),
}

struct PendingCompareAndWrite {
    host: Arc<NativeCheckpointHost>,
    storage_key: Zeroizing<[u8; STORAGE_KEY_BYTES]>,
    expected: Option<Zeroizing<[u8; JOURNAL_BYTES]>>,
    replacement: Zeroizing<[u8; JOURNAL_BYTES]>,
}

static HOSTS: OnceLock<Mutex<HandleTable<NativeCheckpointHost>>> = OnceLock::new();
static OPERATIONS: OnceLock<Mutex<HandleTable<PendingCheckpointOperation>>> = OnceLock::new();
static DEFAULT_HOST_HANDLE: OnceLock<u64> = OnceLock::new();

pub unsafe fn register_host(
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
    let read = request.read.ok_or(NativeError::InvalidParameter)?;
    let compare_and_write = request
        .compare_and_write
        .ok_or(NativeError::InvalidParameter)?;
    let host = Arc::new(NativeCheckpointHost {
        context: request.context,
        read,
        compare_and_write,
    });
    let mut hosts = lock_hosts()?;
    let handle = hosts.insert(Arc::clone(&host))?;
    if DEFAULT_HOST_HANDLE.set(handle).is_err() {
        hosts.destroy(handle)?;
        return Err(NativeError::InvalidParameter);
    }
    result.capability_handle = handle;
    Ok(())
}

pub unsafe fn create_operation(
    request: *const WriteOperationCreateRequestV1,
    result: *mut OperationCreateResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<OperationCreateResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.operation_handle = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<WriteOperationCreateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.storage_key_len != STORAGE_KEY_BYTES
        || request.replacement_len != JOURNAL_BYTES
        || request.reserved_bytes.iter().any(|byte| *byte != 0)
    {
        return Err(NativeError::InvalidLength);
    }
    let storage_key = unsafe { read_fixed(request.storage_key)? };
    let replacement = unsafe { read_fixed(request.replacement)? };
    let expected = unsafe { read_expected(request)? };
    let host = lock_hosts()?.get(request.capability_handle)?;
    let operation = PendingCheckpointOperation::CompareAndWrite(Box::new(PendingCompareAndWrite {
        host,
        storage_key: Zeroizing::new(storage_key),
        expected: expected.map(Zeroizing::new),
        replacement: Zeroizing::new(replacement),
    }));
    result.operation_handle = lock_operations()?.insert(Arc::new(operation))?;
    Ok(())
}

pub unsafe fn create_read_operation(
    request: *const ReadOperationCreateRequestV1,
    result: *mut OperationCreateResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<OperationCreateResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.operation_handle = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<ReadOperationCreateRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.storage_key_len != STORAGE_KEY_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let storage_key = unsafe { read_fixed(request.storage_key)? };
    let host = lock_hosts()?.get(request.capability_handle)?;
    let operation = PendingCheckpointOperation::Read {
        host,
        storage_key: Zeroizing::new(storage_key),
    };
    result.operation_handle = lock_operations()?.insert(Arc::new(operation))?;
    Ok(())
}

pub unsafe fn execute_operation(
    request: *const OperationRequestV1,
    result: *mut WriteOperationExecuteResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<WriteOperationExecuteResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.write_status = WRITE_STATUS_INVALID;
    result.reserved_u32 = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<OperationRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    result.write_status = execute_write_handle(request.operation_handle)?;
    Ok(())
}

pub unsafe fn execute_read_operation(
    request: *const ReadOperationExecuteRequestV1,
    result: *mut ReadOperationExecuteResultV1,
) -> NativeResult {
    let result = unsafe { result_mut(result)? };
    validate_header::<ReadOperationExecuteResultV1>(
        result.struct_size,
        result.abi_version,
        result.reserved,
    )?;
    result.read_status = READ_STATUS_INVALID;
    result.reserved_u32 = 0;
    result.output_len = 0;
    let request = unsafe { request_ref(request)? };
    validate_header::<ReadOperationExecuteRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    if request.output.is_null() || request.output_capacity != JOURNAL_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let (read_status, output) = execute_read_handle(request.operation_handle)?;
    if read_status == READ_STATUS_FOUND {
        unsafe { std::ptr::copy_nonoverlapping(output.as_ptr(), request.output, output.len()) };
        result.output_len = output.len();
    }
    result.read_status = read_status;
    Ok(())
}

pub unsafe fn destroy_operation(request: *const OperationRequestV1) -> NativeResult {
    let request = unsafe { request_ref(request)? };
    validate_header::<OperationRequestV1>(
        request.struct_size,
        request.abi_version,
        request.reserved,
    )?;
    lock_operations()?.destroy(request.operation_handle)
}

fn hosts() -> &'static Mutex<HandleTable<NativeCheckpointHost>> {
    HOSTS.get_or_init(|| Mutex::new(HandleTable::new(MAX_NATIVE_HOSTS)))
}

fn operations() -> &'static Mutex<HandleTable<PendingCheckpointOperation>> {
    OPERATIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_PENDING_OPERATIONS)))
}

fn lock_hosts() -> NativeResult<MutexGuard<'static, HandleTable<NativeCheckpointHost>>> {
    hosts().lock().map_err(|_| NativeError::ThreadPoolFailure)
}

fn lock_operations() -> NativeResult<MutexGuard<'static, HandleTable<PendingCheckpointOperation>>> {
    operations()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)
}

fn take_operation(handle: u64) -> NativeResult<Arc<PendingCheckpointOperation>> {
    let mut operations = lock_operations()?;
    let operation = operations.get(handle)?;
    operations.destroy(handle)?;
    Ok(operation)
}

fn execute_write_handle(handle: u64) -> NativeResult<u32> {
    let operation = take_operation(handle)?;
    let PendingCheckpointOperation::CompareAndWrite(operation) = operation.as_ref() else {
        return Err(NativeError::InvalidParameter);
    };
    let (expected_present, expected_pointer, expected_len) = match &operation.expected {
        Some(expected) => (1, expected.as_ptr(), expected.len()),
        None => (0, std::ptr::null(), 0),
    };
    let callback_status = unsafe {
        (operation.host.compare_and_write)(
            operation.host.context,
            operation.storage_key.as_ptr(),
            operation.storage_key.len(),
            expected_present,
            expected_pointer,
            expected_len,
            operation.replacement.as_ptr(),
            operation.replacement.len(),
        )
    };
    validate_write_status(callback_status)
}

fn execute_read_handle(handle: u64) -> NativeResult<(u32, Zeroizing<[u8; JOURNAL_BYTES]>)> {
    let operation = take_operation(handle)?;
    let PendingCheckpointOperation::Read { host, storage_key } = operation.as_ref() else {
        return Err(NativeError::InvalidParameter);
    };
    let mut output = Zeroizing::new([0_u8; JOURNAL_BYTES]);
    let mut output_len = 0_usize;
    let callback_status = unsafe {
        (host.read)(
            host.context,
            storage_key.as_ptr(),
            storage_key.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut output_len,
        )
    };
    let read_status = validate_read_status(callback_status, output_len)?;
    Ok((read_status, output))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) enum RegisteredReadStatus {
    Missing,
    Found([u8; JOURNAL_BYTES]),
    Corrupt,
    Unavailable,
}

#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) fn read_registered(storage_key: &[u8; STORAGE_KEY_BYTES]) -> RegisteredReadStatus {
    let Some(capability_handle) = DEFAULT_HOST_HANDLE.get().copied() else {
        return RegisteredReadStatus::Unavailable;
    };
    let operation = PendingCheckpointOperation::Read {
        host: match lock_hosts().and_then(|hosts| hosts.get(capability_handle)) {
            Ok(host) => host,
            Err(_) => return RegisteredReadStatus::Unavailable,
        },
        storage_key: Zeroizing::new(*storage_key),
    };
    let handle =
        match lock_operations().and_then(|mut operations| operations.insert(Arc::new(operation))) {
            Ok(handle) => handle,
            Err(_) => return RegisteredReadStatus::Unavailable,
        };
    match execute_read_handle(handle) {
        Ok((READ_STATUS_FOUND, output)) => RegisteredReadStatus::Found(*output),
        Ok((READ_STATUS_MISSING, _)) => RegisteredReadStatus::Missing,
        Ok((READ_STATUS_CORRUPT, _)) => RegisteredReadStatus::Corrupt,
        Ok((READ_STATUS_UNAVAILABLE, _)) | Err(_) => RegisteredReadStatus::Unavailable,
        Ok(_) => RegisteredReadStatus::Unavailable,
    }
}

#[cfg(feature = "secure-communication-durable-provider")]
pub(crate) fn compare_and_write_registered(
    storage_key: &[u8; STORAGE_KEY_BYTES],
    expected: Option<&[u8; JOURNAL_BYTES]>,
    replacement: &[u8; JOURNAL_BYTES],
) -> u32 {
    let Some(capability_handle) = DEFAULT_HOST_HANDLE.get().copied() else {
        return WRITE_STATUS_UNAVAILABLE;
    };
    let host = match lock_hosts().and_then(|hosts| hosts.get(capability_handle)) {
        Ok(host) => host,
        Err(_) => return WRITE_STATUS_UNAVAILABLE,
    };
    let operation = PendingCheckpointOperation::CompareAndWrite(Box::new(PendingCompareAndWrite {
        host,
        storage_key: Zeroizing::new(*storage_key),
        expected: expected.copied().map(Zeroizing::new),
        replacement: Zeroizing::new(*replacement),
    }));
    let handle =
        match lock_operations().and_then(|mut operations| operations.insert(Arc::new(operation))) {
            Ok(handle) => handle,
            Err(_) => return WRITE_STATUS_UNAVAILABLE,
        };
    execute_write_handle(handle).unwrap_or(WRITE_STATUS_INDETERMINATE)
}

unsafe fn read_expected(
    request: &WriteOperationCreateRequestV1,
) -> NativeResult<Option<[u8; JOURNAL_BYTES]>> {
    match request.expected_present {
        0 if request.expected.is_null() && request.expected_len == 0 => Ok(None),
        1 if request.expected_len == JOURNAL_BYTES => {
            Ok(Some(unsafe { read_fixed(request.expected)? }))
        }
        0 | 1 => Err(NativeError::InvalidLength),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn validate_read_status(status: i32, output_len: usize) -> NativeResult<u32> {
    match status {
        0 if output_len == JOURNAL_BYTES => Ok(READ_STATUS_FOUND),
        1 if output_len == 0 => Ok(READ_STATUS_MISSING),
        2 if output_len == 0 => Ok(READ_STATUS_CORRUPT),
        3 if output_len == 0 => Ok(READ_STATUS_UNAVAILABLE),
        0..=3 => Err(NativeError::InvalidLength),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn validate_write_status(status: i32) -> NativeResult<u32> {
    match status {
        0 => Ok(WRITE_STATUS_WRITTEN),
        1 => Ok(WRITE_STATUS_CONFLICT),
        2 => Ok(WRITE_STATUS_INDETERMINATE),
        3 => Ok(WRITE_STATUS_UNAVAILABLE),
        _ => Err(NativeError::InvalidParameter),
    }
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

unsafe fn read_fixed<const N: usize>(pointer: *const u8) -> NativeResult<[u8; N]> {
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    let mut output = [0_u8; N];
    output.copy_from_slice(unsafe { slice::from_raw_parts(pointer, N) });
    Ok(output)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicBool, Ordering as AtomicOrdering};
    use std::sync::{Mutex, OnceLock};

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    use std::sync::Arc;

    #[cfg(feature = "secure-communication-durable-provider")]
    use std::{
        path::{Path, PathBuf},
        sync::atomic::{AtomicU64, Ordering},
    };

    #[cfg(feature = "secure-communication-durable-provider")]
    use cipher_vault_secure_comm_durable::DurableProviderError;

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    use cipher_vault_secure_comm_core::secure_communication::{
        DeviceIdentity, MlsSessionPhase, SecureCommunicationError,
        openmls_provider::{OpenMlsSession, SessionRole},
        provision_first_device,
    };

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    use crate::secure_communication::durable_session_job::{
        NativeDurableSessionContext, NativeDurableSessionJobError, accept_commit_ack,
        accept_initiator_bootstrap_ack, create_recipient_key_package, join_recipient_bootstrap,
        prepare_commit, prepare_initiator_bootstrap, receive_application,
        receive_commit_and_prepare_ack, send_application,
    };

    #[cfg(feature = "secure-communication-durable-provider")]
    use crate::secure_communication::durable_checkpoint_store::{
        NativeDurableProviderError, initialize_native_durable_provider,
        recover_native_durable_provider,
    };

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    use crate::secure_communication::durable_checkpoint_store::NativeDurableProviderCoordinator;

    static TEST_SERIAL: Mutex<()> = Mutex::new(());
    static TEST_HOST_HANDLE: OnceLock<u64> = OnceLock::new();
    static TEST_VALUE: Mutex<Option<[u8; JOURNAL_BYTES]>> = Mutex::new(None);
    static TEST_WRITE_SCRIPT: Mutex<VecDeque<i32>> = Mutex::new(VecDeque::new());
    static TEST_READ_OVERRIDE: Mutex<Option<i32>> = Mutex::new(None);
    static KEYED_STORAGE: OnceLock<Mutex<HashMap<[u8; STORAGE_KEY_BYTES], [u8; JOURNAL_BYTES]>>> =
        OnceLock::new();
    static KEYED_STORAGE_ENABLED: AtomicBool = AtomicBool::new(false);

    fn keyed_storage() -> &'static Mutex<HashMap<[u8; STORAGE_KEY_BYTES], [u8; JOURNAL_BYTES]>> {
        KEYED_STORAGE.get_or_init(|| Mutex::new(HashMap::new()))
    }

    // The checkpoint host and runtime evidence are process-wide. Even a
    // rejected FFI probe can revoke an unrelated in-flight admission.
    pub(crate) fn lock_test_host() -> std::sync::MutexGuard<'static, ()> {
        TEST_SERIAL
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    const TEST_WRITE_WRITTEN: i32 = 0;
    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) const TEST_WRITE_UNAVAILABLE: i32 = 3;
    #[cfg(feature = "secure-communication-durable-provider")]
    const TEST_WRITE_INDETERMINATE: i32 = 2;
    #[cfg(feature = "secure-communication-durable-provider")]
    const TEST_WRITE_THEN_INDETERMINATE: i32 = 4;

    unsafe extern "C" fn exact_read(
        context: usize,
        storage_key: *const u8,
        storage_key_len: usize,
        output: *mut u8,
        output_capacity: usize,
        output_len: *mut usize,
    ) -> i32 {
        if context != 0x4356_5448
            || storage_key_len != STORAGE_KEY_BYTES
            || output.is_null()
            || output_capacity != JOURNAL_BYTES
            || output_len.is_null()
        {
            return 3;
        }
        unsafe { *output_len = 0 };
        if let Some(status) = TEST_READ_OVERRIDE.lock().unwrap().take() {
            return status;
        }
        if KEYED_STORAGE_ENABLED.load(AtomicOrdering::Relaxed) {
            let key = match unsafe { read_fixed::<STORAGE_KEY_BYTES>(storage_key) } {
                Ok(key) => key,
                Err(_) => return 3,
            };
            let current = keyed_storage().lock().unwrap().get(&key).copied();
            let Some(value) = current else {
                return 1;
            };
            unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
            unsafe { *output_len = value.len() };
            return 0;
        }
        let current = TEST_VALUE.lock().unwrap();
        let Some(value) = current.as_ref() else {
            return 1;
        };
        unsafe { std::ptr::copy_nonoverlapping(value.as_ptr(), output, value.len()) };
        unsafe { *output_len = value.len() };
        0
    }

    unsafe extern "C" fn exact_store(
        context: usize,
        storage_key: *const u8,
        storage_key_len: usize,
        expected_present: u8,
        expected: *const u8,
        expected_len: usize,
        replacement: *const u8,
        replacement_len: usize,
    ) -> i32 {
        if context != 0x4356_5448 || storage_key_len != STORAGE_KEY_BYTES {
            return 3;
        }
        let expected = if expected_present == 0 && expected_len == 0 {
            None
        } else if expected_present == 1 && expected_len == JOURNAL_BYTES {
            Some(unsafe { read_fixed::<JOURNAL_BYTES>(expected).unwrap() })
        } else {
            return 3;
        };
        if replacement_len != JOURNAL_BYTES {
            return 3;
        }
        let replacement = unsafe { read_fixed::<JOURNAL_BYTES>(replacement).unwrap() };
        if KEYED_STORAGE_ENABLED.load(AtomicOrdering::Relaxed) {
            let key = match unsafe { read_fixed::<STORAGE_KEY_BYTES>(storage_key) } {
                Ok(key) => key,
                Err(_) => return 3,
            };
            let mut values = keyed_storage().lock().unwrap();
            if values.get(&key).copied() != expected {
                return 1;
            }
            let scripted = TEST_WRITE_SCRIPT.lock().unwrap().pop_front();
            return match scripted {
                Some(3) => 3,
                Some(2) => 2,
                Some(4) => {
                    values.insert(key, replacement);
                    2
                }
                Some(0) => {
                    values.insert(key, replacement);
                    0
                }
                Some(_) => 3,
                None if replacement[0] == 0xfd => 3,
                None if replacement[0] == 0xfe => 2,
                None => {
                    values.insert(key, replacement);
                    0
                }
            };
        }
        let mut current = TEST_VALUE.lock().unwrap();
        if *current != expected {
            return 1;
        }
        let scripted = TEST_WRITE_SCRIPT.lock().unwrap().pop_front();
        match scripted {
            Some(3) => 3,
            Some(2) => 2,
            Some(4) => {
                *current = Some(replacement);
                2
            }
            Some(0) => {
                *current = Some(replacement);
                0
            }
            Some(_) => 3,
            None if replacement[0] == 0xfd => 3,
            None if replacement[0] == 0xfe => 2,
            None => {
                *current = Some(replacement);
                0
            }
        }
    }

    #[test]
    fn capability_and_operation_handles_are_bounded_and_one_shot() {
        let _serial = TEST_SERIAL.lock().unwrap();
        *TEST_VALUE.lock().unwrap() = None;
        let host = test_host_handle();
        let storage_key = [0x21; STORAGE_KEY_BYTES];
        let first = [0x31; JOURNAL_BYTES];
        let operation = create(host, &storage_key, None, &first).unwrap();

        assert_eq!(execute(operation).unwrap(), WRITE_STATUS_WRITTEN);
        assert_eq!(execute(operation), Err(NativeError::InvalidHandle));
        assert_eq!(*TEST_VALUE.lock().unwrap(), Some(first));
        assert_eq!(
            create(host ^ (1_u64 << 32), &storage_key, Some(&first), &first),
            Err(NativeError::InvalidHandle)
        );
    }

    #[test]
    fn callback_statuses_are_exact_and_consume_the_operation() {
        let _serial = TEST_SERIAL.lock().unwrap();
        let host = test_host_handle();
        let storage_key = [0x42; STORAGE_KEY_BYTES];
        let current = [0x51; JOURNAL_BYTES];
        *TEST_VALUE.lock().unwrap() = Some(current);

        let conflict = create(host, &storage_key, None, &current).unwrap();
        assert_eq!(execute(conflict).unwrap(), WRITE_STATUS_CONFLICT);
        let indeterminate = [0xfe; JOURNAL_BYTES];
        let operation = create(host, &storage_key, Some(&current), &indeterminate).unwrap();
        assert_eq!(execute(operation).unwrap(), WRITE_STATUS_INDETERMINATE);
        assert_eq!(execute(operation), Err(NativeError::InvalidHandle));
        let unavailable = [0xfd; JOURNAL_BYTES];
        let operation = create(host, &storage_key, Some(&current), &unavailable).unwrap();
        assert_eq!(execute(operation).unwrap(), WRITE_STATUS_UNAVAILABLE);
        assert_eq!(*TEST_VALUE.lock().unwrap(), Some(current));
    }

    #[test]
    fn read_operation_is_exact_bounded_and_one_shot() {
        let _serial = TEST_SERIAL.lock().unwrap();
        let host = test_host_handle();
        let storage_key = [0x52; STORAGE_KEY_BYTES];
        let current = [0x61; JOURNAL_BYTES];
        *TEST_VALUE.lock().unwrap() = Some(current);

        let operation = create_read(host, &storage_key).unwrap();
        assert_eq!(
            execute_read(operation).unwrap(),
            (READ_STATUS_FOUND, Some(current))
        );
        assert_eq!(execute_read(operation), Err(NativeError::InvalidHandle));
        let missing = create_read(host, &storage_key).unwrap();
        *TEST_VALUE.lock().unwrap() = None;
        assert_eq!(execute_read(missing).unwrap(), (READ_STATUS_MISSING, None));
        assert_eq!(
            create_read(host ^ (1_u64 << 32), &storage_key),
            Err(NativeError::InvalidHandle)
        );
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    #[test]
    fn native_durable_checkpoint_composes_sqlcipher_commit_and_host_recovery() {
        let _serial = TEST_SERIAL.lock().unwrap();
        reset_test_host();
        test_host_handle();
        crate::secure_communication::device_key_host::test_support::host_handle();
        let database = TempDatabase::new("success");
        let coordinator = initialize_native_durable_provider(database.path()).unwrap();

        let receipt = coordinator.begin_transaction().unwrap().commit().unwrap();
        assert_eq!(receipt.generation(), 1);
        assert_eq!(coordinator.provider().generation().unwrap(), 1);
        drop(coordinator);

        let recovered = recover_native_durable_provider(database.path()).unwrap();
        assert_eq!(recovered.provider().generation().unwrap(), 1);
        assert_eq!(recovered.checkpoint().committed(), receipt);
    }

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    struct DurableSessionFixture {
        database: TempDatabase,
        context: NativeDurableSessionContext,
        initiator_identity: Arc<DeviceIdentity>,
        recipient_identity: Arc<DeviceIdentity>,
        recipient: OpenMlsSession,
        peer_trusted_root: [u8; 32],
        generation: [u8; 16],
    }

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    fn active_durable_session_fixture() -> (DurableSessionFixture, NativeDurableProviderCoordinator)
    {
        let database = TempDatabase::new("openmls-session-job");
        let coordinator = initialize_native_durable_provider(database.path()).unwrap();
        let (_, _, first_identity) = provision_first_device(1, 100).unwrap();
        let (_, _, second_identity) = provision_first_device(1, 100).unwrap();
        let first_hash = first_identity.certificate().canonical_hash().unwrap();
        let second_hash = second_identity.certificate().canonical_hash().unwrap();
        let first_identity = Arc::new(first_identity);
        let second_identity = Arc::new(second_identity);
        let (initiator_identity, recipient_identity) = if first_hash > second_hash {
            (first_identity, second_identity)
        } else {
            (second_identity, first_identity)
        };
        let peer_trusted_root = recipient_identity.root_public_key();
        let generation = [0x71; 16];
        let initiator_context = NativeDurableSessionContext::new(
            Arc::clone(&initiator_identity),
            recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            peer_trusted_root,
            None,
            generation,
            SessionRole::Initiator,
        )
        .unwrap();

        let mut recipient = OpenMlsSession::create_with_generation(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Recipient,
        )
        .unwrap();
        let (key_package, key_package_ref) = recipient.export_key_package().unwrap();
        let bootstrap = prepare_initiator_bootstrap(
            &coordinator,
            &initiator_context,
            10,
            1,
            &key_package,
            [0x72; 16],
            key_package_ref,
        )
        .unwrap();
        assert_eq!(bootstrap.epoch(), 1);
        assert_eq!(bootstrap.queued().receipt().generation(), 1);
        drop(coordinator);

        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        recipient.join_bootstrap(bootstrap.bootstrap()).unwrap();
        let (ack, ack_digest, _) = recipient.prepare_bootstrap_ack().unwrap();
        recipient
            .confirm_bootstrap_ack_enqueued(ack_digest, 11)
            .unwrap();
        let accepted =
            accept_initiator_bootstrap_ack(&coordinator, &initiator_context, 11, &ack).unwrap();
        assert_eq!(accepted.receipt().generation(), 2);
        drop(coordinator);
        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        assert!(
            initiator_identity.certificate().canonical_hash().unwrap()
                > recipient_identity.certificate().canonical_hash().unwrap(),
            "the durable initiator must own the odd-epoch Commit"
        );
        (
            DurableSessionFixture {
                database,
                context: initiator_context,
                initiator_identity,
                recipient_identity,
                recipient,
                peer_trusted_root,
                generation,
            },
            coordinator,
        )
    }

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    #[test]
    fn durable_session_job_restores_and_runs_bidirectional_private_messages() {
        let _serial = TEST_SERIAL.lock().unwrap();
        reset_test_host();
        test_host_handle();
        crate::secure_communication::device_key_host::test_support::host_handle();
        let (mut fixture, coordinator) = active_durable_session_fixture();
        let outbound = send_application(
            &coordinator,
            &fixture.context,
            12,
            b"durable private outbound",
        )
        .unwrap();
        assert_eq!(
            &*fixture.recipient.receive(outbound.wire()).unwrap(),
            b"durable private outbound"
        );
        let reply = fixture
            .recipient
            .send_at(b"durable private inbound", 12)
            .unwrap();
        let inbound = receive_application(&coordinator, &fixture.context, 12, &reply).unwrap();
        assert_eq!(inbound.plaintext(), b"durable private inbound");
        assert_eq!(inbound.receipt().generation(), 4);
        drop(coordinator);
        let coordinator = recover_native_durable_provider(fixture.database.path()).unwrap();
        let replay_check = coordinator.begin_transaction().unwrap();
        let stored = replay_check
            .load_openmls_session_state(&fixture.generation)
            .unwrap()
            .unwrap();
        let mut restored = OpenMlsSession::restore_with_provider(
            replay_check.openmls_provider(),
            Arc::clone(&fixture.initiator_identity),
            &fixture.recipient_identity.certificate().encode().unwrap(),
            fixture.recipient_identity.mls_leaf_public_key(),
            fixture.peer_trusted_root,
            None,
            13,
            SessionRole::Initiator,
            stored.metadata(),
            stored.runtime_snapshot_bytes(),
        )
        .unwrap();
        assert_eq!(restored.replay_window_len(), 2);
        assert_eq!(
            restored.receive(&reply),
            Err(SecureCommunicationError::ReplayDetected)
        );
        drop(restored);
        replay_check.abort().unwrap();
        let replay = receive_application(&coordinator, &fixture.context, 13, &reply);
        assert!(
            matches!(
                &replay,
                Err(NativeDurableSessionJobError::Session(
                    SecureCommunicationError::ReplayDetected
                ))
            ),
            "unexpected replay result: {replay:?}"
        );
        let verification = coordinator.begin_transaction().unwrap();
        assert_eq!(
            verification
                .provider()
                .load_outbox_exact(&fixture.generation, &outbound.queued().object_id())
                .unwrap(),
            Some(outbound.wire().to_vec())
        );
        assert_eq!(
            verification
                .provider()
                .load_inbox_exact(&fixture.generation, &inbound.object_id())
                .unwrap(),
            Some(reply)
        );
        verification.abort().unwrap();
    }

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    #[test]
    fn durable_recipient_job_restores_key_package_welcome_and_private_messages() {
        let _serial = TEST_SERIAL.lock().unwrap();
        reset_test_host();
        test_host_handle();
        crate::secure_communication::device_key_host::test_support::host_handle();
        let database = TempDatabase::new("openmls-recipient-job");
        let coordinator = initialize_native_durable_provider(database.path()).unwrap();

        let (_, _, initiator_identity) = provision_first_device(1, 100).unwrap();
        let (_, _, recipient_identity) = provision_first_device(1, 100).unwrap();
        let initiator_identity = Arc::new(initiator_identity);
        let recipient_identity = Arc::new(recipient_identity);
        let generation = [0x73; 16];
        let recipient_context = NativeDurableSessionContext::new(
            Arc::clone(&recipient_identity),
            initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            SessionRole::Recipient,
        )
        .unwrap();
        let publication =
            create_recipient_key_package(&coordinator, &recipient_context, 10, 1).unwrap();
        assert_eq!(publication.queued().receipt().generation(), 1);
        drop(coordinator);

        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        let mut initiator = OpenMlsSession::create_with_generation(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Initiator,
        )
        .unwrap();
        let (bootstrap, _, _) = initiator
            .prepare_bootstrap(
                publication.key_package(),
                [0x74; 16],
                publication.key_package_ref(),
            )
            .unwrap();
        let joined =
            join_recipient_bootstrap(&coordinator, &recipient_context, 10, 11, &bootstrap).unwrap();
        assert_eq!(joined.receipt().generation(), 2);
        drop(coordinator);

        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        initiator.receive_bootstrap_ack(joined.ack()).unwrap();
        let outbound = initiator.send_at(b"recipient durable inbound", 12).unwrap();
        let opened = receive_application(&coordinator, &recipient_context, 12, &outbound).unwrap();
        assert_eq!(opened.plaintext(), b"recipient durable inbound");
        let reply = send_application(
            &coordinator,
            &recipient_context,
            12,
            b"recipient durable outbound",
        )
        .unwrap();
        assert_eq!(
            &*initiator.receive(reply.wire()).unwrap(),
            b"recipient durable outbound"
        );
        assert_eq!(reply.queued().receipt().generation(), 4);
    }

    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider"
    ))]
    #[test]
    fn durable_session_job_restores_commit_and_commit_ack_across_epochs() {
        let _serial = TEST_SERIAL.lock().unwrap();
        reset_test_host();
        test_host_handle();
        crate::secure_communication::device_key_host::test_support::host_handle();
        let (mut fixture, coordinator) = active_durable_session_fixture();

        let first_commit = prepare_commit(&coordinator, &fixture.context, 12, 12).unwrap();
        assert_eq!(first_commit.base_epoch(), 1);
        assert_eq!(first_commit.queued().receipt().generation(), 3);
        drop(coordinator);
        let coordinator = recover_native_durable_provider(fixture.database.path()).unwrap();
        let pending = coordinator.begin_transaction().unwrap();
        let pending_state = pending
            .load_openmls_session_state(&fixture.generation)
            .unwrap()
            .unwrap();
        assert_eq!(pending_state.metadata().epoch(), 2);
        assert_eq!(
            pending_state.metadata().phase(),
            MlsSessionPhase::CommitAwaitingAck
        );
        pending.abort().unwrap();

        assert_eq!(
            fixture.recipient.receive_commit(first_commit.commit()),
            Ok(1)
        );
        let (first_ack, first_ack_digest, first_ack_epoch) =
            fixture.recipient.prepare_commit_ack().unwrap();
        assert_eq!(first_ack_epoch, 2);
        fixture
            .recipient
            .confirm_commit_ack_enqueued(first_ack_digest, 13)
            .unwrap();
        let first_acceptance =
            accept_commit_ack(&coordinator, &fixture.context, 13, &first_ack).unwrap();
        assert_eq!(first_acceptance.receipt().generation(), 4);
        assert!(matches!(
            accept_commit_ack(&coordinator, &fixture.context, 13, &first_ack),
            Err(NativeDurableSessionJobError::Session(
                SecureCommunicationError::ReplayDetected
            ))
        ));

        let post_first =
            send_application(&coordinator, &fixture.context, 14, b"epoch two").unwrap();
        assert_eq!(
            &*fixture.recipient.receive(post_first.wire()).unwrap(),
            b"epoch two"
        );
        let (second_commit, second_digest, second_base_epoch) =
            fixture.recipient.prepare_commit().unwrap();
        assert_eq!(second_base_epoch, 2);
        fixture
            .recipient
            .confirm_commit_enqueued(second_digest, 15)
            .unwrap();
        let second_acceptance =
            receive_commit_and_prepare_ack(&coordinator, &fixture.context, 15, 15, &second_commit)
                .unwrap();
        assert_eq!(second_acceptance.epoch(), 3);
        assert_eq!(second_acceptance.receipt().generation(), 6);
        fixture
            .recipient
            .acknowledge_commit(second_acceptance.ack())
            .unwrap();
        drop(coordinator);

        let coordinator = recover_native_durable_provider(fixture.database.path()).unwrap();
        assert!(matches!(
            receive_commit_and_prepare_ack(&coordinator, &fixture.context, 16, 16, &second_commit,),
            Err(NativeDurableSessionJobError::Session(
                SecureCommunicationError::ReplayDetected
            ))
        ));
        assert_eq!(coordinator.provider().generation().unwrap(), 6);
        let final_message =
            send_application(&coordinator, &fixture.context, 16, b"epoch three").unwrap();
        assert_eq!(
            &*fixture.recipient.receive(final_message.wire()).unwrap(),
            b"epoch three"
        );
        let verification = coordinator.begin_transaction().unwrap();
        assert_eq!(
            verification
                .provider()
                .load_inbox_exact(&fixture.generation, &second_acceptance.inbound_object_id())
                .unwrap(),
            Some(second_commit)
        );
        assert_eq!(
            verification
                .provider()
                .load_outbox_exact(&fixture.generation, &second_acceptance.ack_object_id())
                .unwrap(),
            Some(second_acceptance.ack().to_vec())
        );
        verification.abort().unwrap();
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    #[test]
    fn native_durable_checkpoint_preserves_exact_failure_semantics() {
        let _serial = TEST_SERIAL.lock().unwrap();
        reset_test_host();
        test_host_handle();
        crate::secure_communication::device_key_host::test_support::host_handle();
        let database = TempDatabase::new("failures");
        let coordinator = initialize_native_durable_provider(database.path()).unwrap();

        script_writes(&[TEST_WRITE_UNAVAILABLE]);
        assert!(matches!(
            coordinator.begin_transaction().unwrap().commit(),
            Err(DurableProviderError::CheckpointStoreUnavailable)
        ));
        assert!(!coordinator.provider().is_frozen());
        assert_eq!(
            coordinator
                .begin_transaction()
                .unwrap()
                .commit()
                .unwrap()
                .generation(),
            1
        );

        script_writes(&[TEST_WRITE_INDETERMINATE]);
        assert!(matches!(
            coordinator.begin_transaction().unwrap().commit(),
            Err(DurableProviderError::CheckpointStoreIndeterminate)
        ));
        assert!(coordinator.provider().is_frozen());
        drop(coordinator);
        let coordinator = recover_native_durable_provider(database.path()).unwrap();
        assert_eq!(coordinator.provider().generation().unwrap(), 1);

        script_writes(&[TEST_WRITE_WRITTEN, TEST_WRITE_THEN_INDETERMINATE]);
        assert!(matches!(
            coordinator.begin_transaction().unwrap().commit(),
            Err(DurableProviderError::CheckpointFinalizationRequired)
        ));
        assert!(coordinator.provider().is_frozen());
        drop(coordinator);

        let recovered = recover_native_durable_provider(database.path()).unwrap();
        assert_eq!(recovered.provider().generation().unwrap(), 2);
        drop(recovered);

        *TEST_READ_OVERRIDE.lock().unwrap() = Some(3);
        assert!(matches!(
            recover_native_durable_provider(database.path()),
            Err(NativeDurableProviderError::Provider(
                DurableProviderError::CheckpointStoreUnavailable
            ))
        ));
    }

    #[test]
    fn abandoned_operation_is_destroyed_without_invoking_the_host() {
        let _serial = TEST_SERIAL.lock().unwrap();
        let host = test_host_handle();
        let storage_key = [0x63; STORAGE_KEY_BYTES];
        let replacement = [0x74; JOURNAL_BYTES];
        *TEST_VALUE.lock().unwrap() = None;
        let operation = create(host, &storage_key, None, &replacement).unwrap();
        let request = operation_request(operation);

        unsafe { destroy_operation(&request) }.unwrap();
        unsafe { destroy_operation(&request) }.unwrap();
        assert_eq!(execute(operation), Err(NativeError::InvalidHandle));
        assert_eq!(*TEST_VALUE.lock().unwrap(), None);
    }

    #[cfg(target_pointer_width = "64")]
    #[test]
    fn abi_v1_layout_is_fixed_for_64_bit_native_hosts() {
        assert_eq!(size_of::<HostRegistrationV1>(), 40);
        assert_eq!(std::mem::offset_of!(HostRegistrationV1, context), 16);
        assert_eq!(std::mem::offset_of!(HostRegistrationV1, read), 24);
        assert_eq!(
            std::mem::offset_of!(HostRegistrationV1, compare_and_write),
            32
        );
        assert_eq!(size_of::<HostRegistrationResultV1>(), 24);
        assert_eq!(
            std::mem::offset_of!(HostRegistrationResultV1, capability_handle),
            16
        );
        assert_eq!(size_of::<WriteOperationCreateRequestV1>(), 80);
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, capability_handle),
            16
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, storage_key),
            24
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, storage_key_len),
            32
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, expected_present),
            40
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, reserved_bytes),
            41
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, expected),
            48
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, expected_len),
            56
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, replacement),
            64
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationCreateRequestV1, replacement_len),
            72
        );
        assert_eq!(size_of::<OperationCreateResultV1>(), 24);
        assert_eq!(
            std::mem::offset_of!(OperationCreateResultV1, operation_handle),
            16
        );
        assert_eq!(size_of::<OperationRequestV1>(), 24);
        assert_eq!(
            std::mem::offset_of!(OperationRequestV1, operation_handle),
            16
        );
        assert_eq!(size_of::<WriteOperationExecuteResultV1>(), 24);
        assert_eq!(
            std::mem::offset_of!(WriteOperationExecuteResultV1, write_status),
            16
        );
        assert_eq!(
            std::mem::offset_of!(WriteOperationExecuteResultV1, reserved_u32),
            20
        );
        assert_eq!(size_of::<ReadOperationCreateRequestV1>(), 40);
        assert_eq!(
            std::mem::offset_of!(ReadOperationCreateRequestV1, storage_key),
            24
        );
        assert_eq!(size_of::<ReadOperationExecuteRequestV1>(), 40);
        assert_eq!(
            std::mem::offset_of!(ReadOperationExecuteRequestV1, output),
            24
        );
        assert_eq!(size_of::<ReadOperationExecuteResultV1>(), 32);
        assert_eq!(
            std::mem::offset_of!(ReadOperationExecuteResultV1, output_len),
            24
        );
    }

    pub(crate) fn test_host_handle() -> u64 {
        *TEST_HOST_HANDLE.get_or_init(|| {
            let request = HostRegistrationV1 {
                struct_size: size_of::<HostRegistrationV1>() as u32,
                abi_version: ABI_VERSION,
                reserved: 0,
                context: 0x4356_5448,
                read: Some(exact_read),
                compare_and_write: Some(exact_store),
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

    fn create(
        host: u64,
        storage_key: &[u8; STORAGE_KEY_BYTES],
        expected: Option<&[u8; JOURNAL_BYTES]>,
        replacement: &[u8; JOURNAL_BYTES],
    ) -> NativeResult<u64> {
        let (expected_present, expected_pointer, expected_len) = match expected {
            Some(value) => (1, value.as_ptr(), value.len()),
            None => (0, std::ptr::null(), 0),
        };
        let request = WriteOperationCreateRequestV1 {
            struct_size: size_of::<WriteOperationCreateRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            capability_handle: host,
            storage_key: storage_key.as_ptr(),
            storage_key_len: storage_key.len(),
            expected_present,
            reserved_bytes: [0; 7],
            expected: expected_pointer,
            expected_len,
            replacement: replacement.as_ptr(),
            replacement_len: replacement.len(),
        };
        let mut result = OperationCreateResultV1 {
            struct_size: size_of::<OperationCreateResultV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            operation_handle: 0,
        };
        unsafe { create_operation(&request, &mut result) }?;
        Ok(result.operation_handle)
    }

    fn execute(operation: u64) -> NativeResult<u32> {
        let request = operation_request(operation);
        let mut result = WriteOperationExecuteResultV1 {
            struct_size: size_of::<WriteOperationExecuteResultV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            write_status: WRITE_STATUS_INVALID,
            reserved_u32: 0,
        };
        unsafe { execute_operation(&request, &mut result) }?;
        Ok(result.write_status)
    }

    fn create_read(host: u64, storage_key: &[u8; STORAGE_KEY_BYTES]) -> NativeResult<u64> {
        let request = ReadOperationCreateRequestV1 {
            struct_size: size_of::<ReadOperationCreateRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            capability_handle: host,
            storage_key: storage_key.as_ptr(),
            storage_key_len: storage_key.len(),
        };
        let mut result = OperationCreateResultV1 {
            struct_size: size_of::<OperationCreateResultV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            operation_handle: 0,
        };
        unsafe { create_read_operation(&request, &mut result) }?;
        Ok(result.operation_handle)
    }

    fn execute_read(operation: u64) -> NativeResult<(u32, Option<[u8; JOURNAL_BYTES]>)> {
        let mut output = [0_u8; JOURNAL_BYTES];
        let request = ReadOperationExecuteRequestV1 {
            struct_size: size_of::<ReadOperationExecuteRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            operation_handle: operation,
            output: output.as_mut_ptr(),
            output_capacity: output.len(),
        };
        let mut result = ReadOperationExecuteResultV1 {
            struct_size: size_of::<ReadOperationExecuteResultV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            read_status: READ_STATUS_INVALID,
            reserved_u32: 0,
            output_len: 0,
        };
        unsafe { execute_read_operation(&request, &mut result) }?;
        let output = (result.read_status == READ_STATUS_FOUND).then_some(output);
        Ok((result.read_status, output))
    }

    fn operation_request(operation_handle: u64) -> OperationRequestV1 {
        OperationRequestV1 {
            struct_size: size_of::<OperationRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            operation_handle,
        }
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    static TEST_DATABASE_SEQUENCE: AtomicU64 = AtomicU64::new(0);

    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) fn reset_test_host() {
        *TEST_VALUE.lock().unwrap() = None;
        TEST_WRITE_SCRIPT.lock().unwrap().clear();
        *TEST_READ_OVERRIDE.lock().unwrap() = None;
        keyed_storage().lock().unwrap().clear();
        KEYED_STORAGE_ENABLED.store(false, AtomicOrdering::Relaxed);
    }

    /// Enables per-key journal state for tests that model multiple native
    /// installations in one process. The production callback remains a
    /// single process-lifetime host and does not expose this mode.
    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) fn enable_keyed_storage() {
        *TEST_VALUE.lock().unwrap() = None;
        keyed_storage().lock().unwrap().clear();
        KEYED_STORAGE_ENABLED.store(true, AtomicOrdering::Relaxed);
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) fn snapshot_keyed_storage() -> HashMap<[u8; STORAGE_KEY_BYTES], [u8; JOURNAL_BYTES]>
    {
        keyed_storage().lock().unwrap().clone()
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) fn restore_keyed_storage(
        snapshot: HashMap<[u8; STORAGE_KEY_BYTES], [u8; JOURNAL_BYTES]>,
    ) {
        *keyed_storage().lock().unwrap() = snapshot;
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    pub(crate) fn script_writes(behaviors: &[i32]) {
        TEST_WRITE_SCRIPT
            .lock()
            .unwrap()
            .extend(behaviors.iter().copied());
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    struct TempDatabase {
        path: PathBuf,
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    impl TempDatabase {
        fn new(label: &str) -> Self {
            let sequence = TEST_DATABASE_SEQUENCE.fetch_add(1, Ordering::Relaxed);
            let name = format!(
                "cvt-native-durable-{label}-{}-{sequence}.sqlite3",
                std::process::id()
            );
            Self {
                path: std::env::temp_dir().join(name),
            }
        }

        fn path(&self) -> &Path {
            &self.path
        }
    }

    #[cfg(feature = "secure-communication-durable-provider")]
    impl Drop for TempDatabase {
        fn drop(&mut self) {
            for path in [
                self.path.clone(),
                PathBuf::from(format!("{}-wal", self.path.display())),
                PathBuf::from(format!("{}-shm", self.path.display())),
            ] {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}
