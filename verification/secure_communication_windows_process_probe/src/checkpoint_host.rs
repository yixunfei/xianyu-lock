use std::mem::size_of;

const ABI_VERSION: u32 = 1;
const NATIVE_OK: i32 = 0;
const ANCHOR_BYTES: usize = 136;
const ANCHOR_READ_FOUND: i32 = 0;
const ANCHOR_WRITE_WRITTEN: i32 = 0;

type ReadCallback = unsafe extern "C" fn(
    context: usize,
    storage_key: *const u8,
    storage_key_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32;

type CompareAndWriteCallback = unsafe extern "C" fn(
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
struct HostRegistrationV1 {
    struct_size: u32,
    abi_version: u32,
    reserved: u64,
    context: usize,
    read: Option<ReadCallback>,
    compare_and_write: Option<CompareAndWriteCallback>,
}

#[repr(C)]
struct HostRegistrationResultV1 {
    struct_size: u32,
    abi_version: u32,
    reserved: u64,
    capability_handle: u64,
}

unsafe extern "C" {
    fn cvt_windows_rollback_anchor_context() -> usize;
    fn cvt_windows_rollback_anchor_read(
        context: usize,
        storage_key: *const u8,
        storage_key_len: usize,
        output: *mut u8,
        output_capacity: usize,
        output_len: *mut usize,
    ) -> i32;
    fn cvt_windows_rollback_anchor_compare_and_write(
        context: usize,
        storage_key: *const u8,
        storage_key_len: usize,
        expected_present: u8,
        expected: *const u8,
        expected_len: usize,
        replacement: *const u8,
        replacement_len: usize,
    ) -> i32;
    fn cvt_secure_communication_checkpoint_host_register(
        request: *const HostRegistrationV1,
        result: *mut HostRegistrationResultV1,
    ) -> i32;
    fn cvt_windows_rollback_anchor_configure_process_fault(action: u32, write_ordinal: u32) -> i32;
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProcessFault {
    AfterPending,
    BeforePromote,
    AfterPromote,
    SlotOpen(u32),
    SlotPartialWrite(u32),
    SlotFlush(u32),
    SlotRename(u32),
}

pub fn configure_process_fault(fault: ProcessFault) -> Result<(), String> {
    let (action, write_ordinal) = match fault {
        ProcessFault::AfterPending => (2, 1),
        ProcessFault::BeforePromote => (1, 2),
        ProcessFault::AfterPromote => (2, 2),
        ProcessFault::SlotOpen(occurrence) => (3, occurrence),
        ProcessFault::SlotPartialWrite(occurrence) => (4, occurrence),
        ProcessFault::SlotFlush(occurrence) => (5, occurrence),
        ProcessFault::SlotRename(occurrence) => (6, occurrence),
    };
    let status =
        unsafe { cvt_windows_rollback_anchor_configure_process_fault(action, write_ordinal) };
    if status == 0 {
        Ok(())
    } else {
        Err(format!("process fault configuration failed: {status}"))
    }
}

pub fn write_initial_anchor(
    storage_key: &[u8; 32],
    replacement: &[u8; ANCHOR_BYTES],
) -> Result<(), String> {
    let context = unsafe { cvt_windows_rollback_anchor_context() };
    if context == 0 {
        return Err("Windows rollback-anchor context is unavailable".to_owned());
    }
    let status = unsafe {
        cvt_windows_rollback_anchor_compare_and_write(
            context,
            storage_key.as_ptr(),
            storage_key.len(),
            0,
            std::ptr::null(),
            0,
            replacement.as_ptr(),
            replacement.len(),
        )
    };
    if status == ANCHOR_WRITE_WRITTEN {
        Ok(())
    } else {
        Err(format!("initial anchor write failed: {status}"))
    }
}

pub fn read_anchor(storage_key: &[u8; 32]) -> Result<[u8; ANCHOR_BYTES], String> {
    let context = unsafe { cvt_windows_rollback_anchor_context() };
    if context == 0 {
        return Err("Windows rollback-anchor context is unavailable".to_owned());
    }
    let mut output = [0_u8; ANCHOR_BYTES];
    let mut output_len = 0_usize;
    let status = unsafe {
        cvt_windows_rollback_anchor_read(
            context,
            storage_key.as_ptr(),
            storage_key.len(),
            output.as_mut_ptr(),
            output.len(),
            &mut output_len,
        )
    };
    if status == ANCHOR_READ_FOUND && output_len == output.len() {
        Ok(output)
    } else {
        output.fill(0);
        Err(format!(
            "anchor read failed: status={status}, length={output_len}"
        ))
    }
}

pub fn register_windows_dpapi_host() -> Result<(), String> {
    let context = unsafe { cvt_windows_rollback_anchor_context() };
    if context == 0 {
        return Err("Windows rollback-anchor context is unavailable".to_owned());
    }
    let request = HostRegistrationV1 {
        struct_size: size_of::<HostRegistrationV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        context,
        read: Some(cvt_windows_rollback_anchor_read),
        compare_and_write: Some(cvt_windows_rollback_anchor_compare_and_write),
    };
    let mut result = HostRegistrationResultV1 {
        struct_size: size_of::<HostRegistrationResultV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        capability_handle: 0,
    };
    let status =
        unsafe { cvt_secure_communication_checkpoint_host_register(&request, &mut result) };
    if status != NATIVE_OK || result.capability_handle == 0 {
        return Err(format!(
            "checkpoint host registration failed: status={status}, handle={}",
            result.capability_handle
        ));
    }
    Ok(())
}

const _: () = assert!(size_of::<HostRegistrationV1>() == 40);
const _: () = assert!(size_of::<HostRegistrationResultV1>() == 24);
