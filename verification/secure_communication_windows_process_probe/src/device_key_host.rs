use std::mem::size_of;

const ABI_VERSION: u32 = 1;
const NATIVE_OK: i32 = 0;

type LoadOrCreateCallback = unsafe extern "C" fn(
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
struct HostRegistrationV1 {
    struct_size: u32,
    abi_version: u32,
    reserved: u64,
    context: usize,
    load_or_create: Option<LoadOrCreateCallback>,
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
    fn cvt_windows_device_key_load_or_create(
        context: usize,
        key_id: *const u8,
        key_id_len: usize,
        purpose: u32,
        output: *mut u8,
        output_capacity: usize,
        output_len: *mut usize,
        protection: *mut u32,
    ) -> i32;
    fn cvt_secure_communication_device_key_host_register(
        request: *const HostRegistrationV1,
        result: *mut HostRegistrationResultV1,
    ) -> i32;
}

pub fn register_windows_device_key_host() -> Result<(), String> {
    let context = unsafe { cvt_windows_rollback_anchor_context() };
    if context == 0 {
        return Err("Windows device-key context is unavailable".to_owned());
    }
    let request = HostRegistrationV1 {
        struct_size: size_of::<HostRegistrationV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        context,
        load_or_create: Some(cvt_windows_device_key_load_or_create),
    };
    let mut result = HostRegistrationResultV1 {
        struct_size: size_of::<HostRegistrationResultV1>() as u32,
        abi_version: ABI_VERSION,
        reserved: 0,
        capability_handle: 0,
    };
    let status =
        unsafe { cvt_secure_communication_device_key_host_register(&request, &mut result) };
    if status != NATIVE_OK || result.capability_handle == 0 {
        return Err(format!(
            "device-key host registration failed: status={status}, handle={}",
            result.capability_handle
        ));
    }
    Ok(())
}

const _: () = assert!(size_of::<HostRegistrationV1>() == 32);
const _: () = assert!(size_of::<HostRegistrationResultV1>() == 24);
