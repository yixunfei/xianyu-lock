//! Read-only, bounded restart catalog ABI. No secret or write API is exposed.
use crate::error::{NativeError, NativeResult};
use std::mem::size_of;

pub const ABI_VERSION: u32 = 1;

#[repr(C)]
pub struct WorkflowReadRequestV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_handle: u64,
    pub expected_generation: u64,
    pub index: u32,
    pub reserved_tail: u32,
}

#[repr(C)]
pub struct WorkflowReadResultV1 {
    pub struct_size: u32,
    pub abi_version: u32,
    pub reserved: u64,
    pub identity_generation: u64,
    pub conversation_generation: [u8; 16],
    pub admission_id: [u8; 16],
    pub command_id: [u8; 16],
    pub operation: u32,
    pub role: u8,
    pub completed: u8,
    pub found: u8,
    pub aborted: u8,
    pub database_path_length: u32,
    pub database_path: [u8; 4096],
}

impl WorkflowReadResultV1 {
    fn reset(&mut self) {
        self.identity_generation = 0;
        self.conversation_generation = [0; 16];
        self.admission_id = [0; 16];
        self.command_id = [0; 16];
        self.operation = 0;
        self.role = 0;
        self.completed = 0;
        self.found = 0;
        self.aborted = 0;
        self.database_path_length = 0;
        self.database_path.fill(0);
    }
}

pub(crate) unsafe fn read(
    request: *const WorkflowReadRequestV1,
    result: *mut WorkflowReadResultV1,
) -> NativeResult {
    if result.is_null() || request.is_null() {
        return Err(NativeError::NullPointer);
    }
    let result = unsafe { &mut *result };
    validate::<WorkflowReadResultV1>(result.struct_size, result.abi_version, result.reserved)?;
    result.reset();
    let request = unsafe { &*request };
    validate::<WorkflowReadRequestV1>(request.struct_size, request.abi_version, request.reserved)?;
    if request.reserved_tail != 0 || request.index > 32 {
        return Err(NativeError::InvalidParameter);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        let (generation, entry) = super::durable_identity_ffi::read_workflow(
            request.identity_handle,
            request.index as usize,
            request.expected_generation,
        )?;
        result.identity_generation = generation;
        if let Some(entry) = entry {
            result.conversation_generation = entry.conversation_generation;
            result.admission_id = entry.admission_id;
            result.command_id = entry.command_id;
            result.operation = entry.operation;
            result.role = entry.role;
            result.completed = u8::from(entry.completed);
            result.aborted = u8::from(entry.aborted);
            result.found = 1;
            result.database_path_length = entry.database_path.len() as u32;
            result.database_path[..entry.database_path.len()]
                .copy_from_slice(entry.database_path.as_bytes());
        }
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

fn validate<T>(size: u32, version: u32, reserved: u64) -> NativeResult {
    if size as usize != size_of::<T>() {
        return Err(NativeError::InvalidLength);
    }
    if version != ABI_VERSION || reserved != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

/// Returns one entry at a stable identity generation, or `found=0` at the end.
/// # Safety
/// Both pointers must be initialized, aligned, non-overlapping ABI structures;
/// the result must remain exclusively writable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_durable_workflow_read(
    request: *const WorkflowReadRequestV1,
    result: *mut WorkflowReadResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        if result.is_null() {
            return Err(NativeError::NullPointer);
        }
        validate::<WorkflowReadResultV1>(
            (*result).struct_size,
            (*result).abi_version,
            (*result).reserved,
        )?;
        (*result).reset();
        super::runtime_capabilities::authorize(super::runtime_contract::LOCAL_STORAGE)?;
        read(request, result)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_bounded_layout() {
        assert_eq!(size_of::<WorkflowReadRequestV1>(), 40);
        assert_eq!(size_of::<WorkflowReadResultV1>(), 4184);
    }

    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    #[test]
    fn unavailable_build_clears_the_catalog_result() {
        let request = WorkflowReadRequestV1 {
            struct_size: size_of::<WorkflowReadRequestV1>() as u32,
            abi_version: ABI_VERSION,
            reserved: 0,
            identity_handle: 1,
            expected_generation: 0,
            index: 0,
            reserved_tail: 0,
        };
        let mut result: WorkflowReadResultV1 = unsafe { std::mem::zeroed() };
        result.struct_size = size_of::<WorkflowReadResultV1>() as u32;
        result.abi_version = ABI_VERSION;
        result.found = 1;
        result.database_path.fill(1);
        assert_eq!(
            unsafe { read(&request, &mut result) },
            Err(NativeError::Unavailable)
        );
        assert_eq!(result.found, 0);
        assert_eq!(result.database_path, [0; 4096]);
    }
}
