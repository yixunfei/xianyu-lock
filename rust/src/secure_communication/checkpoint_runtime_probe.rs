//! Runtime verification for a registered native exact-checkpoint host.
//!
//! The probe uses a dedicated, fixed storage namespace. It verifies missing
//! creation, mismatched compare rejection, exact replacement, readback and
//! repeatability without exposing the checkpoint callback to Dart.

use std::mem::size_of;

use crate::error::{NativeError, NativeResult};

use super::checkpoint_host::{
    self, JOURNAL_BYTES, OperationCreateResultV1, OperationRequestV1, READ_STATUS_CORRUPT,
    READ_STATUS_FOUND, READ_STATUS_MISSING, READ_STATUS_UNAVAILABLE, ReadOperationCreateRequestV1,
    ReadOperationExecuteRequestV1, ReadOperationExecuteResultV1, STORAGE_KEY_BYTES,
    WRITE_STATUS_CONFLICT, WRITE_STATUS_INDETERMINATE, WRITE_STATUS_UNAVAILABLE,
    WRITE_STATUS_WRITTEN, WriteOperationCreateRequestV1, WriteOperationExecuteResultV1,
};

const PROBE_STORAGE_KEY: [u8; STORAGE_KEY_BYTES] = [0xc7; STORAGE_KEY_BYTES];
const PROBE_JOURNAL_A: [u8; JOURNAL_BYTES] = [0xa5; JOURNAL_BYTES];
const PROBE_JOURNAL_B: [u8; JOURNAL_BYTES] = [0x5a; JOURNAL_BYTES];

/// Runs the fixed native-only exact-CAS probe for a registered host. This
/// durable-build symbol is deliberately absent from every Dart FFI binding.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_checkpoint_host_probe_exact(
    capability_handle: u64,
) -> i32 {
    crate::ffi_support::catch_result(|| probe_exact_checkpoint_host(capability_handle))
}

pub(crate) fn probe_exact_checkpoint_host(capability_handle: u64) -> NativeResult {
    if capability_handle == 0 {
        return Err(NativeError::InvalidHandle);
    }
    let current = match read_checkpoint(capability_handle)? {
        CheckpointRead::Missing => {
            match write_checkpoint(capability_handle, None, &PROBE_JOURNAL_A)? {
                WRITE_STATUS_WRITTEN | WRITE_STATUS_CONFLICT | WRITE_STATUS_INDETERMINATE => {}
                WRITE_STATUS_UNAVAILABLE => return Err(NativeError::Unavailable),
                _ => return Err(NativeError::InvalidParameter),
            }
            require_known_journal(read_checkpoint(capability_handle)?)?
        }
        value => require_known_journal(value)?,
    };
    let replacement = if current == PROBE_JOURNAL_A {
        PROBE_JOURNAL_B
    } else {
        PROBE_JOURNAL_A
    };

    let mismatch_status = write_checkpoint(capability_handle, Some(&replacement), &replacement)?;
    if mismatch_status != WRITE_STATUS_CONFLICT
        || read_checkpoint(capability_handle)? != CheckpointRead::Found(current)
    {
        return Err(NativeError::Unavailable);
    }

    let write_status = write_checkpoint(capability_handle, Some(&current), &replacement)?;
    if !matches!(
        write_status,
        WRITE_STATUS_WRITTEN | WRITE_STATUS_INDETERMINATE
    ) || read_checkpoint(capability_handle)? != CheckpointRead::Found(replacement)
    {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckpointRead {
    Missing,
    Found([u8; JOURNAL_BYTES]),
}

fn require_known_journal(value: CheckpointRead) -> NativeResult<[u8; JOURNAL_BYTES]> {
    match value {
        CheckpointRead::Found(value) if value == PROBE_JOURNAL_A || value == PROBE_JOURNAL_B => {
            Ok(value)
        }
        CheckpointRead::Found(_) => Err(NativeError::StorageCorrupt),
        CheckpointRead::Missing => Err(NativeError::Unavailable),
    }
}

fn read_checkpoint(capability_handle: u64) -> NativeResult<CheckpointRead> {
    let request = ReadOperationCreateRequestV1 {
        struct_size: size_u32::<ReadOperationCreateRequestV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        capability_handle,
        storage_key: PROBE_STORAGE_KEY.as_ptr(),
        storage_key_len: PROBE_STORAGE_KEY.len(),
    };
    let mut created = OperationCreateResultV1 {
        struct_size: size_u32::<OperationCreateResultV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        operation_handle: 0,
    };
    unsafe { checkpoint_host::create_read_operation(&request, &mut created) }?;

    let mut output = [0_u8; JOURNAL_BYTES];
    let execute = ReadOperationExecuteRequestV1 {
        struct_size: size_u32::<ReadOperationExecuteRequestV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        operation_handle: created.operation_handle,
        output: output.as_mut_ptr(),
        output_capacity: output.len(),
    };
    let mut result = ReadOperationExecuteResultV1 {
        struct_size: size_u32::<ReadOperationExecuteResultV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        read_status: u32::MAX,
        reserved_u32: 0,
        output_len: 0,
    };
    unsafe { checkpoint_host::execute_read_operation(&execute, &mut result) }?;
    match result.read_status {
        READ_STATUS_FOUND if result.output_len == JOURNAL_BYTES => {
            Ok(CheckpointRead::Found(output))
        }
        READ_STATUS_MISSING if result.output_len == 0 => Ok(CheckpointRead::Missing),
        READ_STATUS_CORRUPT => Err(NativeError::StorageCorrupt),
        READ_STATUS_UNAVAILABLE => Err(NativeError::Unavailable),
        _ => Err(NativeError::InvalidParameter),
    }
}

fn write_checkpoint(
    capability_handle: u64,
    expected: Option<&[u8; JOURNAL_BYTES]>,
    replacement: &[u8; JOURNAL_BYTES],
) -> NativeResult<u32> {
    let (expected_present, expected_pointer, expected_len) = match expected {
        Some(value) => (1, value.as_ptr(), value.len()),
        None => (0, std::ptr::null(), 0),
    };
    let request = WriteOperationCreateRequestV1 {
        struct_size: size_u32::<WriteOperationCreateRequestV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        capability_handle,
        storage_key: PROBE_STORAGE_KEY.as_ptr(),
        storage_key_len: PROBE_STORAGE_KEY.len(),
        expected_present,
        reserved_bytes: [0; 7],
        expected: expected_pointer,
        expected_len,
        replacement: replacement.as_ptr(),
        replacement_len: replacement.len(),
    };
    let mut created = OperationCreateResultV1 {
        struct_size: size_u32::<OperationCreateResultV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        operation_handle: 0,
    };
    unsafe { checkpoint_host::create_operation(&request, &mut created) }?;
    let execute = OperationRequestV1 {
        struct_size: size_u32::<OperationRequestV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        operation_handle: created.operation_handle,
    };
    let mut result = WriteOperationExecuteResultV1 {
        struct_size: size_u32::<WriteOperationExecuteResultV1>()?,
        abi_version: checkpoint_host::ABI_VERSION,
        reserved: 0,
        write_status: u32::MAX,
        reserved_u32: 0,
    };
    unsafe { checkpoint_host::execute_operation(&execute, &mut result) }?;
    Ok(result.write_status)
}

fn size_u32<T>() -> NativeResult<u32> {
    u32::try_from(size_of::<T>()).map_err(|_| NativeError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_probe_is_repeatable_and_rejects_unknown_persisted_state() {
        let _guard = checkpoint_host::tests::lock_test_host();
        checkpoint_host::tests::reset_test_host();
        checkpoint_host::tests::enable_keyed_storage();
        let handle = checkpoint_host::tests::test_host_handle();

        probe_exact_checkpoint_host(handle).unwrap();
        probe_exact_checkpoint_host(handle).unwrap();
        assert_eq!(
            write_checkpoint(handle, Some(&PROBE_JOURNAL_A), &[0x11; JOURNAL_BYTES]),
            Ok(WRITE_STATUS_WRITTEN)
        );
        assert_eq!(
            probe_exact_checkpoint_host(handle),
            Err(NativeError::StorageCorrupt)
        );
        checkpoint_host::tests::reset_test_host();
    }
}
