use std::ptr::null_mut;
use std::time::{Duration, Instant};

use crate as ffi;
use sha2::Digest;

use super::*;

const JOB_TIMEOUT: Duration = Duration::from_secs(10);
const POLL_INTERVAL: Duration = Duration::from_millis(2);

pub(super) fn start_job(spec: StartSpec<'_>) -> u64 {
    // The test host selector must remain unchanged until the worker reaches a
    // terminal state. Every caller waits before preparing the next job.
    device_key_test_support::select_storage_scope(spec.storage_scope);
    let path = spec
        .database_path
        .to_str()
        .expect("temporary database path must be UTF-8")
        .as_bytes();
    let input = spec.input.unwrap_or_default();
    let request = DurableJobStartRequestV1 {
        struct_size: size_of::<DurableJobStartRequestV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        operation: spec.operation,
        role: spec.role,
        reserved_bytes: [0; 3],
        local_identity_handle: spec.local_identity_handle,
        admission_handle: spec.admission_handle,
        database_path: path.as_ptr(),
        database_path_len: path.len(),
        conversation_generation: spec.generation.as_ptr(),
        current_slot: spec.current_slot,
        update_slot: spec.update_slot,
        initial_epoch: spec.initial_epoch,
        input: if input.is_empty() {
            null()
        } else {
            input.as_ptr()
        },
        input_len: input.len(),
        plaintext_handle: spec.plaintext_handle,
        command_id: spec.command_id,
    };
    let mut result = DurableJobStartResultV1 {
        struct_size: size_of::<DurableJobStartResultV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        job_handle: 0,
    };
    assert_eq!(
        // Synthetic hosts must not bypass the exported product capability gate.
        unsafe { super::super::ffi::start(&request, &mut result) },
        Ok(())
    );
    assert_ne!(result.job_handle, 0);
    result.job_handle
}

pub(super) fn wait_for_terminal(handle: u64) -> DurableJobPollResultV1 {
    let deadline = Instant::now() + JOB_TIMEOUT;
    loop {
        let result = poll_job(handle);
        if matches!(
            result.status,
            STATUS_SUCCEEDED | STATUS_FAILED | STATUS_CANCELLED | STATUS_RESULT_TAKEN
        ) {
            return result;
        }
        assert!(Instant::now() < deadline, "durable job timed out");
        std::thread::sleep(POLL_INTERVAL);
    }
}

pub(super) fn poll_job(handle: u64) -> DurableJobPollResultV1 {
    let request = job_request(handle);
    let mut result = DurableJobPollResultV1 {
        struct_size: size_of::<DurableJobPollResultV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        operation: 0,
        status: 0,
        phase: 0,
        error_code: 0,
        result_flags: 0,
        commit_outcome: COMMIT_NOT_APPLICABLE,
        result_bytes: 0,
    };
    assert_eq!(
        unsafe { ffi::cvt_secure_communication_durable_job_poll(&request, &mut result) },
        NativeError::Ok.code()
    );
    result
}

pub(super) fn take_job(handle: u64, capacity: usize) -> TakenJob {
    let (origin_code, origin) = read_origin(handle);
    let mut output = vec![0_u8; capacity];
    let mut output_length = usize::MAX;
    let request = DurableJobTakeResultRequestV1 {
        struct_size: size_of::<DurableJobTakeResultRequestV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        job_handle: handle,
        output: if capacity == 0 {
            null_mut()
        } else {
            output.as_mut_ptr()
        },
        output_capacity: capacity,
        output_length: &mut output_length,
    };
    let mut result = empty_take_result();
    let code =
        unsafe { ffi::cvt_secure_communication_durable_job_take_result(&request, &mut result) };
    if code == NativeError::Ok.code() {
        assert_eq!(origin_code, 0);
        output.truncate(output_length);
        if let Some(origin) = origin {
            let facts = crate::secure_communication::send_origin::verify(&origin).unwrap();
            assert_eq!(facts.wire_length as usize, output.len());
            assert_eq!(
                facts.object,
                <[u8; 32]>::from(sha2::Sha256::digest(&output))
            );
        }
    }
    TakenJob {
        code,
        origin,
        output,
        output_length,
        result,
    }
}

pub(super) fn take_success(handle: u64, capacity: usize) -> TakenJob {
    let taken = take_job(handle, capacity);
    assert_eq!(taken.code, NativeError::Ok.code());
    taken
}

pub(super) fn read_origin(handle: u64) -> (i32, Option<[u8; 160]>) {
    let mut output = [0; 160];
    let mut length = usize::MAX;
    let code = unsafe {
        super::super::send_origin_ffi::cvt_secure_communication_durable_job_send_origin(
            handle,
            output.as_mut_ptr(),
            output.len(),
            &mut length,
        )
    };
    if code != 0 {
        assert_eq!(length, 0);
        return (code, None);
    }
    assert!(matches!(length, 0 | 160));
    (code, (length == 160).then_some(output))
}

pub(super) fn destroy_successful_job(handle: u64) {
    assert_eq!(destroy_job(handle), NativeError::Ok.code());
}

fn empty_take_result() -> DurableJobTakeResultV1 {
    DurableJobTakeResultV1 {
        struct_size: size_of::<DurableJobTakeResultV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        operation: 0,
        result_flags: 0,
        receipt: [0; 48],
        primary_object_id: [0; 32],
        secondary_object_id: [0; 32],
        protocol_digest: [0; 32],
        key_package_ref: [0; 32],
        epoch: 0,
        protected_message_handle: 0,
        protected_message_length: 0,
        protected_message_protection: 0,
        session_phase: 0,
        reserved_bytes: [0; 6],
    }
}

pub(super) fn cancel_job(handle: u64) -> u32 {
    let request = job_request(handle);
    let mut result = DurableJobCancelResultV1 {
        struct_size: size_of::<DurableJobCancelResultV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        disposition: 0,
        reserved_u32: 0,
    };
    assert_eq!(
        unsafe { ffi::cvt_secure_communication_durable_job_cancel(&request, &mut result) },
        NativeError::Ok.code()
    );
    result.disposition
}

pub(super) fn destroy_job(handle: u64) -> i32 {
    let request = job_request(handle);
    unsafe { ffi::cvt_secure_communication_durable_job_destroy(&request) }
}

fn job_request(handle: u64) -> DurableJobRequestV1 {
    DurableJobRequestV1 {
        struct_size: size_of::<DurableJobRequestV1>() as u32,
        abi_version: DURABLE_JOB_ABI_VERSION,
        reserved: 0,
        job_handle: handle,
    }
}
