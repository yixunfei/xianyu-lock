use crate::error::{NativeError, NativeResult};
use crate::protected_secret;

use super::super::ffi::{
    MAX_ENCODED_BATCH_WIRE_BYTES, TextStegoDecodeOutput, get_session, input_slice, requested_bucket,
};
use super::executor;
use super::model::{JobOperation, JobSnapshot};

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextStegoJobPollOutput {
    pub operation: u32,
    pub status: u32,
    pub phase: u32,
    pub error_code: i32,
    pub completed: u64,
    pub total: u64,
    pub result_bytes: u64,
    pub required_carriers: u64,
    pub eligible_carriers: u64,
    pub bucket: u32,
    pub payload_protection: u8,
    pub reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_encode_job_start(
    session_handle: u64,
    payload_handle: u64,
    bucket_id: u32,
    input: *const u8,
    input_len: usize,
    output_job_handle: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        start_encode(
            session_handle,
            payload_handle,
            bucket_id,
            input,
            input_len,
            output_job_handle,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_decode_job_start(
    session_handle: u64,
    input: *const u8,
    input_len: usize,
    output_job_handle: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        start_decode(session_handle, input, input_len, output_job_handle)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_job_poll(
    job_handle: u64,
    output: *mut TextStegoJobPollOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| poll(job_handle, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_job_cancel(job_handle: u64, output_accepted: *mut u8) -> i32 {
    crate::ffi_support::catch_result(|| cancel(job_handle, output_accepted))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_encode_job_consume(
    job_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        consume_encode(job_handle, output, output_capacity, output_len)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_decode_job_consume(
    job_handle: u64,
    output: *mut TextStegoDecodeOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| consume_decode(job_handle, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_job_destroy(job_handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| executor::destroy(job_handle))
}

fn start_encode(
    session_handle: u64,
    payload_handle: u64,
    bucket_id: u32,
    input: *const u8,
    input_len: usize,
    output_job_handle: *mut u64,
) -> NativeResult {
    if output_job_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    requested_bucket(bucket_id)?;
    let session = get_session(session_handle)?;
    let input = input_slice(input, input_len)?.to_vec();
    let mut owned_payload = 0_u64;
    let mut _protection = 0_u8;
    protected_secret::duplicate(payload_handle, &mut owned_payload, &mut _protection)?;
    let operation = JobOperation::Encode {
        session,
        payload_handle: owned_payload,
        bucket_id,
        input,
    };
    let handle = executor::submit(operation)?;
    // SAFETY: output_job_handle was validated and references one writable u64.
    unsafe { output_job_handle.write(handle) };
    Ok(())
}

fn start_decode(
    session_handle: u64,
    input: *const u8,
    input_len: usize,
    output_job_handle: *mut u64,
) -> NativeResult {
    if output_job_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    let session = get_session(session_handle)?;
    let input = input_slice(input, input_len)?.to_vec();
    let handle = executor::submit(JobOperation::Decode { session, input })?;
    // SAFETY: output_job_handle was validated and references one writable u64.
    unsafe { output_job_handle.write(handle) };
    Ok(())
}

fn poll(job_handle: u64, output: *mut TextStegoJobPollOutput) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let snapshot = executor::get(job_handle)?.snapshot()?;
    let value = poll_output(snapshot);
    // SAFETY: output was validated and references one writable result structure.
    unsafe { output.write(value) };
    Ok(())
}

fn poll_output(snapshot: JobSnapshot) -> TextStegoJobPollOutput {
    TextStegoJobPollOutput {
        operation: snapshot.kind as u32,
        status: snapshot.status as u32,
        phase: snapshot.phase,
        error_code: snapshot.error_code,
        completed: snapshot.completed,
        total: snapshot.total,
        result_bytes: snapshot.result_bytes,
        required_carriers: snapshot.required_carriers,
        eligible_carriers: snapshot.eligible_carriers,
        bucket: snapshot.bucket,
        payload_protection: snapshot.payload_protection,
        reserved: [0; 3],
    }
}

fn cancel(job_handle: u64, output_accepted: *mut u8) -> NativeResult {
    if output_accepted.is_null() {
        return Err(NativeError::NullPointer);
    }
    let accepted = executor::get(job_handle)?.cancel()?;
    // SAFETY: output_accepted was validated and references one writable byte.
    unsafe { output_accepted.write(u8::from(accepted)) };
    Ok(())
}

fn consume_encode(
    job_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> NativeResult {
    if output.is_null() || output_len.is_null() {
        return Err(NativeError::NullPointer);
    }
    if output_capacity == 0 || output_capacity > MAX_ENCODED_BATCH_WIRE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller supplies a writable buffer of output_capacity bytes.
    let output = unsafe { std::slice::from_raw_parts_mut(output, output_capacity) };
    let length = executor::get(job_handle)?.consume_encode(output)?;
    // SAFETY: output_len was validated and references one writable usize.
    unsafe { output_len.write(length) };
    Ok(())
}

fn consume_decode(job_handle: u64, output: *mut TextStegoDecodeOutput) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    executor::get(job_handle)?.consume_decode(output)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use super::super::super::authenticated_session::{
        AuthenticatedSession, AuthenticatedSessionError,
    };
    use super::super::super::ffi::{NativeSession, serialize_batch};
    use super::super::super::frame::BucketId;
    use super::super::super::operation::NoopOperationControl;
    use super::super::super::resource::Resource;
    use super::super::executor;
    use super::super::model::{Job, JobOperation, JobStatus};
    use super::*;

    const KEY: [u8; 32] = [0x42; 32];

    #[test]
    fn async_decode_commits_only_when_result_is_consumed() {
        let input = serialize_batch(
            &AuthenticatedSession::new(Resource::bundled().unwrap())
                .encode(&KEY, &carriers(), b"async delivery")
                .unwrap()
                .carriers,
        )
        .unwrap();
        let session = Arc::new(fixture_session());
        let discarded = submit_decode(&session, &input);
        await_status(discarded, JobStatus::Succeeded);
        executor::destroy(discarded).unwrap();

        let consumed = submit_decode(&session, &input);
        await_status(consumed, JobStatus::Succeeded);
        let mut output = TextStegoDecodeOutput::default();
        executor::get(consumed)
            .unwrap()
            .consume_decode(&mut output)
            .unwrap();
        let synchronous_replay = super::super::super::ffi::parse_batch(&input).unwrap();
        assert_eq!(
            Err(AuthenticatedSessionError::AuthenticationFailed),
            session.codec.decode_any(&KEY, &synchronous_replay.carriers)
        );
        let mut payload =
            vec![0; protected_secret::credential_utf8_len(output.payload_handle).unwrap()];
        protected_secret::write_credential_utf8(output.payload_handle, &mut payload).unwrap();
        assert_eq!(b"async delivery", payload.as_slice());
        protected_secret::destroy(output.payload_handle).unwrap();
        assert_eq!(
            Err(NativeError::InvalidHandle),
            executor::get(consumed).unwrap().consume_decode(&mut output)
        );
        executor::destroy(consumed).unwrap();

        let replay = submit_decode(&session, &input);
        await_status(replay, JobStatus::Failed);
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            executor::get(replay)
                .unwrap()
                .snapshot()
                .unwrap()
                .error_code
        );
        executor::destroy(replay).unwrap();
    }

    #[test]
    fn pending_results_release_the_session_and_commit_only_once() {
        let input = serialize_batch(
            &AuthenticatedSession::new(Resource::bundled().unwrap())
                .encode_in_bucket(&KEY, &carriers(), b"pending", BucketId::Small)
                .unwrap()
                .carriers,
        )
        .unwrap();
        let session = Arc::new(fixture_session());
        let pending_a = submit_decode(&session, &input);
        await_status(pending_a, JobStatus::Succeeded);
        let pending_b = submit_decode(&session, &input);
        await_status(pending_b, JobStatus::Succeeded);

        let mut output_a = TextStegoDecodeOutput::default();
        executor::get(pending_a)
            .unwrap()
            .consume_decode(&mut output_a)
            .unwrap();
        protected_secret::destroy(output_a.payload_handle).unwrap();
        assert_eq!(
            Err(NativeError::AuthenticationFailed),
            executor::get(pending_b)
                .unwrap()
                .consume_decode(&mut TextStegoDecodeOutput::default())
        );
        let failed = executor::get(pending_b).unwrap().snapshot().unwrap();
        assert_eq!(JobStatus::Failed, failed.status);
        assert_eq!(NativeError::AuthenticationFailed.code(), failed.error_code);
        executor::destroy(pending_a).unwrap();
        executor::destroy(pending_b).unwrap();
    }

    #[test]
    fn failed_protected_output_allocation_allows_a_decode_retry() {
        let input = serialize_batch(
            &AuthenticatedSession::new(Resource::bundled().unwrap())
                .encode_in_bucket(&KEY, &carriers(), b"retry", BucketId::Small)
                .unwrap()
                .carriers,
        )
        .unwrap();
        let session = Arc::new(fixture_session());
        protected_secret::fail_next_insert();
        let failed = Arc::new(Job::new(decode_operation(&session, &input)));
        executor::run_job_for_test(&failed);
        let snapshot = failed.snapshot().unwrap();
        assert_eq!(JobStatus::Failed, snapshot.status);
        assert_eq!(NativeError::InvalidLength.code(), snapshot.error_code);

        let retry = submit_decode(&session, &input);
        await_status(retry, JobStatus::Succeeded);
        let mut output = TextStegoDecodeOutput::default();
        executor::get(retry)
            .unwrap()
            .consume_decode(&mut output)
            .unwrap();
        protected_secret::destroy(output.payload_handle).unwrap();
        executor::destroy(retry).unwrap();
    }

    #[test]
    fn cvc1_pending_decode_preserves_retry_and_atomic_replay_ownership() {
        let session = Arc::new(NativeSession::new_cvc1_fixture(KEY));
        let encoded = session
            .with_key(|key| {
                session
                    .encode_with_control(
                        key,
                        &cvc1_carriers(2000),
                        b"queued cvc1",
                        Some(BucketId::Large),
                        &NoopOperationControl,
                    )
                    .map_err(super::super::super::ffi::map_authenticated_error)
            })
            .unwrap();
        assert_eq!(BucketId::Large, encoded.bucket);
        assert_eq!(768, encoded.required_carriers);
        let input = serialize_batch(&encoded.carriers).unwrap();
        let discarded = submit_decode(&session, &input);
        await_status(discarded, JobStatus::Succeeded);
        executor::destroy(discarded).unwrap();

        protected_secret::fail_next_insert();
        let failed = Arc::new(Job::new(decode_operation(&session, &input)));
        executor::run_job_for_test(&failed);
        assert_eq!(JobStatus::Failed, failed.snapshot().unwrap().status);

        let consumed = submit_decode(&session, &input);
        await_status(consumed, JobStatus::Succeeded);
        let mut output = TextStegoDecodeOutput::default();
        executor::get(consumed)
            .unwrap()
            .consume_decode(&mut output)
            .unwrap();
        assert_eq!(u32::from(BucketId::Large.wire_id()), output.bucket);
        assert_eq!(768, output.required_carriers);
        let mut payload =
            vec![0; protected_secret::credential_utf8_len(output.payload_handle).unwrap()];
        protected_secret::write_credential_utf8(output.payload_handle, &mut payload).unwrap();
        assert_eq!(b"queued cvc1", payload.as_slice());
        protected_secret::destroy(output.payload_handle).unwrap();
        assert_eq!(
            Err(NativeError::InvalidHandle),
            executor::get(consumed).unwrap().consume_decode(&mut output)
        );
        executor::destroy(consumed).unwrap();

        let replay = submit_decode(&session, &input);
        await_status(replay, JobStatus::Failed);
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            executor::get(replay)
                .unwrap()
                .snapshot()
                .unwrap()
                .error_code
        );
        executor::destroy(replay).unwrap();
    }

    #[test]
    fn cvc1_cancellation_reaches_a_job_waiting_for_the_session() {
        let session = Arc::new(NativeSession::new_cvc1_fixture(KEY));
        let _operation = session.begin_operation().unwrap();
        let handle = submit_decode(&session, &serialize_batch(&cvc1_carriers(1000)).unwrap());
        let job = executor::get(handle).unwrap();
        while job.snapshot().unwrap().status != JobStatus::Running {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(job.cancel().unwrap());
        await_status(handle, JobStatus::Cancelled);
        executor::destroy(handle).unwrap();
    }

    fn cvc1_carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("　这是用于容量验证的中文段落第{index}行。"))
            .collect()
    }

    #[test]
    fn cancellation_reaches_a_job_waiting_for_the_session() {
        let session = Arc::new(fixture_session());
        let _operation = session.begin_operation().unwrap();
        let handle = submit_decode(&session, &serialize_batch(&carriers()).unwrap());
        let job = executor::get(handle).unwrap();
        while job.snapshot().unwrap().status != JobStatus::Running {
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(job.cancel().unwrap());
        await_status(handle, JobStatus::Cancelled);
        executor::destroy(handle).unwrap();
    }

    fn fixture_session() -> NativeSession {
        NativeSession::new_fixture(AuthenticatedSession::new(Resource::bundled().unwrap()), KEY)
    }

    fn carriers() -> Vec<String> {
        (0..BucketId::Small.required_carriers())
            .map(|index| format!("API、SDK：第{index}批接口已经完成验证"))
            .collect()
    }

    fn decode_operation(session: &Arc<NativeSession>, input: &[u8]) -> JobOperation {
        JobOperation::Decode {
            session: Arc::clone(session),
            input: input.to_vec(),
        }
    }

    fn submit_decode(session: &Arc<NativeSession>, input: &[u8]) -> u64 {
        executor::submit(decode_operation(session, input)).unwrap()
    }

    fn await_status(handle: u64, expected: JobStatus) {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let snapshot = executor::get(handle).unwrap().snapshot().unwrap();
            if snapshot.status == expected {
                return;
            }
            assert_ne!(
                JobStatus::Failed,
                snapshot.status,
                "unexpected job failure: error_code={}",
                snapshot.error_code
            );
            assert!(
                Instant::now() < deadline,
                "job did not reach {expected:?}: {snapshot:?}"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
    }
}
