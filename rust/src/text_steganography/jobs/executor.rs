use std::panic::{AssertUnwindSafe, catch_unwind};
use std::str;
use std::sync::mpsc::{SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, OnceLock};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;
use crate::secure_memory::SecureRegion;

use super::super::ffi::{
    TextStegoEncodeStatsOutput, map_authenticated_error, parse_batch_with_control,
    requested_bucket, serialize_batch, usize_to_u64,
};
use super::model::{Job, JobOperation, JobResult};

const MAX_JOBS: usize = 4;
const MAX_QUEUED_JOBS: usize = 2;

static JOBS: OnceLock<Mutex<HandleTable<Job>>> = OnceLock::new();
static EXECUTOR: OnceLock<NativeResult<SyncSender<Arc<Job>>>> = OnceLock::new();

fn jobs() -> &'static Mutex<HandleTable<Job>> {
    JOBS.get_or_init(|| Mutex::new(HandleTable::new(MAX_JOBS)))
}

fn executor() -> NativeResult<&'static SyncSender<Arc<Job>>> {
    match EXECUTOR.get_or_init(start_executor) {
        Ok(sender) => Ok(sender),
        Err(error) => Err(*error),
    }
}

fn start_executor() -> NativeResult<SyncSender<Arc<Job>>> {
    let (sender, receiver) = sync_channel::<Arc<Job>>(MAX_QUEUED_JOBS);
    std::thread::Builder::new()
        .name("cvt-text-stego".to_owned())
        .spawn(move || {
            while let Ok(job) = receiver.recv() {
                run_job(&job);
            }
        })
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    Ok(sender)
}

fn run_job(job: &Arc<Job>) {
    let operation = match job.begin() {
        Ok(Some(operation)) => operation,
        Ok(None) => return,
        Err(error) => {
            job.fail(error);
            return;
        }
    };
    let outcome = catch_unwind(AssertUnwindSafe(|| process(operation, job)));
    match outcome {
        Ok(Ok(result)) => {
            if let Err(error) = job.finish(result) {
                job.fail(error);
            }
        }
        Ok(Err(error)) => job.fail(error),
        Err(_) => job.fail(NativeError::InternalPanic),
    }
}

#[cfg(test)]
pub(super) fn run_job_for_test(job: &Arc<Job>) {
    run_job(job);
}

fn process(operation: JobOperation, job: &Job) -> NativeResult<JobResult> {
    match &operation {
        JobOperation::Encode {
            session,
            payload_handle,
            bucket_id,
            input,
        } => {
            let _session_operation = session.begin_operation_with(job)?;
            let batch = parse_batch_with_control(input, job)?;
            let bucket = requested_bucket(*bucket_id)?;
            let encoded = session.with_key(|key| {
                protected_secret::with_credential_bytes(*payload_handle, |payload| {
                    session
                        .encode_with_control(key, &batch.carriers, payload, bucket, job)
                        .map_err(map_authenticated_error)
                })
            })?;
            let wire = serialize_batch(&encoded.carriers)?;
            if wire.len() > batch.encoded_bound {
                return Err(NativeError::CryptoFailure);
            }
            Ok(JobResult::Encode {
                wire,
                stats: TextStegoEncodeStatsOutput {
                    bucket: u32::from(encoded.bucket.wire_id()),
                    reserved: 0,
                    required_carriers: usize_to_u64(encoded.required_carriers)?,
                    eligible_carriers: usize_to_u64(encoded.eligible_carriers)?,
                },
            })
        }
        JobOperation::Decode { session, input } => {
            let _session_operation = session.begin_operation_with(job)?;
            let batch = parse_batch_with_control(input, job)?;
            let decoded = session.with_key(|key| {
                session
                    .decode_pending_with_control(key, &batch.carriers, job)
                    .map_err(map_authenticated_error)
            })?;
            session
                .preflight_decode_delivery(&decoded)
                .map_err(map_authenticated_error)?;
            let decoded_result = super::super::ffi::NativeSession::decode_result(&decoded);
            let bucket = decoded_result.bucket;
            let required_carriers = decoded_result.required_carriers;
            let payload = decoded_result.payload();
            str::from_utf8(payload).map_err(|_| NativeError::AuthenticationFailed)?;
            let mut region = SecureRegion::allocate(payload.len().max(1))?;
            region.with_initialized_mut(payload.len(), |destination| {
                destination.copy_from_slice(payload);
                Ok(())
            })?;
            let (payload_handle, protection) = protected_secret::insert_credential_region(region)?;
            Ok(JobResult::Decode {
                output: super::super::ffi::TextStegoDecodeOutput {
                    payload_handle,
                    required_carriers: usize_to_u64(required_carriers)?,
                    bucket: u32::from(bucket.wire_id()),
                    payload_protection: protection.code(),
                    reserved: [0; 3],
                },
                delivery: Some((Arc::clone(session), decoded)),
            })
        }
    }
}

pub(crate) fn submit(operation: JobOperation) -> NativeResult<u64> {
    let sender = executor()?;
    let job = Arc::new(Job::new(operation));
    let handle = jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::clone(&job))?;
    match sender.try_send(job) {
        Ok(()) => Ok(handle),
        Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
            let _ = jobs()
                .lock()
                .map_err(|_| NativeError::ThreadPoolFailure)?
                .destroy(handle);
            Err(NativeError::ThreadPoolFailure)
        }
    }
}

pub(crate) fn get(handle: u64) -> NativeResult<Arc<Job>> {
    jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    let job = {
        let mut table = jobs().lock().map_err(|_| NativeError::ThreadPoolFailure)?;
        match table.get(handle) {
            Ok(job) => job,
            Err(NativeError::InvalidHandle) => return table.destroy(handle),
            Err(error) => return Err(error),
        }
    };
    let _ = job.cancel()?;
    jobs()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}
