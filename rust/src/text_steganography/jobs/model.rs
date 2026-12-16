use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::error::{NativeError, NativeResult};
use crate::protected_secret;

use super::super::authenticated_session::NativeDecodeDelivery;
use super::super::ffi::{NativeSession, TextStegoDecodeOutput, TextStegoEncodeStatsOutput};
use super::super::operation::{OperationCancelled, OperationControl, OperationPhase};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum JobOperationKind {
    Encode = 1,
    Decode = 2,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub(crate) enum JobStatus {
    Queued = 0,
    Running = 1,
    Cancelling = 2,
    Succeeded = 3,
    Failed = 4,
    Cancelled = 5,
    Consumed = 6,
}

pub(crate) enum JobOperation {
    Encode {
        session: Arc<NativeSession>,
        payload_handle: u64,
        bucket_id: u32,
        input: Vec<u8>,
    },
    Decode {
        session: Arc<NativeSession>,
        input: Vec<u8>,
    },
}

impl JobOperation {
    pub(crate) const fn kind(&self) -> JobOperationKind {
        match self {
            Self::Encode { .. } => JobOperationKind::Encode,
            Self::Decode { .. } => JobOperationKind::Decode,
        }
    }
}

impl Drop for JobOperation {
    fn drop(&mut self) {
        if let Self::Encode { payload_handle, .. } = self {
            let handle = std::mem::take(payload_handle);
            if handle != 0 {
                let _ = protected_secret::destroy(handle);
            }
        }
    }
}

pub(crate) enum JobResult {
    Encode {
        wire: Vec<u8>,
        stats: TextStegoEncodeStatsOutput,
    },
    Decode {
        output: TextStegoDecodeOutput,
        delivery: Option<(Arc<NativeSession>, NativeDecodeDelivery)>,
    },
}

impl Drop for JobResult {
    fn drop(&mut self) {
        if let Self::Decode { output, .. } = self {
            let handle = std::mem::take(&mut output.payload_handle);
            if handle != 0 {
                let _ = protected_secret::destroy(handle);
            }
        }
    }
}

struct JobState {
    status: JobStatus,
    cancel_requested: bool,
    cancel_closed: bool,
    error_code: i32,
    result: Option<JobResult>,
}

pub(crate) struct Job {
    kind: JobOperationKind,
    operation: Mutex<Option<JobOperation>>,
    state: Mutex<JobState>,
    cancelled: AtomicBool,
    phase: AtomicU32,
    completed: AtomicU64,
    total: AtomicU64,
}

impl Job {
    pub(crate) fn new(operation: JobOperation) -> Self {
        let kind = operation.kind();
        Self {
            kind,
            operation: Mutex::new(Some(operation)),
            state: Mutex::new(JobState {
                status: JobStatus::Queued,
                cancel_requested: false,
                cancel_closed: false,
                error_code: NativeError::Ok.code(),
                result: None,
            }),
            cancelled: AtomicBool::new(false),
            phase: AtomicU32::new(OperationPhase::Queued as u32),
            completed: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }

    pub(crate) fn begin(&self) -> NativeResult<Option<JobOperation>> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        let operation = self
            .operation
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .take();
        if state.cancel_requested {
            state.status = JobStatus::Cancelled;
            self.phase
                .store(OperationPhase::Complete as u32, Ordering::Release);
            return Ok(None);
        }
        state.status = JobStatus::Running;
        Ok(operation)
    }

    pub(crate) fn finish(&self, result: JobResult) -> NativeResult {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if state.cancel_requested && !state.cancel_closed {
            state.status = JobStatus::Cancelled;
        } else {
            state.result = Some(result);
            state.status = JobStatus::Succeeded;
        }
        self.phase
            .store(OperationPhase::Complete as u32, Ordering::Release);
        Ok(())
    }

    pub(crate) fn fail(&self, error: NativeError) {
        if let Ok(mut state) = self.state.lock() {
            if state.cancel_requested && !state.cancel_closed {
                state.status = JobStatus::Cancelled;
            } else {
                state.status = JobStatus::Failed;
                state.error_code = error.code();
            }
        }
        self.phase
            .store(OperationPhase::Complete as u32, Ordering::Release);
    }

    pub(crate) fn cancel(&self) -> NativeResult<bool> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if state.cancel_closed
            || matches!(
                state.status,
                JobStatus::Succeeded
                    | JobStatus::Failed
                    | JobStatus::Cancelled
                    | JobStatus::Consumed
            )
        {
            return Ok(false);
        }
        state.cancel_requested = true;
        state.status = JobStatus::Cancelling;
        self.cancelled.store(true, Ordering::Release);
        Ok(true)
    }

    pub(crate) fn snapshot(&self) -> NativeResult<JobSnapshot> {
        let state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        let mut snapshot = JobSnapshot {
            kind: self.kind,
            status: state.status,
            phase: self.phase.load(Ordering::Acquire),
            error_code: state.error_code,
            completed: self.completed.load(Ordering::Acquire),
            total: self.total.load(Ordering::Acquire),
            ..JobSnapshot::default()
        };
        match state.result.as_ref() {
            Some(JobResult::Encode { wire, stats }) => {
                snapshot.result_bytes = wire.len() as u64;
                snapshot.bucket = stats.bucket;
                snapshot.required_carriers = stats.required_carriers;
                snapshot.eligible_carriers = stats.eligible_carriers;
            }
            Some(JobResult::Decode { output, .. }) => {
                snapshot.bucket = output.bucket;
                snapshot.required_carriers = output.required_carriers;
                snapshot.payload_protection = output.payload_protection;
            }
            None => {}
        }
        Ok(snapshot)
    }

    pub(crate) fn consume_encode(&self, output: &mut [u8]) -> NativeResult<usize> {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        let Some(JobResult::Encode { wire, .. }) = state.result.as_ref() else {
            return Err(NativeError::InvalidHandle);
        };
        if state.status != JobStatus::Succeeded {
            return Err(NativeError::InvalidHandle);
        }
        if output.len() < wire.len() {
            return Err(NativeError::BufferTooSmall);
        }
        let length = wire.len();
        output[..length].copy_from_slice(wire);
        state.result.take();
        state.status = JobStatus::Consumed;
        Ok(length)
    }

    pub(crate) fn consume_decode(&self, output: *mut TextStegoDecodeOutput) -> NativeResult {
        let mut state = self
            .state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if state.status != JobStatus::Succeeded {
            return Err(NativeError::InvalidHandle);
        }
        let pending = match state.result.as_mut() {
            Some(JobResult::Decode { delivery, .. }) => delivery.take(),
            _ => None,
        };
        let Some((session, delivery)) = pending else {
            return Err(NativeError::InvalidHandle);
        };
        let commit = session
            .commit_decode(delivery)
            .map_err(super::super::ffi::map_authenticated_error);
        if let Err(error) = commit {
            state.result = None;
            state.status = JobStatus::Failed;
            state.error_code = error.code();
            return Err(error);
        }
        let Some(JobResult::Decode {
            output: transferred,
            ..
        }) = state.result.as_mut()
        else {
            return Err(NativeError::InvalidHandle);
        };
        // Commit before transferring the protected handle to the FFI caller.
        // SAFETY: the FFI boundary validates output before entering this method.
        unsafe { output.write(*transferred) };
        transferred.payload_handle = 0;
        state.result.take();
        state.status = JobStatus::Consumed;
        Ok(())
    }
}

impl OperationControl for Job {
    fn checkpoint(
        &self,
        phase: OperationPhase,
        completed: usize,
        total: usize,
    ) -> Result<(), OperationCancelled> {
        self.phase.store(phase as u32, Ordering::Release);
        self.completed.store(completed as u64, Ordering::Release);
        self.total.store(total as u64, Ordering::Release);
        if self.cancelled.load(Ordering::Acquire) {
            Err(OperationCancelled)
        } else {
            Ok(())
        }
    }

    fn begin_commit(&self) -> Result<(), OperationCancelled> {
        let mut state = self.state.lock().map_err(|_| OperationCancelled)?;
        if state.cancel_requested {
            return Err(OperationCancelled);
        }
        state.cancel_closed = true;
        self.phase
            .store(OperationPhase::Committing as u32, Ordering::Release);
        self.completed.store(0, Ordering::Release);
        self.total.store(1, Ordering::Release);
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct JobSnapshot {
    pub(crate) kind: JobOperationKind,
    pub(crate) status: JobStatus,
    pub(crate) phase: u32,
    pub(crate) error_code: i32,
    pub(crate) completed: u64,
    pub(crate) total: u64,
    pub(crate) result_bytes: u64,
    pub(crate) required_carriers: u64,
    pub(crate) eligible_carriers: u64,
    pub(crate) bucket: u32,
    pub(crate) payload_protection: u8,
}

impl Default for JobSnapshot {
    fn default() -> Self {
        Self {
            kind: JobOperationKind::Encode,
            status: JobStatus::Queued,
            phase: OperationPhase::Queued as u32,
            error_code: NativeError::Ok.code(),
            completed: 0,
            total: 0,
            result_bytes: 0,
            required_carriers: 0,
            eligible_carriers: 0,
            bucket: u32::MAX,
            payload_protection: 0,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_job() -> Job {
        Job {
            kind: JobOperationKind::Decode,
            operation: Mutex::new(None),
            state: Mutex::new(JobState {
                status: JobStatus::Queued,
                cancel_requested: false,
                cancel_closed: false,
                error_code: NativeError::Ok.code(),
                result: None,
            }),
            cancelled: AtomicBool::new(false),
            phase: AtomicU32::new(OperationPhase::Queued as u32),
            completed: AtomicU64::new(0),
            total: AtomicU64::new(0),
        }
    }

    #[test]
    fn accepted_cancel_stops_queued_and_running_work() {
        let queued = fixture_job();
        assert!(queued.cancel().unwrap());
        assert!(queued.begin().unwrap().is_none());
        assert_eq!(JobStatus::Cancelled, queued.snapshot().unwrap().status);

        let running = fixture_job();
        running.state.lock().unwrap().status = JobStatus::Running;
        assert!(running.cancel().unwrap());
        assert_eq!(
            Err(OperationCancelled),
            running.checkpoint(OperationPhase::Rank, 4, 10)
        );
    }

    #[test]
    fn commit_is_the_cancel_too_late_linearization_point() {
        let job = fixture_job();
        job.state.lock().unwrap().status = JobStatus::Running;
        job.begin_commit().unwrap();
        assert!(!job.cancel().unwrap());
        job.finish(JobResult::Encode {
            wire: vec![1, 2, 3],
            stats: TextStegoEncodeStatsOutput::default(),
        })
        .unwrap();
        assert_eq!(JobStatus::Succeeded, job.snapshot().unwrap().status);

        let mut output = [0_u8; 3];
        assert_eq!(3, job.consume_encode(&mut output).unwrap());
        assert_eq!([1, 2, 3], output);
        assert_eq!(
            Err(NativeError::InvalidHandle),
            job.consume_encode(&mut output)
        );
    }
}
