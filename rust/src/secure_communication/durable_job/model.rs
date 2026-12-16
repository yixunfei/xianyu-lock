use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, MutexGuard};

use crate::error::{NativeError, NativeResult};
use crate::protected_secret;
use crate::secure_memory::MemoryProtection;

use super::abi::{
    CANCEL_ACCEPTED, CANCEL_ALREADY_REQUESTED, CANCEL_TERMINAL, CANCEL_TOO_LATE, COMMIT_COMMITTED,
    COMMIT_NOT_APPLICABLE, COMMIT_NOT_COMMITTED, COMMIT_RECOVERY_REQUIRED, OperationKind,
    PHASE_COMMITTING, PHASE_COMPLETE, PHASE_PREFLIGHT, PHASE_QUEUED, RESULT_HAS_PROTECTED_MESSAGE,
    RESULT_HAS_WIRE, STATUS_CANCELLED, STATUS_COMMITTING, STATUS_FAILED, STATUS_QUEUED,
    STATUS_RESULT_TAKEN, STATUS_RUNNING, STATUS_SUCCEEDED,
};
use crate::secure_communication::durable_identity_ffi::{
    NativeDurableAdmissionLease, NativeDurableIdentityLease,
};
use crate::secure_communication::openmls_provider::SessionRole;

pub(crate) enum OperationPayload {
    None,
    Wire(Vec<u8>),
    Bootstrap,
    ProtectedSend { plaintext: OwnedProtectedInput },
}

pub(crate) struct OwnedProtectedInput {
    handle: u64,
}

impl OwnedProtectedInput {
    pub(crate) fn new(handle: u64) -> NativeResult<Self> {
        if handle == 0 {
            return Err(NativeError::InvalidHandle);
        }
        Ok(Self { handle })
    }

    pub(crate) fn handle(&self) -> u64 {
        self.handle
    }
}

impl Drop for OwnedProtectedInput {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = protected_secret::destroy(self.handle);
        }
    }
}

pub(crate) struct JobOperation {
    pub(crate) runtime_lease:
        Option<crate::secure_communication::runtime_capabilities::RuntimeLease>,
    pub(crate) command_id: [u8; 16],
    pub(crate) kind: OperationKind,
    pub(crate) database_path: PathBuf,
    pub(crate) identity_lease: NativeDurableIdentityLease,
    pub(crate) admission_lease: Option<NativeDurableAdmissionLease>,
    pub(crate) conversation_generation: [u8; 16],
    pub(crate) role: SessionRole,
    pub(crate) current_slot: u64,
    pub(crate) update_slot: u64,
    pub(crate) initial_epoch: u64,
    pub(crate) payload: OperationPayload,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JobResultMetadata {
    pub(crate) flags: u32,
    pub(crate) receipt: [u8; 48],
    pub(crate) primary_object_id: [u8; 32],
    pub(crate) secondary_object_id: [u8; 32],
    pub(crate) protocol_digest: [u8; 32],
    pub(crate) key_package_ref: [u8; 32],
    pub(crate) epoch: u64,
    pub(crate) session_phase: u8,
}

impl Default for JobResultMetadata {
    fn default() -> Self {
        Self {
            flags: 0,
            receipt: [0; 48],
            primary_object_id: [0; 32],
            secondary_object_id: [0; 32],
            protocol_digest: [0; 32],
            key_package_ref: [0; 32],
            epoch: 0,
            session_phase: 0,
        }
    }
}

pub(crate) struct OwnedProtectedMessage {
    handle: u64,
    length: u64,
    protection: MemoryProtection,
}

impl OwnedProtectedMessage {
    pub(crate) fn new(
        handle: u64,
        length: usize,
        protection: MemoryProtection,
    ) -> NativeResult<Self> {
        if handle == 0 || length == 0 {
            return Err(NativeError::InvalidHandle);
        }
        if protection != MemoryProtection::Locked {
            let _ = protected_secret::destroy(handle);
            return Err(NativeError::Unavailable);
        }
        Ok(Self {
            handle,
            length: u64::try_from(length).map_err(|_| NativeError::InvalidLength)?,
            protection,
        })
    }

    fn transfer(&mut self) -> (u64, u64, u8) {
        let handle = std::mem::take(&mut self.handle);
        (handle, self.length, self.protection.code())
    }
}

impl Drop for OwnedProtectedMessage {
    fn drop(&mut self) {
        if self.handle != 0 {
            let _ = protected_secret::destroy(self.handle);
        }
    }
}

pub(crate) struct JobResult {
    pub(crate) operation: OperationKind,
    pub(crate) output: Vec<u8>,
    pub(crate) send_origin: Option<[u8; 160]>,
    pub(crate) metadata: JobResultMetadata,
    pub(crate) protected_message: Option<OwnedProtectedMessage>,
}

impl JobResult {
    pub(crate) fn new(
        operation: OperationKind,
        output: Vec<u8>,
        mut metadata: JobResultMetadata,
        protected_message: Option<OwnedProtectedMessage>,
    ) -> NativeResult<Self> {
        if !output.is_empty() {
            metadata.flags |= if operation == OperationKind::OutboxList {
                super::abi::RESULT_HAS_OUTBOX_HISTORY
            } else {
                RESULT_HAS_WIRE
            };
        }
        if protected_message.is_some() {
            metadata.flags |= RESULT_HAS_PROTECTED_MESSAGE;
        }
        Ok(Self {
            operation,
            output,
            send_origin: None,
            metadata,
            protected_message,
        })
    }
}

struct JobState {
    status: u32,
    phase: u32,
    cancel_requested: bool,
    cancel_closed: bool,
    error_code: i32,
    result: Option<JobResult>,
}

pub(crate) struct Job {
    runtime_lease: Option<crate::secure_communication::runtime_capabilities::RuntimeLease>,
    kind: OperationKind,
    operation: Mutex<Option<JobOperation>>,
    state: Mutex<JobState>,
    cancelled: AtomicBool,
    commit_outcome: AtomicU32,
}

impl Job {
    pub(crate) fn new(operation: JobOperation) -> Self {
        let kind = operation.kind;
        Self {
            runtime_lease: operation.runtime_lease,
            kind,
            operation: Mutex::new(Some(operation)),
            state: Mutex::new(JobState {
                status: STATUS_QUEUED,
                phase: PHASE_QUEUED,
                cancel_requested: false,
                cancel_closed: false,
                error_code: NativeError::Ok.code(),
                result: None,
            }),
            cancelled: AtomicBool::new(false),
            commit_outcome: AtomicU32::new(initial_outcome(kind)),
        }
    }

    pub(crate) fn begin(&self) -> NativeResult<Option<JobOperation>> {
        if let Some(lease) = self.runtime_lease {
            lease.revalidate()?;
        }
        let mut state = self.lock_state()?;
        let operation = self
            .operation
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .take();
        if state.cancel_requested {
            state.status = STATUS_CANCELLED;
            state.phase = PHASE_COMPLETE;
            return Ok(None);
        }
        state.status = STATUS_RUNNING;
        state.phase = PHASE_PREFLIGHT;
        Ok(operation)
    }

    /// Cancellation cutoff, NOT the durable transaction's commit point.
    pub(crate) fn begin_commit(&self) -> NativeResult {
        if let Some(lease) = self.runtime_lease {
            return lease.enter_commit(|| self.enter_commit());
        }
        self.enter_commit()
    }

    fn enter_commit(&self) -> NativeResult {
        let mut state = self.lock_state()?;
        if state.cancel_requested || self.cancelled.load(Ordering::Acquire) {
            state.status = STATUS_CANCELLED;
            state.phase = PHASE_COMPLETE;
            return Err(NativeError::InvalidHandle);
        }
        state.cancel_closed = true;
        if initial_outcome(self.kind) != COMMIT_NOT_APPLICABLE {
            self.commit_outcome
                .store(COMMIT_RECOVERY_REQUIRED, Ordering::Release);
        }
        state.status = STATUS_COMMITTING;
        state.phase = PHASE_COMMITTING;
        Ok(())
    }

    pub(crate) fn finish(&self, result: JobResult) -> NativeResult {
        let mut state = self.lock_state()?;
        if state.status == STATUS_CANCELLED {
            return Ok(());
        }
        if initial_outcome(self.kind) != COMMIT_NOT_APPLICABLE {
            self.commit_outcome
                .store(COMMIT_COMMITTED, Ordering::Release);
        }
        state.status = STATUS_SUCCEEDED;
        state.phase = PHASE_COMPLETE;
        if self.runtime_lease.is_some_and(|lease| lease.is_revoked()) {
            state.status = STATUS_FAILED;
            state.error_code = NativeError::Unavailable.code();
        } else {
            state.result = Some(result);
        }
        Ok(())
    }

    pub(crate) fn fail(&self, error: NativeError) {
        if let Ok(mut state) = self.state.lock()
            && state.status != STATUS_CANCELLED
        {
            state.status = STATUS_FAILED;
            state.phase = PHASE_COMPLETE;
            state.error_code = error.code();
        }
        if self.runtime_lease.is_some()
            && matches!(
                error,
                NativeError::StorageCorrupt
                    | NativeError::RollbackDetected
                    | NativeError::RecoveryRequired
                    | NativeError::MemoryLockUnavailable
                    | NativeError::CryptoFailure
                    | NativeError::InternalPanic
                    | NativeError::Unavailable
            )
        {
            crate::secure_communication::runtime_capabilities::cvt_secure_communication_runtime_revoke();
        }
    }

    pub(crate) fn revoke_runtime(&self) {
        if self.runtime_lease.is_none() {
            return;
        }
        if let Ok(mut state) = self.state.lock() {
            state.result.take();
            if !state.cancel_closed && matches!(state.status, STATUS_QUEUED | STATUS_RUNNING) {
                state.cancel_requested = true;
                self.cancelled.store(true, Ordering::Release);
                if let Ok(mut operation) = self.operation.lock() {
                    operation.take();
                }
            } else if state.status == STATUS_SUCCEEDED {
                state.status = STATUS_FAILED;
                state.error_code = NativeError::Unavailable.code();
            }
        }
    }

    /// Only after reopening both authorities and proving the original receipt
    /// unchanged with no command result. Error codes alone are not this proof.
    pub(crate) fn prove_not_committed(&self) {
        self.commit_outcome
            .store(COMMIT_NOT_COMMITTED, Ordering::Release);
    }

    pub(crate) fn cancel(&self) -> NativeResult<u32> {
        let mut state = self.lock_state()?;
        if matches!(
            state.status,
            STATUS_SUCCEEDED | STATUS_FAILED | STATUS_CANCELLED | STATUS_RESULT_TAKEN
        ) {
            return Ok(CANCEL_TERMINAL);
        }
        if state.cancel_requested && !state.cancel_closed {
            return Ok(CANCEL_ALREADY_REQUESTED);
        }
        match state.status {
            STATUS_QUEUED | STATUS_RUNNING => {
                state.cancel_requested = true;
                self.cancelled.store(true, Ordering::Release);
                Ok(CANCEL_ACCEPTED)
            }
            STATUS_COMMITTING => Ok(CANCEL_TOO_LATE),
            _ => Err(NativeError::ThreadPoolFailure),
        }
    }

    pub(crate) fn snapshot(&self) -> NativeResult<JobSnapshot> {
        let state = self.lock_state()?;
        let (result_flags, result_bytes) = state
            .result
            .as_ref()
            .map(|result| (result.metadata.flags, result.output.len() as u64))
            .unwrap_or((0, 0));
        Ok(JobSnapshot {
            operation: self.kind as u32,
            status: state.status,
            phase: state.phase,
            error_code: state.error_code,
            result_flags,
            result_bytes,
            commit_outcome: self.commit_outcome.load(Ordering::Acquire),
        })
    }

    pub(crate) fn take_result(&self, output: &mut [u8]) -> NativeResult<TakeAttempt> {
        if let Some(lease) = self.runtime_lease {
            return lease.enter_commit(|| self.take_authorized_result(output));
        }
        self.take_authorized_result(output)
    }

    fn take_authorized_result(&self, output: &mut [u8]) -> NativeResult<TakeAttempt> {
        let mut state = self.lock_state()?;
        if state.status != STATUS_SUCCEEDED {
            return Err(NativeError::InvalidHandle);
        }
        let result = state.result.as_mut().ok_or(NativeError::InvalidHandle)?;
        let required = result.output.len();
        if output.len() < required {
            return Ok(TakeAttempt::BufferTooSmall(required));
        }
        output[..required].copy_from_slice(&result.output);
        let (protected_message_handle, protected_message_length, protected_message_protection) =
            result
                .protected_message
                .as_mut()
                .map(OwnedProtectedMessage::transfer)
                .unwrap_or((0, 0, 0));
        let taken = TakenResult {
            operation: result.operation as u32,
            metadata: result.metadata,
            output_length: required,
            protected_message_handle,
            protected_message_length,
            protected_message_protection,
        };
        state.result.take();
        state.status = STATUS_RESULT_TAKEN;
        Ok(TakeAttempt::Taken(taken))
    }

    pub(super) fn send_origin(&self) -> NativeResult<Option<[u8; 160]>> {
        if let Some(lease) = self.runtime_lease {
            return lease.enter_commit(|| self.authorized_send_origin());
        }
        self.authorized_send_origin()
    }

    fn authorized_send_origin(&self) -> NativeResult<Option<[u8; 160]>> {
        let state = self.lock_state()?;
        if state.status != STATUS_SUCCEEDED {
            return Err(NativeError::InvalidHandle);
        }
        Ok(state
            .result
            .as_ref()
            .ok_or(NativeError::InvalidHandle)?
            .send_origin)
    }

    fn lock_state(&self) -> NativeResult<MutexGuard<'_, JobState>> {
        self.state
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)
    }

    #[cfg(test)]
    pub(crate) fn cancellation_fixture(status: u32) -> Self {
        debug_assert!(matches!(status, STATUS_QUEUED | STATUS_RUNNING));
        Self {
            kind: OperationKind::SnapshotExport,
            runtime_lease: None,
            operation: Mutex::new(None),
            state: Mutex::new(JobState {
                status,
                phase: if status == STATUS_QUEUED {
                    PHASE_QUEUED
                } else {
                    PHASE_PREFLIGHT
                },
                cancel_requested: false,
                cancel_closed: false,
                error_code: NativeError::Ok.code(),
                result: None,
            }),
            cancelled: AtomicBool::new(false),
            commit_outcome: AtomicU32::new(COMMIT_NOT_APPLICABLE),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JobSnapshot {
    pub(crate) operation: u32,
    pub(crate) status: u32,
    pub(crate) phase: u32,
    pub(crate) error_code: i32,
    pub(crate) result_flags: u32,
    pub(crate) result_bytes: u64,
    pub(crate) commit_outcome: u32,
}

fn initial_outcome(kind: OperationKind) -> u32 {
    if kind.journals_result()
        || matches!(
            kind,
            OperationKind::RecipientKeyPackage
                | OperationKind::CommandResultRead
                | OperationKind::InboxResultRead
        )
    {
        COMMIT_NOT_COMMITTED
    } else {
        COMMIT_NOT_APPLICABLE
    }
}

#[expect(
    clippy::large_enum_variant,
    reason = "fixed-size FFI handle transfer must not allocate"
)]
pub(crate) enum TakeAttempt {
    BufferTooSmall(usize),
    Taken(TakenResult),
}

pub(crate) struct TakenResult {
    pub(crate) operation: u32,
    pub(crate) metadata: JobResultMetadata,
    pub(crate) output_length: usize,
    pub(crate) protected_message_handle: u64,
    pub(crate) protected_message_length: u64,
    pub(crate) protected_message_protection: u8,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::durable_job::abi::{
        CANCEL_ACCEPTED, CANCEL_ALREADY_REQUESTED, CANCEL_TERMINAL, CANCEL_TOO_LATE,
    };

    fn fixture(status: u32, result: Option<JobResult>) -> Job {
        Job {
            kind: OperationKind::SnapshotExport,
            runtime_lease: None,
            operation: Mutex::new(None),
            state: Mutex::new(JobState {
                status,
                phase: PHASE_PREFLIGHT,
                cancel_requested: false,
                cancel_closed: false,
                error_code: NativeError::Ok.code(),
                result,
            }),
            cancelled: AtomicBool::new(false),
            commit_outcome: AtomicU32::new(COMMIT_NOT_APPLICABLE),
        }
    }

    #[test]
    fn cancellation_dispositions_are_linearized_at_commit() {
        let queued = fixture(STATUS_QUEUED, None);
        assert_eq!(queued.cancel().unwrap(), CANCEL_ACCEPTED);
        assert_eq!(queued.cancel().unwrap(), CANCEL_ALREADY_REQUESTED);
        assert!(queued.begin().unwrap().is_none());
        assert_eq!(queued.cancel().unwrap(), CANCEL_TERMINAL);

        let running = fixture(STATUS_RUNNING, None);
        running.begin_commit().unwrap();
        assert_eq!(running.cancel().unwrap(), CANCEL_TOO_LATE);
    }

    #[test]
    fn revocation_before_admission_cannot_start_a_transaction() {
        use crate::secure_communication::{ffi, runtime_capabilities as runtime};
        let mut job = fixture(STATUS_RUNNING, None);
        job.kind = OperationKind::ApplicationSend;
        job.commit_outcome
            .store(COMMIT_NOT_COMMITTED, Ordering::Release);
        job.runtime_lease = Some(runtime::authorize(ffi::CAPABILITY_IDENTITY).unwrap());
        runtime::cvt_secure_communication_runtime_revoke();
        assert_eq!(job.begin_commit(), Err(NativeError::Unavailable));
        assert_eq!(job.send_origin(), Err(NativeError::Unavailable));
        assert_eq!(job.snapshot().unwrap().commit_outcome, COMMIT_NOT_COMMITTED);
    }

    #[test]
    fn revocation_after_admission_preserves_committed_outcome_and_drops_result() {
        use crate::secure_communication::{ffi, runtime_capabilities as runtime};
        let mut job = fixture(STATUS_RUNNING, None);
        job.kind = OperationKind::ApplicationSend;
        job.runtime_lease = Some(runtime::authorize(ffi::CAPABILITY_IDENTITY).unwrap());
        job.begin_commit().unwrap();
        runtime::cvt_secure_communication_runtime_revoke();
        job.finish(
            JobResult::new(
                OperationKind::ApplicationSend,
                vec![1],
                JobResultMetadata::default(),
                None,
            )
            .unwrap(),
        )
        .unwrap();
        let state = job.snapshot().unwrap();
        assert_eq!(state.commit_outcome, COMMIT_COMMITTED);
        assert_eq!(state.status, STATUS_FAILED);
        assert_eq!(state.result_bytes, 0);
        assert_eq!(job.send_origin(), Err(NativeError::Unavailable));
        assert!(matches!(
            job.take_result(&mut [0]),
            Err(NativeError::Unavailable)
        ));
    }

    #[test]
    fn short_take_does_not_consume_the_result() {
        let result = JobResult::new(
            OperationKind::SnapshotExport,
            vec![1, 2, 3],
            JobResultMetadata::default(),
            None,
        )
        .unwrap();
        let job = fixture(STATUS_SUCCEEDED, Some(result));
        assert_eq!(job.send_origin(), Ok(None));
        assert!(matches!(
            job.take_result(&mut [0; 2]).unwrap(),
            TakeAttempt::BufferTooSmall(3)
        ));
        let mut output = [0; 3];
        assert!(matches!(
            job.take_result(&mut output).unwrap(),
            TakeAttempt::Taken(_)
        ));
        assert_eq!(output, [1, 2, 3]);
        assert_eq!(job.send_origin(), Err(NativeError::InvalidHandle));
        assert!(matches!(
            job.take_result(&mut output),
            Err(NativeError::InvalidHandle)
        ));
    }

    #[test]
    fn failure_and_cancellation_do_not_claim_transaction_rollback() {
        let mut job = fixture(STATUS_RUNNING, None);
        job.kind = OperationKind::ApplicationSend;
        job.begin_commit().unwrap();
        assert_eq!(job.cancel().unwrap(), CANCEL_TOO_LATE);
        job.fail(NativeError::CryptoFailure);
        assert_eq!(
            job.snapshot().unwrap().commit_outcome,
            COMMIT_RECOVERY_REQUIRED
        );
        job.prove_not_committed();
        assert_eq!(job.snapshot().unwrap().commit_outcome, COMMIT_NOT_COMMITTED);
    }
}
