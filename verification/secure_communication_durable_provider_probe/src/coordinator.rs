use std::cell::{Cell, RefCell};
use std::path::Path;

#[cfg(feature = "product-openmls-session")]
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::OpenMlsSessionDurableState;
use cipher_vault_secure_comm_core::secure_communication::{
    DeliveryChainSnapshot, MlsSessionSnapshot, PublicCardSessionCardState, StagedDeliveryOpen,
    StagedDeliverySeal,
};

use crate::{
    BorrowedDurableOpenMlsProvider, CommitFaultPoint, DURABLE_CHECKPOINT_JOURNAL_BYTES,
    DurableCheckpointJournal, DurableCheckpointRecoveryAction, DurableCommitReceipt,
    DurableOpenMlsProvider, DurableProviderError, SESSION_ID_BYTES, StoredOpenMlsSessionState,
    transaction::{DurableProviderTransaction, PreparedDurableCommit},
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableCheckpointStoreRead {
    /// The exact record does not exist.
    Missing,
    /// The exact opaque record was read successfully.
    Found([u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]),
    /// A record exists but the trusted host cannot return its exact bytes.
    Corrupt,
    /// The trusted host could not start or complete an exact read.
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableCheckpointStoreWriteStatus {
    /// The exact replacement is durably stored for the exact expected value.
    Written,
    /// The expected value definitely did not match and no write occurred.
    Conflict,
    /// The call started, but whether the replacement became durable is unknown.
    Indeterminate,
    /// The call definitely did not start and no write occurred.
    Unavailable,
}

/// Trusted native storage boundary invoked by Rust while a database commit is
/// still operation-bound. Implementations must not report `Written` until the
/// exact replacement is durable for the exact expected value.
pub trait DurableCheckpointStore {
    fn read(&mut self) -> DurableCheckpointStoreRead;

    fn compare_and_write(
        &mut self,
        expected: Option<&[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES]>,
        replacement: &[u8; DURABLE_CHECKPOINT_JOURNAL_BYTES],
    ) -> DurableCheckpointStoreWriteStatus;
}

pub struct DurableProviderCoordinator<S> {
    provider: DurableOpenMlsProvider,
    checkpoint: Cell<DurableCheckpointJournal>,
    recovery_action: DurableCheckpointRecoveryAction,
    store: RefCell<S>,
}

impl<S: DurableCheckpointStore> DurableProviderCoordinator<S> {
    /// Creates a generation-zero database and its exact initial journal.
    ///
    /// If journal creation is indeterminate, retry with [`Self::recover`]. If
    /// it definitely did not start, the database path is an untrusted orphan;
    /// it must be explicitly cleaned up before a new initialization attempt.
    pub fn initialize_empty(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
        mut store: S,
    ) -> Result<Self, DurableProviderError> {
        let initialization =
            DurableOpenMlsProvider::initialize_empty(path, database_key, anchor_key)?;
        let checkpoint = initialization.checkpoint();
        let encoded = checkpoint.encode();
        match store.compare_and_write(None, &encoded) {
            DurableCheckpointStoreWriteStatus::Written => {}
            status => return Err(initialization_error(status)),
        }
        let provider = initialization.finalize_after_checkpoint_creation(checkpoint)?;
        Ok(Self {
            provider,
            checkpoint: Cell::new(checkpoint),
            recovery_action: DurableCheckpointRecoveryAction::Current,
            store: RefCell::new(store),
        })
    }

    pub fn recover(
        path: &Path,
        database_key: &[u8; 32],
        anchor_key: [u8; 32],
        mut store: S,
    ) -> Result<Self, DurableProviderError> {
        let observed = read_checkpoint(&mut store)?;
        let database = DurableOpenMlsProvider::inspect_database(path, database_key, anchor_key)?;
        let recovery = observed.reconcile(database)?;
        let settled = recovery.settled();
        if recovery.requires_compare_and_swap() {
            settle_recovery(&mut store, recovery.observed(), settled)?;
        }
        let provider = DurableOpenMlsProvider::recover_with_settled_checkpoint(
            path,
            database_key,
            anchor_key,
            settled,
        )?;
        Ok(Self {
            provider,
            checkpoint: Cell::new(settled),
            recovery_action: recovery.action(),
            store: RefCell::new(store),
        })
    }

    pub fn provider(&self) -> &DurableOpenMlsProvider {
        &self.provider
    }

    pub fn checkpoint(&self) -> DurableCheckpointJournal {
        self.checkpoint.get()
    }

    pub fn recovery_action(&self) -> DurableCheckpointRecoveryAction {
        self.recovery_action
    }

    pub fn begin_transaction(
        &self,
    ) -> Result<CoordinatedDurableProviderTransaction<'_, S>, DurableProviderError> {
        // A cached receipt cannot authorize reads after the host checkpoint
        // disappears or changes. Recovery must reopen both authorities.
        self.verify_current_checkpoint()?;
        Ok(CoordinatedDurableProviderTransaction {
            coordinator: self,
            transaction: Some(self.provider.begin_transaction()?),
        })
    }

    fn verify_current_checkpoint(&self) -> Result<(), DurableProviderError> {
        if self.provider.is_frozen() {
            return Err(DurableProviderError::Frozen);
        }
        let observed = read_checkpoint(&mut *self.store.borrow_mut());
        match observed {
            Ok(value) if value == self.checkpoint.get() && value.pending().is_none() => Ok(()),
            result => {
                self.provider.freeze();
                Err(result
                    .err()
                    .unwrap_or(DurableProviderError::CheckpointTransitionConflict))
            }
        }
    }

    fn commit_prepared(
        &self,
        prepared: PreparedDurableCommit<'_>,
    ) -> Result<DurableCommitReceipt, DurableProviderError> {
        if self.provider.is_frozen() {
            return Err(DurableProviderError::Frozen);
        }
        let current = self.checkpoint.get();
        let receipt = prepared.receipt();
        let staged = current.stage_pending(receipt)?;
        let stage_status = self
            .store
            .borrow_mut()
            .compare_and_write(Some(&current.encode()), &staged.encode());
        let prepared = accept_staged_checkpoint(prepared, stage_status)?;
        let committed = prepared.commit_database(staged)?;
        let settled = staged.promote_pending(receipt)?;
        let promote_status = self
            .store
            .borrow_mut()
            .compare_and_write(Some(&staged.encode()), &settled.encode());
        require_promoted_checkpoint(promote_status)
            .map_err(|_| DurableProviderError::CheckpointFinalizationRequired)?;
        let receipt = committed
            .finalize_after_checkpoint_promotion(settled)
            .map_err(|_| DurableProviderError::CheckpointFinalizationRequired)?;
        self.checkpoint.set(settled);
        Ok(receipt)
    }
}

pub struct CoordinatedDurableProviderTransaction<'a, S> {
    coordinator: &'a DurableProviderCoordinator<S>,
    transaction: Option<DurableProviderTransaction<'a>>,
}

impl<'a, S: DurableCheckpointStore> CoordinatedDurableProviderTransaction<'a, S> {
    pub fn provider(&self) -> &DurableOpenMlsProvider {
        self.transaction().provider()
    }

    pub fn openmls_provider(&self) -> BorrowedDurableOpenMlsProvider<'_> {
        BorrowedDurableOpenMlsProvider::new(self.transaction().provider())
    }

    pub fn base_generation(&self) -> u64 {
        self.transaction().base_generation()
    }

    pub fn stage_session_snapshot(
        &self,
        snapshot: &MlsSessionSnapshot,
    ) -> Result<(), DurableProviderError> {
        self.transaction().stage_session_snapshot(snapshot)
    }

    pub fn stage_local_key_package(
        &self,
        id: &[u8; 16],
        record: &crate::StoredLocalKeyPackage,
    ) -> Result<(), DurableProviderError> {
        crate::local_key_packages::insert(self.provider(), id, record)
    }

    pub fn stage_outbox_command(
        &self,
        session: &[u8; 16],
        object: &[u8; 32],
        command: &crate::StoredOutboxCommand,
    ) -> Result<(), DurableProviderError> {
        crate::outbox::insert_command(self.provider(), session, object, command)
    }

    pub fn stage_command_result(
        &self,
        session_id: &[u8; 16],
        command_id: &[u8; 16],
        result: &crate::StoredCommandResult,
    ) -> Result<(), DurableProviderError> {
        crate::commands::insert(self.provider(), session_id, command_id, result)
    }

    pub fn stage_session_admission(
        &self,
        session_id: &[u8; 16],
        admission: &crate::StoredSessionAdmission,
    ) -> Result<(), DurableProviderError> {
        crate::session_admissions::insert(self.provider(), session_id, admission)
    }

    pub fn consume_local_key_package(&self, id: &[u8; 16]) -> Result<(), DurableProviderError> {
        crate::local_key_packages::consume(self.provider(), id)
    }

    pub fn load_openmls_session_state(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
    ) -> Result<Option<StoredOpenMlsSessionState>, DurableProviderError> {
        self.transaction()
            .provider()
            .load_openmls_session_state(session_id)
    }

    #[cfg(feature = "product-openmls-session")]
    pub fn stage_openmls_session_state(
        &self,
        state: &OpenMlsSessionDurableState,
    ) -> Result<(), DurableProviderError> {
        self.transaction().stage_openmls_session_state(state)
    }

    #[cfg(feature = "product-openmls-session")]
    pub fn stage_openmls_outbound(
        &self,
        state: &OpenMlsSessionDurableState,
        exact_wire: &[u8],
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction().stage_openmls_outbound(state, exact_wire)
    }

    #[cfg(feature = "product-openmls-session")]
    pub fn stage_openmls_inbound(
        &self,
        state: &OpenMlsSessionDurableState,
        exact_wire: &[u8],
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction().stage_openmls_inbound(state, exact_wire)
    }

    pub fn stage_public_card_state(
        &self,
        state: &PublicCardSessionCardState,
    ) -> Result<(), DurableProviderError> {
        self.transaction().stage_public_card_state(state)
    }

    pub fn stage_delivery_chain_snapshot(
        &self,
        snapshot: &DeliveryChainSnapshot,
    ) -> Result<(), DurableProviderError> {
        self.transaction().stage_delivery_chain_snapshot(snapshot)
    }

    /// Atomically stages the advanced sender ratchet with its exact capsule.
    pub fn stage_outbound_delivery(
        &self,
        staged: &StagedDeliverySeal,
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction().stage_outbound_delivery(staged)
    }

    /// Atomically stages an authenticated receiver ratchet and exact inbox row.
    pub fn stage_inbound_delivery(
        &self,
        staged: &StagedDeliveryOpen,
        exact_bytes: &[u8],
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction()
            .stage_inbound_delivery(staged, exact_bytes)
    }

    pub fn enqueue_outbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        sequence: u64,
        exact_bytes: &[u8],
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction()
            .enqueue_outbox_exact(session_id, sequence, exact_bytes)
    }

    pub fn record_inbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        sequence: u64,
        exact_bytes: &[u8],
    ) -> Result<[u8; 32], DurableProviderError> {
        self.transaction()
            .record_inbox_exact(session_id, sequence, exact_bytes)
    }

    pub fn commit(mut self) -> Result<DurableCommitReceipt, DurableProviderError> {
        let coordinator = self.coordinator;
        let transaction = self.take_transaction()?;
        let prepared = transaction.prepare()?;
        coordinator.commit_prepared(prepared)
    }

    pub fn commit_with_fault(
        mut self,
        fault: CommitFaultPoint,
    ) -> Result<DurableCommitReceipt, DurableProviderError> {
        let coordinator = self.coordinator;
        let transaction = self.take_transaction()?;
        let prepared = transaction.prepare_with_fault(fault)?;
        coordinator.commit_prepared(prepared)
    }

    pub fn abort(mut self) -> Result<(), DurableProviderError> {
        self.take_transaction()?.abort()
    }

    fn transaction(&self) -> &DurableProviderTransaction<'_> {
        self.transaction
            .as_ref()
            .expect("coordinated transaction is present until consumption")
    }

    fn take_transaction(&mut self) -> Result<DurableProviderTransaction<'a>, DurableProviderError> {
        self.transaction
            .take()
            .ok_or(DurableProviderError::Conflict)
    }
}

fn read_checkpoint<S: DurableCheckpointStore>(
    store: &mut S,
) -> Result<DurableCheckpointJournal, DurableProviderError> {
    match store.read() {
        DurableCheckpointStoreRead::Found(encoded) => DurableCheckpointJournal::decode(&encoded),
        DurableCheckpointStoreRead::Missing => Err(DurableProviderError::CheckpointJournalMissing),
        DurableCheckpointStoreRead::Corrupt => Err(DurableProviderError::CheckpointJournalCorrupt),
        DurableCheckpointStoreRead::Unavailable => {
            Err(DurableProviderError::CheckpointStoreUnavailable)
        }
    }
}

fn settle_recovery<S: DurableCheckpointStore>(
    store: &mut S,
    observed: DurableCheckpointJournal,
    settled: DurableCheckpointJournal,
) -> Result<(), DurableProviderError> {
    let status = store.compare_and_write(Some(&observed.encode()), &settled.encode());
    match status {
        DurableCheckpointStoreWriteStatus::Written => Ok(()),
        DurableCheckpointStoreWriteStatus::Conflict => {
            Err(DurableProviderError::CheckpointTransitionConflict)
        }
        DurableCheckpointStoreWriteStatus::Indeterminate => {
            Err(DurableProviderError::CheckpointStoreIndeterminate)
        }
        DurableCheckpointStoreWriteStatus::Unavailable => {
            Err(DurableProviderError::CheckpointStoreUnavailable)
        }
    }
}

fn accept_staged_checkpoint<'a>(
    prepared: PreparedDurableCommit<'a>,
    status: DurableCheckpointStoreWriteStatus,
) -> Result<PreparedDurableCommit<'a>, DurableProviderError> {
    match status {
        DurableCheckpointStoreWriteStatus::Written => Ok(prepared),
        DurableCheckpointStoreWriteStatus::Unavailable => {
            prepared.abort_before_checkpoint()?;
            Err(DurableProviderError::CheckpointStoreUnavailable)
        }
        DurableCheckpointStoreWriteStatus::Conflict => {
            drop(prepared);
            Err(DurableProviderError::CheckpointTransitionConflict)
        }
        DurableCheckpointStoreWriteStatus::Indeterminate => {
            drop(prepared);
            Err(DurableProviderError::CheckpointStoreIndeterminate)
        }
    }
}

fn require_promoted_checkpoint(
    status: DurableCheckpointStoreWriteStatus,
) -> Result<(), DurableProviderError> {
    match status {
        DurableCheckpointStoreWriteStatus::Written => Ok(()),
        DurableCheckpointStoreWriteStatus::Conflict => {
            Err(DurableProviderError::CheckpointTransitionConflict)
        }
        DurableCheckpointStoreWriteStatus::Indeterminate => {
            Err(DurableProviderError::CheckpointStoreIndeterminate)
        }
        DurableCheckpointStoreWriteStatus::Unavailable => {
            Err(DurableProviderError::CheckpointStoreUnavailable)
        }
    }
}

fn initialization_error(status: DurableCheckpointStoreWriteStatus) -> DurableProviderError {
    match status {
        DurableCheckpointStoreWriteStatus::Written => DurableProviderError::Conflict,
        DurableCheckpointStoreWriteStatus::Conflict => {
            DurableProviderError::CheckpointTransitionConflict
        }
        DurableCheckpointStoreWriteStatus::Indeterminate => {
            DurableProviderError::CheckpointStoreIndeterminate
        }
        DurableCheckpointStoreWriteStatus::Unavailable => {
            DurableProviderError::CheckpointStoreUnavailable
        }
    }
}
