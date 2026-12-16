#[cfg(feature = "product-openmls-session")]
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::OpenMlsSessionDurableState;
use cipher_vault_secure_comm_core::secure_communication::{
    DeliveryChainMode, DeliveryChainSnapshot, MlsSessionSnapshot, PublicCardSessionCardState,
    StagedDeliveryOpen, StagedDeliverySeal,
};
use rusqlite::{OptionalExtension, params};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[cfg(feature = "product-openmls-session")]
use crate::session_runtime::validate_runtime_envelope;
use crate::{
    MAX_EXACT_OBJECT_BYTES, OBJECT_ID_BYTES, SESSION_ID_BYTES,
    checkpoint::DurableCheckpointJournal,
    error::DurableProviderError,
    integrity::{AnchorRecord, DurableCommitReceipt, compute_state_digests},
    provider::DurableOpenMlsProvider,
    session_runtime::metadata_digest,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitFaultPoint {
    BeforeAnchor,
    AfterAnchorBeforePrepare,
}

pub(crate) struct DurableProviderTransaction<'a> {
    provider: &'a DurableOpenMlsProvider,
    base_generation: u64,
    finished: bool,
}

impl<'a> DurableProviderTransaction<'a> {
    pub(crate) fn new(provider: &'a DurableOpenMlsProvider, base_generation: u64) -> Self {
        Self {
            provider,
            base_generation,
            finished: false,
        }
    }

    pub(crate) fn provider(&self) -> &DurableOpenMlsProvider {
        self.provider
    }

    pub(crate) fn base_generation(&self) -> u64 {
        self.base_generation
    }

    pub(crate) fn stage_session_snapshot(
        &self,
        snapshot: &MlsSessionSnapshot,
    ) -> Result<(), DurableProviderError> {
        self.stage_session_snapshot_inner(snapshot, false)
    }

    fn stage_session_snapshot_inner(
        &self,
        snapshot: &MlsSessionSnapshot,
        runtime_will_follow: bool,
    ) -> Result<(), DurableProviderError> {
        let session_id = snapshot.conversation_generation();
        if session_id.iter().all(|byte| *byte == 0) {
            return Err(DurableProviderError::InvalidInput);
        }
        let encoded = snapshot
            .encode()
            .map_err(|_| DurableProviderError::InvalidInput)?;
        let current = self
            .provider
            .connection()
            .query_row(
                "SELECT snapshot FROM cvt_session_snapshots WHERE session_id=?1;",
                [session_id.as_slice()],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(current) = current {
            let current = MlsSessionSnapshot::decode(&current)
                .map_err(|_| DurableProviderError::Integrity)?;
            current
                .validate_successor(snapshot)
                .map_err(|_| DurableProviderError::Conflict)?;
        }
        if !runtime_will_follow {
            let next_metadata_digest = metadata_digest(snapshot)?;
            let runtime_metadata_digest = self
                .provider
                .connection()
                .query_row(
                    "SELECT metadata_digest FROM cvt_session_runtime WHERE session_id=?1;",
                    [session_id.as_slice()],
                    |row| row.get::<_, Vec<u8>>(0),
                )
                .optional()?;
            if runtime_metadata_digest
                .is_some_and(|digest| digest.as_slice() != next_metadata_digest)
            {
                return Err(DurableProviderError::Conflict);
            }
        }
        self.provider.connection().execute(
            "INSERT INTO cvt_session_snapshots(session_id, snapshot) VALUES (?1, ?2) \
             ON CONFLICT(session_id) DO UPDATE SET snapshot=excluded.snapshot;",
            params![session_id, encoded],
        )?;
        Ok(())
    }

    #[cfg(feature = "product-openmls-session")]
    pub(crate) fn stage_openmls_session_state(
        &self,
        state: &OpenMlsSessionDurableState,
    ) -> Result<(), DurableProviderError> {
        self.run_atomic_savepoint(|| self.stage_openmls_session_state_inner(state))
    }

    #[cfg(feature = "product-openmls-session")]
    fn stage_openmls_session_state_inner(
        &self,
        state: &OpenMlsSessionDurableState,
    ) -> Result<(), DurableProviderError> {
        let metadata = state.metadata();
        let runtime = state.runtime_snapshot().as_bytes();
        validate_runtime_envelope(runtime)?;
        self.stage_session_snapshot_inner(metadata, true)?;
        let session_id = metadata.conversation_generation();
        self.provider.connection().execute(
            concat!(
                "INSERT INTO cvt_session_runtime(session_id, metadata_digest, runtime_snapshot) ",
                "VALUES (?1, ?2, ?3) ON CONFLICT(session_id) DO UPDATE SET ",
                "metadata_digest=excluded.metadata_digest, ",
                "runtime_snapshot=excluded.runtime_snapshot;"
            ),
            params![session_id, metadata_digest(metadata)?, runtime],
        )?;
        Ok(())
    }

    #[cfg(feature = "product-openmls-session")]
    pub(crate) fn stage_openmls_outbound(
        &self,
        state: &OpenMlsSessionDurableState,
        exact_wire: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        self.run_atomic_savepoint(|| {
            self.stage_openmls_session_state_inner(state)?;
            let session_id = state.conversation_generation();
            let sequence = self.next_exact_sequence("cvt_outbox", &session_id)?;
            self.enqueue_outbox_exact(&session_id, sequence, exact_wire)
        })
    }

    #[cfg(feature = "product-openmls-session")]
    pub(crate) fn stage_openmls_inbound(
        &self,
        state: &OpenMlsSessionDurableState,
        exact_wire: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        self.run_atomic_savepoint(|| {
            self.stage_openmls_session_state_inner(state)?;
            let session_id = state.conversation_generation();
            let sequence = self.next_exact_sequence("cvt_inbox", &session_id)?;
            self.record_inbox_exact(&session_id, sequence, exact_wire)
        })
    }

    pub(crate) fn stage_public_card_state(
        &self,
        state: &PublicCardSessionCardState,
    ) -> Result<(), DurableProviderError> {
        let encoded = state
            .encode()
            .map_err(|_| DurableProviderError::InvalidInput)?;
        let current = self
            .provider
            .connection()
            .query_row(
                "SELECT state FROM cvt_public_card_state WHERE singleton=1;",
                [],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(current) = current {
            let current = PublicCardSessionCardState::decode(&current)
                .map_err(|_| DurableProviderError::Integrity)?;
            current
                .validate_successor(state)
                .map_err(|_| DurableProviderError::Conflict)?;
        }
        self.provider.connection().execute(
            "INSERT INTO cvt_public_card_state(singleton, state) VALUES (1, ?1) \
             ON CONFLICT(singleton) DO UPDATE SET state=excluded.state;",
            [encoded],
        )?;
        Ok(())
    }

    pub(crate) fn stage_delivery_chain_snapshot(
        &self,
        snapshot: &DeliveryChainSnapshot,
    ) -> Result<(), DurableProviderError> {
        let session_id = snapshot.conversation_generation();
        let session = load_session_snapshot(self.provider, &session_id)?;
        snapshot
            .validate_session_binding(&session)
            .map_err(|_| DurableProviderError::InvalidInput)?;
        let current = self
            .provider
            .connection()
            .query_row(
                "SELECT snapshot FROM cvt_delivery_chains WHERE session_id=?1 AND mode=?2;",
                params![session_id, snapshot.mode() as u8],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if let Some(current) = current {
            let current = DeliveryChainSnapshot::decode_owned(Zeroizing::new(current))
                .map_err(|_| DurableProviderError::Integrity)?;
            current
                .validate_successor(snapshot)
                .map_err(|_| DurableProviderError::Conflict)?;
        } else if !snapshot.is_initial() {
            return Err(DurableProviderError::Conflict);
        }
        self.provider.connection().execute(
            concat!(
                "INSERT INTO cvt_delivery_chains(session_id, mode, snapshot) ",
                "VALUES (?1, ?2, ?3) ON CONFLICT(session_id, mode) ",
                "DO UPDATE SET snapshot=excluded.snapshot;"
            ),
            params![session_id, snapshot.mode() as u8, snapshot.as_bytes()],
        )?;
        Ok(())
    }

    pub(crate) fn stage_outbound_delivery(
        &self,
        staged: &StagedDeliverySeal,
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        let snapshot = staged
            .snapshot()
            .map_err(|_| DurableProviderError::InvalidInput)?;
        if snapshot.mode() != DeliveryChainMode::Sending
            || staged.sequence().checked_add(1) != Some(snapshot.counter())
        {
            return Err(DurableProviderError::InvalidInput);
        }
        self.run_atomic_savepoint(|| {
            self.stage_delivery_chain_snapshot(&snapshot)?;
            let queue_sequence =
                self.next_exact_sequence("cvt_outbox", &snapshot.conversation_generation())?;
            self.enqueue_outbox_exact(
                &snapshot.conversation_generation(),
                queue_sequence,
                staged.capsule().bytes(),
            )
        })
    }

    pub(crate) fn stage_inbound_delivery(
        &self,
        staged: &StagedDeliveryOpen,
        exact_bytes: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        let snapshot = staged
            .snapshot()
            .map_err(|_| DurableProviderError::InvalidInput)?;
        if snapshot.mode() != DeliveryChainMode::Receiving {
            return Err(DurableProviderError::InvalidInput);
        }
        self.run_atomic_savepoint(|| {
            self.stage_delivery_chain_snapshot(&snapshot)?;
            let queue_sequence =
                self.next_exact_sequence("cvt_inbox", &snapshot.conversation_generation())?;
            let object_id = self.record_inbox_exact(
                &snapshot.conversation_generation(),
                queue_sequence,
                exact_bytes,
            )?;
            if object_id != staged.receipt().ciphertext_hash() {
                return Err(DurableProviderError::Conflict);
            }
            Ok(object_id)
        })
    }

    pub(crate) fn enqueue_outbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        sequence: u64,
        exact_bytes: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        self.enqueue_exact("cvt_outbox", session_id, sequence, exact_bytes)
    }

    pub(crate) fn record_inbox_exact(
        &self,
        session_id: &[u8; SESSION_ID_BYTES],
        sequence: u64,
        exact_bytes: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        self.enqueue_exact("cvt_inbox", session_id, sequence, exact_bytes)
    }

    pub(crate) fn prepare(self) -> Result<PreparedDurableCommit<'a>, DurableProviderError> {
        self.prepare_inner(None)
    }

    pub(crate) fn prepare_with_fault(
        self,
        fault: CommitFaultPoint,
    ) -> Result<PreparedDurableCommit<'a>, DurableProviderError> {
        self.prepare_inner(Some(fault))
    }

    pub(crate) fn abort(mut self) -> Result<(), DurableProviderError> {
        if let Err(error) = self.provider.connection().execute_batch("ROLLBACK;") {
            self.provider.freeze();
            self.finished = true;
            return Err(error.into());
        }
        self.finished = true;
        Ok(())
    }

    fn prepare_inner(
        mut self,
        fault: Option<CommitFaultPoint>,
    ) -> Result<PreparedDurableCommit<'a>, DurableProviderError> {
        if let Err(error) = self.provider.validate_session_bindings() {
            self.provider.freeze();
            return Err(error);
        }
        let digests = compute_state_digests(self.provider.connection())?;
        if fault == Some(CommitFaultPoint::BeforeAnchor) {
            return Err(DurableProviderError::InjectedFault);
        }
        let next_generation = self
            .base_generation
            .checked_add(1)
            .filter(|generation| *generation <= i64::MAX as u64)
            .ok_or(DurableProviderError::GenerationExhausted)?;
        let anchor = AnchorRecord::new(next_generation, digests, self.provider.anchor_key())?;
        if let Err(error) = anchor.replace(self.provider.connection(), self.base_generation) {
            self.provider.freeze();
            return Err(error);
        }
        if fault == Some(CommitFaultPoint::AfterAnchorBeforePrepare) {
            return Err(DurableProviderError::InjectedFault);
        }
        self.finished = true;
        Ok(PreparedDurableCommit {
            provider: self.provider,
            anchor,
            finished: false,
        })
    }

    fn enqueue_exact(
        &self,
        table: &'static str,
        session_id: &[u8; SESSION_ID_BYTES],
        sequence: u64,
        exact_bytes: &[u8],
    ) -> Result<[u8; OBJECT_ID_BYTES], DurableProviderError> {
        if session_id.iter().all(|byte| *byte == 0)
            || exact_bytes.is_empty()
            || exact_bytes.len() > MAX_EXACT_OBJECT_BYTES
            || sequence > i64::MAX as u64
        {
            return Err(DurableProviderError::InvalidInput);
        }
        ensure_session_exists(self.provider, session_id)?;
        let object_id: [u8; OBJECT_ID_BYTES] = Sha256::digest(exact_bytes).into();
        let statements = exact_statements(table)?;

        let existing = self
            .provider
            .connection()
            .query_row(statements.by_id, params![session_id, object_id], |row| {
                Ok((row.get::<_, i64>(0)?, row.get::<_, Vec<u8>>(1)?))
            })
            .optional()?;
        if let Some((stored_sequence, stored_bytes)) = existing {
            if stored_sequence == sequence as i64 && stored_bytes == exact_bytes {
                return Ok(object_id);
            }
            return Err(DurableProviderError::Conflict);
        }

        let sequence_owner = self
            .provider
            .connection()
            .query_row(
                statements.by_sequence,
                params![session_id, sequence as i64],
                |row| row.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        if sequence_owner.is_some() {
            return Err(DurableProviderError::Conflict);
        }
        self.provider.connection().execute(
            statements.insert,
            params![session_id, object_id, sequence as i64, exact_bytes],
        )?;
        Ok(object_id)
    }

    fn run_atomic_savepoint<T>(
        &self,
        operation: impl FnOnce() -> Result<T, DurableProviderError>,
    ) -> Result<T, DurableProviderError> {
        self.provider
            .connection()
            .execute_batch("SAVEPOINT cvt_atomic_step;")?;
        match operation() {
            Ok(value) => {
                if let Err(error) = self
                    .provider
                    .connection()
                    .execute_batch("RELEASE cvt_atomic_step;")
                {
                    self.provider.freeze();
                    return Err(error.into());
                }
                Ok(value)
            }
            Err(error) => {
                let rollback = self
                    .provider
                    .connection()
                    .execute_batch("ROLLBACK TO cvt_atomic_step; RELEASE cvt_atomic_step;");
                if let Err(rollback_error) = rollback {
                    self.provider.freeze();
                    return Err(rollback_error.into());
                }
                Err(error)
            }
        }
    }

    fn next_exact_sequence(
        &self,
        table: &'static str,
        session_id: &[u8; SESSION_ID_BYTES],
    ) -> Result<u64, DurableProviderError> {
        let sql = match table {
            "cvt_outbox" => {
                "SELECT coalesce(max(sequence), -1) FROM cvt_outbox WHERE session_id=?1;"
            }
            "cvt_inbox" => "SELECT coalesce(max(sequence), -1) FROM cvt_inbox WHERE session_id=?1;",
            _ => return Err(DurableProviderError::InvalidInput),
        };
        let current =
            self.provider
                .connection()
                .query_row(sql, [session_id.as_slice()], |row| row.get::<_, i64>(0))?;
        current
            .checked_add(1)
            .and_then(|value| u64::try_from(value).ok())
            .ok_or(DurableProviderError::GenerationExhausted)
    }
}

pub(crate) struct PreparedDurableCommit<'a> {
    provider: &'a DurableOpenMlsProvider,
    anchor: AnchorRecord,
    finished: bool,
}

impl<'a> PreparedDurableCommit<'a> {
    pub(crate) fn receipt(&self) -> DurableCommitReceipt {
        self.anchor.receipt()
    }

    pub(crate) fn commit_database(
        mut self,
        staged_checkpoint: DurableCheckpointJournal,
    ) -> Result<DatabaseCommittedDurableCommit<'a>, DurableProviderError> {
        let receipt = self.receipt();
        if staged_checkpoint.committed() != self.provider.trusted_checkpoint()
            || staged_checkpoint.pending() != Some(receipt)
        {
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        if self.provider.connection().execute_batch("COMMIT;").is_err() {
            let _ = self.provider.connection().execute_batch("ROLLBACK;");
            self.provider.freeze();
            self.finished = true;
            return Err(DurableProviderError::CheckpointStoreIndeterminate);
        }
        self.finished = true;
        self.provider.mark_database_commit_pending(receipt)?;
        Ok(DatabaseCommittedDurableCommit {
            provider: self.provider,
            receipt,
            finished: false,
        })
    }

    pub(crate) fn abort_before_checkpoint(mut self) -> Result<(), DurableProviderError> {
        let result = self.provider.connection().execute_batch("ROLLBACK;");
        self.finished = true;
        if let Err(error) = result {
            self.provider.freeze();
            return Err(error.into());
        }
        Ok(())
    }
}

impl Drop for PreparedDurableCommit<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        let _ = self.provider.connection().execute_batch("ROLLBACK;");
        self.provider.freeze();
    }
}

pub(crate) struct DatabaseCommittedDurableCommit<'a> {
    provider: &'a DurableOpenMlsProvider,
    receipt: DurableCommitReceipt,
    finished: bool,
}

impl DatabaseCommittedDurableCommit<'_> {
    pub(crate) fn finalize_after_checkpoint_promotion(
        mut self,
        settled_checkpoint: DurableCheckpointJournal,
    ) -> Result<DurableCommitReceipt, DurableProviderError> {
        let result = self
            .provider
            .finalize_database_commit(self.receipt, settled_checkpoint);
        self.finished = true;
        result.map(|()| self.receipt)
    }
}

impl Drop for DatabaseCommittedDurableCommit<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.provider.freeze();
        }
    }
}

impl Drop for DurableProviderTransaction<'_> {
    fn drop(&mut self) {
        if !self.finished
            && !self.provider.connection().is_autocommit()
            && self
                .provider
                .connection()
                .execute_batch("ROLLBACK;")
                .is_err()
        {
            self.provider.freeze();
        }
    }
}

fn ensure_session_exists(
    provider: &DurableOpenMlsProvider,
    session_id: &[u8; SESSION_ID_BYTES],
) -> Result<(), DurableProviderError> {
    let exists: i64 = provider.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM cvt_session_snapshots WHERE session_id=?1);",
        [session_id.as_slice()],
        |row| row.get(0),
    )?;
    if exists == 1 {
        Ok(())
    } else {
        Err(DurableProviderError::Conflict)
    }
}

fn load_session_snapshot(
    provider: &DurableOpenMlsProvider,
    session_id: &[u8; SESSION_ID_BYTES],
) -> Result<MlsSessionSnapshot, DurableProviderError> {
    let bytes = provider
        .connection()
        .query_row(
            "SELECT snapshot FROM cvt_session_snapshots WHERE session_id=?1;",
            [session_id.as_slice()],
            |row| row.get::<_, Vec<u8>>(0),
        )
        .optional()?
        .ok_or(DurableProviderError::Conflict)?;
    MlsSessionSnapshot::decode(&bytes).map_err(|_| DurableProviderError::Integrity)
}

struct ExactStatements {
    by_id: &'static str,
    by_sequence: &'static str,
    insert: &'static str,
}

fn exact_statements(table: &'static str) -> Result<ExactStatements, DurableProviderError> {
    match table {
        "cvt_outbox" => Ok(ExactStatements {
            by_id: "SELECT sequence, exact_bytes FROM cvt_outbox \
                    WHERE session_id=?1 AND object_id=?2;",
            by_sequence: "SELECT object_id FROM cvt_outbox \
                          WHERE session_id=?1 AND sequence=?2;",
            insert: "INSERT INTO cvt_outbox(session_id, object_id, sequence, exact_bytes) \
                     VALUES (?1, ?2, ?3, ?4);",
        }),
        "cvt_inbox" => Ok(ExactStatements {
            by_id: "SELECT sequence, exact_bytes FROM cvt_inbox \
                    WHERE session_id=?1 AND object_id=?2;",
            by_sequence: "SELECT object_id FROM cvt_inbox \
                          WHERE session_id=?1 AND sequence=?2;",
            insert: "INSERT INTO cvt_inbox(session_id, object_id, sequence, exact_bytes) \
                     VALUES (?1, ?2, ?3, ?4);",
        }),
        _ => Err(DurableProviderError::InvalidInput),
    }
}
