use crate::{DURABLE_COMMIT_RECEIPT_BYTES, DurableCommitReceipt, DurableProviderError};

const CHECKPOINT_JOURNAL_MAGIC: &[u8; 8] = b"CVTCPJ01";
const CHECKPOINT_STATE_OFFSET: usize = 8;
const CHECKPOINT_RESERVED_START: usize = 9;
const CHECKPOINT_COMMITTED_START: usize = 16;
const CHECKPOINT_PENDING_START: usize = CHECKPOINT_COMMITTED_START + DURABLE_COMMIT_RECEIPT_BYTES;
const CHECKPOINT_RESERVED_TAIL_START: usize =
    CHECKPOINT_PENDING_START + DURABLE_COMMIT_RECEIPT_BYTES;

pub const DURABLE_CHECKPOINT_JOURNAL_BYTES: usize = 136;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableDatabaseInspection {
    receipt: DurableCommitReceipt,
}

impl DurableDatabaseInspection {
    pub(crate) fn new(receipt: DurableCommitReceipt) -> Self {
        Self { receipt }
    }

    pub fn generation(&self) -> u64 {
        self.receipt.generation()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableCheckpointJournal {
    committed: DurableCommitReceipt,
    pending: Option<DurableCommitReceipt>,
}

impl DurableCheckpointJournal {
    pub fn new(committed: DurableCommitReceipt) -> Self {
        Self {
            committed,
            pending: None,
        }
    }

    pub fn decode(encoded: &[u8]) -> Result<Self, DurableProviderError> {
        if encoded.len() != DURABLE_CHECKPOINT_JOURNAL_BYTES
            || &encoded[..8] != CHECKPOINT_JOURNAL_MAGIC
            || encoded[CHECKPOINT_RESERVED_START..CHECKPOINT_COMMITTED_START]
                .iter()
                .any(|byte| *byte != 0)
            || encoded[CHECKPOINT_RESERVED_TAIL_START..]
                .iter()
                .any(|byte| *byte != 0)
        {
            return Err(DurableProviderError::CheckpointJournalCorrupt);
        }
        let committed =
            decode_receipt(&encoded[CHECKPOINT_COMMITTED_START..CHECKPOINT_PENDING_START])?;
        let pending_bytes = &encoded[CHECKPOINT_PENDING_START..CHECKPOINT_RESERVED_TAIL_START];
        let pending = match encoded[CHECKPOINT_STATE_OFFSET] {
            0 if pending_bytes.iter().all(|byte| *byte == 0) => None,
            1 => Some(decode_receipt(pending_bytes)?),
            _ => return Err(DurableProviderError::CheckpointJournalCorrupt),
        };
        Self::from_parts(committed, pending)
            .map_err(|_| DurableProviderError::CheckpointJournalCorrupt)
    }

    pub fn encode(&self) -> [u8; DURABLE_CHECKPOINT_JOURNAL_BYTES] {
        let mut encoded = [0_u8; DURABLE_CHECKPOINT_JOURNAL_BYTES];
        encoded[..8].copy_from_slice(CHECKPOINT_JOURNAL_MAGIC);
        encoded[CHECKPOINT_COMMITTED_START..CHECKPOINT_PENDING_START]
            .copy_from_slice(&self.committed.encode());
        if let Some(pending) = self.pending {
            encoded[CHECKPOINT_STATE_OFFSET] = 1;
            encoded[CHECKPOINT_PENDING_START..CHECKPOINT_RESERVED_TAIL_START]
                .copy_from_slice(&pending.encode());
        }
        encoded
    }

    pub fn committed(&self) -> DurableCommitReceipt {
        self.committed
    }

    pub fn pending(&self) -> Option<DurableCommitReceipt> {
        self.pending
    }

    pub fn stage_pending(self, next: DurableCommitReceipt) -> Result<Self, DurableProviderError> {
        if self.pending.is_some() {
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        Self::from_parts(self.committed, Some(next))
            .map_err(|_| DurableProviderError::CheckpointTransitionConflict)
    }

    pub fn clear_pending(
        self,
        expected: DurableCommitReceipt,
    ) -> Result<Self, DurableProviderError> {
        if self.pending != Some(expected) {
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        Ok(Self::new(self.committed))
    }

    pub fn promote_pending(
        self,
        expected: DurableCommitReceipt,
    ) -> Result<Self, DurableProviderError> {
        if self.pending != Some(expected) {
            return Err(DurableProviderError::CheckpointTransitionConflict);
        }
        Ok(Self::new(expected))
    }

    pub fn reconcile(
        self,
        database: DurableDatabaseInspection,
    ) -> Result<DurableCheckpointRecovery, DurableProviderError> {
        let database = database.receipt;
        if database == self.committed {
            let (action, settled) = match self.pending {
                Some(pending) => (
                    DurableCheckpointRecoveryAction::ClearUncommittedPending,
                    self.clear_pending(pending)?,
                ),
                None => (DurableCheckpointRecoveryAction::Current, self),
            };
            return Ok(DurableCheckpointRecovery::new(action, self, settled));
        }
        if self.pending == Some(database) {
            return Ok(DurableCheckpointRecovery::new(
                DurableCheckpointRecoveryAction::PromoteCommittedPending,
                self,
                self.promote_pending(database)?,
            ));
        }
        classify_mismatch(database, self.committed, self.pending)
    }

    fn from_parts(
        committed: DurableCommitReceipt,
        pending: Option<DurableCommitReceipt>,
    ) -> Result<Self, DurableProviderError> {
        if let Some(pending) = pending {
            let expected_generation = committed
                .generation()
                .checked_add(1)
                .ok_or(DurableProviderError::GenerationExhausted)?;
            if pending.generation() != expected_generation {
                return Err(DurableProviderError::Conflict);
            }
        }
        Ok(Self { committed, pending })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DurableCheckpointRecoveryAction {
    Current,
    ClearUncommittedPending,
    PromoteCommittedPending,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DurableCheckpointRecovery {
    action: DurableCheckpointRecoveryAction,
    observed: DurableCheckpointJournal,
    settled: DurableCheckpointJournal,
}

impl DurableCheckpointRecovery {
    fn new(
        action: DurableCheckpointRecoveryAction,
        observed: DurableCheckpointJournal,
        settled: DurableCheckpointJournal,
    ) -> Self {
        Self {
            action,
            observed,
            settled,
        }
    }

    pub fn action(&self) -> DurableCheckpointRecoveryAction {
        self.action
    }

    pub fn requires_compare_and_swap(&self) -> bool {
        self.observed != self.settled
    }

    pub fn observed(&self) -> DurableCheckpointJournal {
        self.observed
    }

    pub fn settled(&self) -> DurableCheckpointJournal {
        self.settled
    }
}

fn decode_receipt(encoded: &[u8]) -> Result<DurableCommitReceipt, DurableProviderError> {
    DurableCommitReceipt::decode(encoded)
        .map_err(|_| DurableProviderError::CheckpointJournalCorrupt)
}

fn classify_mismatch(
    database: DurableCommitReceipt,
    committed: DurableCommitReceipt,
    pending: Option<DurableCommitReceipt>,
) -> Result<DurableCheckpointRecovery, DurableProviderError> {
    if database.generation() < committed.generation() {
        return Err(DurableProviderError::RollbackDetected);
    }
    if database.generation() == committed.generation()
        || pending.is_some_and(|receipt| receipt.generation() == database.generation())
    {
        return Err(DurableProviderError::ForkDetected);
    }
    Err(DurableProviderError::TrustedCheckpointMismatch)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(generation: u64, marker: u8) -> DurableCommitReceipt {
        DurableCommitReceipt::from_trusted_parts(generation, [marker; 32]).unwrap()
    }

    fn inspect(receipt: DurableCommitReceipt) -> DurableDatabaseInspection {
        DurableDatabaseInspection::new(receipt)
    }

    #[test]
    fn journal_encoding_is_canonical_and_bounded_for_the_platform_store() {
        let committed = receipt(7, 0x11);
        let pending = receipt(8, 0x22);
        let current = DurableCheckpointJournal::new(committed);
        let staged = current.stage_pending(pending).unwrap();

        for journal in [current, staged] {
            let encoded = journal.encode();
            assert_eq!(encoded.len(), 136);
            assert_eq!(DurableCheckpointJournal::decode(&encoded).unwrap(), journal);
        }

        let mut noncanonical = current.encode();
        noncanonical[CHECKPOINT_PENDING_START] = 1;
        assert!(matches!(
            DurableCheckpointJournal::decode(&noncanonical),
            Err(DurableProviderError::CheckpointJournalCorrupt)
        ));
        let mut reserved_tail = current.encode();
        reserved_tail[CHECKPOINT_RESERVED_TAIL_START] = 1;
        assert!(matches!(
            DurableCheckpointJournal::decode(&reserved_tail),
            Err(DurableProviderError::CheckpointJournalCorrupt)
        ));
        let mut trailing = staged.encode().to_vec();
        trailing.push(0);
        assert!(matches!(
            DurableCheckpointJournal::decode(&trailing),
            Err(DurableProviderError::CheckpointJournalCorrupt)
        ));
    }

    #[test]
    fn pending_recovery_selects_only_the_exact_committed_database_state() {
        let committed = receipt(3, 0x31);
        let pending = receipt(4, 0x42);
        let journal = DurableCheckpointJournal::new(committed)
            .stage_pending(pending)
            .unwrap();

        let clear = journal.reconcile(inspect(committed)).unwrap();
        assert_eq!(
            clear.action(),
            DurableCheckpointRecoveryAction::ClearUncommittedPending
        );
        assert!(clear.requires_compare_and_swap());
        assert_eq!(clear.settled(), DurableCheckpointJournal::new(committed));

        let promote = journal.reconcile(inspect(pending)).unwrap();
        assert_eq!(
            promote.action(),
            DurableCheckpointRecoveryAction::PromoteCommittedPending
        );
        assert!(promote.requires_compare_and_swap());
        assert_eq!(promote.settled(), DurableCheckpointJournal::new(pending));
    }

    #[test]
    fn recovery_rejects_rollback_fork_and_unproven_advance() {
        let old = receipt(4, 0x10);
        let committed = receipt(5, 0x20);
        let committed_fork = receipt(5, 0x21);
        let pending = receipt(6, 0x30);
        let pending_fork = receipt(6, 0x31);
        let ahead = receipt(7, 0x40);
        let current = DurableCheckpointJournal::new(committed);
        let staged = current.stage_pending(pending).unwrap();

        assert!(matches!(
            current.reconcile(inspect(old)),
            Err(DurableProviderError::RollbackDetected)
        ));
        assert!(matches!(
            current.reconcile(inspect(committed_fork)),
            Err(DurableProviderError::ForkDetected)
        ));
        assert!(matches!(
            current.reconcile(inspect(pending)),
            Err(DurableProviderError::TrustedCheckpointMismatch)
        ));
        assert!(matches!(
            staged.reconcile(inspect(pending_fork)),
            Err(DurableProviderError::ForkDetected)
        ));
        assert!(matches!(
            staged.reconcile(inspect(ahead)),
            Err(DurableProviderError::TrustedCheckpointMismatch)
        ));
    }
}
