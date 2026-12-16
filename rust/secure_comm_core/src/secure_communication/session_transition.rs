//! Semantic validation for one durable MLS metadata transition.
//!
//! Snapshot shape validation is necessary but insufficient at a transaction
//! boundary: two individually valid snapshots can still describe an illegal
//! phase jump, rollback, or substituted pending Commit. This module accepts
//! only transitions produced by one state-machine operation.

use super::control::BootstrapAckV1;
use super::error::{SecureCommunicationError, SecureResult};
use super::session_state::{MlsSessionPhase, MlsSessionSnapshot, MlsSessionState};

impl MlsSessionSnapshot {
    /// Verifies that `candidate` is the result of at most one durable session
    /// state-machine operation. This rejects validly encoded snapshots that
    /// skip an acknowledgement barrier or substitute commit metadata.
    pub fn validate_successor(&self, candidate: &Self) -> SecureResult {
        let current = MlsSessionState::from_snapshot(self.clone())?;
        let candidate = MlsSessionState::from_snapshot(candidate.clone())?;
        validate_session_transition(&current, &candidate)
    }
}

pub(crate) fn validate_session_transition(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    MlsSessionState::from_snapshot(current_snapshot.clone())?;
    MlsSessionState::from_snapshot(candidate_snapshot.clone())?;
    validate_identity(&current_snapshot, &candidate_snapshot)?;

    if candidate_snapshot.epoch() < current_snapshot.epoch() {
        return Err(SecureCommunicationError::RollbackDetected);
    }
    if candidate_snapshot.epoch() > current_snapshot.epoch()
        && current_snapshot.epoch().checked_add(1) != Some(candidate_snapshot.epoch())
    {
        return Err(SecureCommunicationError::OutOfWindow);
    }
    if current_snapshot == candidate_snapshot {
        return Ok(());
    }
    if candidate_snapshot.phase() == MlsSessionPhase::Frozen {
        return validate_freeze(current, candidate);
    }
    if current_snapshot.phase() == MlsSessionPhase::Frozen {
        return Err(SecureCommunicationError::Conflict);
    }

    match (current_snapshot.phase(), candidate_snapshot.phase()) {
        (MlsSessionPhase::PendingBootstrap, MlsSessionPhase::BootstrapAwaitingAck) => {
            validate_bootstrap_preparation(current, candidate)
        }
        (MlsSessionPhase::BootstrapAwaitingAck, MlsSessionPhase::BootstrapAwaitingAck) => {
            validate_bootstrap_ack_binding(current, candidate)
        }
        (MlsSessionPhase::BootstrapAwaitingAck, MlsSessionPhase::Active) => {
            validate_bootstrap_activation(current, candidate)
        }
        (MlsSessionPhase::Active, MlsSessionPhase::Active) => {
            validate_one_application_message(current, candidate)
        }
        (MlsSessionPhase::Active, MlsSessionPhase::CommitPending) => {
            validate_local_commit_preparation(current, candidate)
        }
        (MlsSessionPhase::Active, MlsSessionPhase::CommitAwaitingAck) => {
            validate_remote_commit_merge(current, candidate)
        }
        (MlsSessionPhase::CommitPending, MlsSessionPhase::CommitAwaitingAck) => {
            validate_local_commit_merge(current, candidate)
        }
        (MlsSessionPhase::CommitAwaitingAck, MlsSessionPhase::CommitAwaitingAck) => {
            validate_commit_ack_binding(current, candidate)
        }
        (MlsSessionPhase::CommitAwaitingAck, MlsSessionPhase::Active) => {
            validate_commit_completion(current, candidate)
        }
        _ => Err(SecureCommunicationError::Conflict),
    }
}

fn validate_identity(current: &MlsSessionSnapshot, candidate: &MlsSessionSnapshot) -> SecureResult {
    if candidate.conversation_generation() != current.conversation_generation()
        || candidate.local_certificate_hash() != current.local_certificate_hash()
        || candidate.peer_certificate_hash() != current.peer_certificate_hash()
    {
        return Err(SecureCommunicationError::Conflict);
    }
    Ok(())
}

fn validate_freeze(current: &MlsSessionState, candidate: &MlsSessionState) -> SecureResult {
    let mut expected = copy_state(current)?;
    expected.freeze();
    require_exact(&expected, candidate)
}

fn validate_bootstrap_preparation(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let snapshot = candidate.snapshot();
    let digest = snapshot
        .bootstrap_digest()
        .ok_or(SecureCommunicationError::Conflict)?;
    let mut expected = copy_state(current)?;
    expected.mark_bootstrap_prepared_with_transcript(digest, snapshot.transcript_hash())?;
    require_exact(&expected, candidate)
}

fn validate_bootstrap_ack_binding(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let candidate_snapshot = candidate.snapshot();
    let ciphertext_digest = candidate_snapshot
        .bootstrap_ack_ciphertext_digest()
        .ok_or(SecureCommunicationError::Conflict)?;
    let ack = bootstrap_ack(current.snapshot())?;
    let mut expected = copy_state(current)?;
    expected.bind_bootstrap_ack_ciphertext(&ack, ciphertext_digest)?;
    require_exact(&expected, candidate)
}

fn validate_bootstrap_activation(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    let bundle_digest = current_snapshot
        .bootstrap_digest()
        .ok_or(SecureCommunicationError::Conflict)?;

    let mut expected = copy_state(current)?;
    if expected
        .acknowledge_bootstrap(bundle_digest, candidate_snapshot.transcript_hash())
        .is_ok()
        && expected.snapshot() == candidate_snapshot
    {
        return Ok(());
    }

    let ack = bootstrap_ack(current_snapshot.clone())?;
    if let Some(ciphertext_digest) = candidate_snapshot.bootstrap_ack_ciphertext_digest() {
        let mut expected = copy_state(current)?;
        if expected
            .accept_bootstrap_ack(&ack, ciphertext_digest)
            .is_ok()
            && expected.snapshot() == candidate_snapshot
        {
            return Ok(());
        }
    }
    if let Some(ciphertext_digest) = current_snapshot.bootstrap_ack_ciphertext_digest() {
        let mut expected = copy_state(current)?;
        if expected
            .confirm_bootstrap_ack_enqueued(
                &ack,
                ciphertext_digest,
                candidate_snapshot.last_update_slot(),
            )
            .is_ok()
            && expected.snapshot() == candidate_snapshot
        {
            return Ok(());
        }
    }
    Err(SecureCommunicationError::Conflict)
}

fn validate_one_application_message(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let mut expected = copy_state(current)?;
    expected.note_application_message()?;
    require_exact(&expected, candidate)
}

fn validate_local_commit_preparation(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    let pending_digest = candidate_snapshot
        .pending_commit_digest()
        .ok_or(SecureCommunicationError::Conflict)?;
    require(
        current.local_is_coordinator()
            && candidate.pending_commit_is_local() == Some(true)
            && candidate_snapshot.epoch() == current_snapshot.epoch()
            && candidate_snapshot.transcript_hash() == current_snapshot.transcript_hash()
            && candidate_snapshot.application_count() == current_snapshot.application_count()
            && candidate_snapshot.last_update_slot() == current_snapshot.last_update_slot()
            && candidate_snapshot.bootstrap_ack_ciphertext_digest()
                == current_snapshot.bootstrap_ack_ciphertext_digest()
            && candidate_snapshot.last_commit_digest() == current_snapshot.last_commit_digest()
            && candidate_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_none()
            && current_snapshot.last_commit_digest() != Some(pending_digest),
    )
}

fn validate_remote_commit_merge(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    let pending_digest = candidate_snapshot
        .pending_commit_digest()
        .ok_or(SecureCommunicationError::Conflict)?;
    require(
        !current.local_is_coordinator()
            && candidate.pending_commit_is_local() == Some(false)
            && current_snapshot.epoch().checked_add(1) == Some(candidate_snapshot.epoch())
            && candidate_snapshot.transcript_hash() != current_snapshot.transcript_hash()
            && candidate_snapshot.application_count() == current_snapshot.application_count()
            && candidate_snapshot.last_update_slot() == current_snapshot.last_update_slot()
            && candidate_snapshot.bootstrap_ack_ciphertext_digest()
                == current_snapshot.bootstrap_ack_ciphertext_digest()
            && candidate_snapshot.last_commit_digest() == current_snapshot.last_commit_digest()
            && candidate_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_none()
            && current_snapshot.last_commit_digest() != Some(pending_digest),
    )
}

fn validate_local_commit_merge(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    require(
        current.pending_commit_is_local() == Some(true)
            && candidate.pending_commit_is_local() == Some(true)
            && candidate_snapshot.pending_commit_digest()
                == current_snapshot.pending_commit_digest()
            && candidate_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_none()
            && current_snapshot.epoch().checked_add(1) == Some(candidate_snapshot.epoch())
            && candidate_snapshot.transcript_hash() != current_snapshot.transcript_hash()
            && candidate_snapshot.application_count() == 0
            && candidate_snapshot.last_update_slot() >= current_snapshot.last_update_slot()
            && candidate_snapshot.bootstrap_ack_ciphertext_digest()
                == current_snapshot.bootstrap_ack_ciphertext_digest()
            && candidate_snapshot.last_commit_digest() == current_snapshot.last_commit_digest(),
    )
}

fn validate_commit_ack_binding(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    require(
        current.pending_commit_is_local() == Some(false)
            && candidate.pending_commit_is_local() == Some(false)
            && current_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_none()
            && candidate_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_some()
            && candidate_snapshot.epoch() == current_snapshot.epoch()
            && candidate_snapshot.transcript_hash() == current_snapshot.transcript_hash()
            && candidate_snapshot.application_count() == current_snapshot.application_count()
            && candidate_snapshot.last_update_slot() == current_snapshot.last_update_slot()
            && candidate_snapshot.bootstrap_ack_ciphertext_digest()
                == current_snapshot.bootstrap_ack_ciphertext_digest()
            && candidate_snapshot.pending_commit_digest()
                == current_snapshot.pending_commit_digest()
            && candidate_snapshot.last_commit_digest() == current_snapshot.last_commit_digest(),
    )
}

fn validate_commit_completion(
    current: &MlsSessionState,
    candidate: &MlsSessionState,
) -> SecureResult {
    let current_snapshot = current.snapshot();
    let candidate_snapshot = candidate.snapshot();
    let pending_digest = current_snapshot
        .pending_commit_digest()
        .ok_or(SecureCommunicationError::Conflict)?;
    let common = candidate_snapshot.epoch() == current_snapshot.epoch()
        && candidate_snapshot.transcript_hash() == current_snapshot.transcript_hash()
        && candidate_snapshot.bootstrap_ack_ciphertext_digest()
            == current_snapshot.bootstrap_ack_ciphertext_digest()
        && candidate_snapshot.pending_commit_digest().is_none()
        && candidate_snapshot.last_commit_digest() == Some(pending_digest);
    let owner_specific = match current.pending_commit_is_local() {
        Some(true) => {
            current_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_none()
                && candidate_snapshot.application_count() == current_snapshot.application_count()
                && candidate_snapshot.last_update_slot() == current_snapshot.last_update_slot()
        }
        Some(false) => {
            current_snapshot
                .pending_commit_ack_ciphertext_digest()
                .is_some()
                && candidate_snapshot.application_count() == 0
                && candidate_snapshot.last_update_slot() >= current_snapshot.last_update_slot()
        }
        None => false,
    };
    require(common && owner_specific)
}

fn bootstrap_ack(snapshot: MlsSessionSnapshot) -> SecureResult<BootstrapAckV1> {
    Ok(BootstrapAckV1 {
        epoch: snapshot.epoch(),
        bundle_digest: snapshot
            .bootstrap_digest()
            .ok_or(SecureCommunicationError::Conflict)?,
        transcript_hash: snapshot.transcript_hash(),
    })
}

fn copy_state(state: &MlsSessionState) -> SecureResult<MlsSessionState> {
    MlsSessionState::from_snapshot(state.snapshot())
}

fn require_exact(expected: &MlsSessionState, candidate: &MlsSessionState) -> SecureResult {
    require(expected.snapshot() == candidate.snapshot())
}

fn require(condition: bool) -> SecureResult {
    if condition {
        Ok(())
    } else {
        Err(SecureCommunicationError::Conflict)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::{CommitAckV1, MlsCommitOutput, MlsHandshakeMessage};

    fn pending(local: u8, peer: u8) -> MlsSessionState {
        MlsSessionState::new([1; 16], [local; 32], [peer; 32], 0, 5).unwrap()
    }

    fn active(local: u8, peer: u8) -> MlsSessionState {
        let mut state = pending(local, peer);
        state
            .mark_bootstrap_prepared_with_transcript([4; 32], [5; 32])
            .unwrap();
        state.acknowledge_bootstrap([4; 32], [5; 32]).unwrap();
        state
    }

    #[test]
    fn validates_each_bootstrap_barrier_but_rejects_a_skipped_barrier() {
        let initial = pending(2, 3);
        let mut awaiting = copy_state(&initial).unwrap();
        awaiting
            .mark_bootstrap_prepared_with_transcript([4; 32], [5; 32])
            .unwrap();
        validate_session_transition(&initial, &awaiting).unwrap();

        let mut active = copy_state(&awaiting).unwrap();
        active.acknowledge_bootstrap([4; 32], [5; 32]).unwrap();
        validate_session_transition(&awaiting, &active).unwrap();
        assert_eq!(
            validate_session_transition(&initial, &active),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn application_counter_advances_once_per_transaction() {
        let current = active(2, 3);
        let mut candidate = copy_state(&current).unwrap();
        candidate.note_application_message().unwrap();
        validate_session_transition(&current, &candidate).unwrap();

        candidate.note_application_message().unwrap();
        assert_eq!(
            validate_session_transition(&current, &candidate),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn validates_local_commit_barriers() {
        let current = active(2, 3);
        assert!(current.local_is_coordinator());
        let mut prepared = copy_state(&current).unwrap();
        let ticket = prepared
            .prepare_local_commit(MlsHandshakeMessage::new(b"commit").unwrap())
            .unwrap();
        validate_session_transition(&current, &prepared).unwrap();

        let before_merge = copy_state(&prepared).unwrap();
        prepared
            .merge_local_commit_after_enqueue(&ticket, MlsCommitOutput::new(1, [7; 32]).unwrap(), 9)
            .unwrap();
        validate_session_transition(&before_merge, &prepared).unwrap();

        let before_ack = copy_state(&prepared).unwrap();
        prepared
            .accept_commit_ack(&CommitAckV1 {
                epoch: 1,
                commit_digest: ticket.digest(),
                transcript_hash: [7; 32],
            })
            .unwrap();
        validate_session_transition(&before_ack, &prepared).unwrap();
    }

    #[test]
    fn commit_merge_rejects_an_unchanged_transcript() {
        let current = active(2, 3);
        let mut prepared = copy_state(&current).unwrap();
        let ticket = prepared
            .prepare_local_commit(MlsHandshakeMessage::new(b"commit").unwrap())
            .unwrap();

        assert_eq!(
            prepared.merge_local_commit_after_enqueue(
                &ticket,
                MlsCommitOutput::new(1, current.snapshot().transcript_hash()).unwrap(),
                9,
            ),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn frozen_state_is_terminal_and_immutable() {
        let live = active(2, 3);
        let mut frozen = copy_state(&live).unwrap();
        frozen.freeze();
        validate_session_transition(&live, &frozen).unwrap();
        assert_eq!(
            validate_session_transition(&frozen, &live),
            Err(SecureCommunicationError::Conflict)
        );

        let mut mutated = copy_state(&live).unwrap();
        mutated.note_application_message().unwrap();
        mutated.freeze();
        assert_eq!(
            validate_session_transition(&frozen, &mutated),
            Err(SecureCommunicationError::Conflict)
        );
    }
}
