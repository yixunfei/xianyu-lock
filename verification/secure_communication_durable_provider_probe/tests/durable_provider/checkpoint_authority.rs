use super::*;

#[test]
fn active_transaction_cannot_publish_after_coordinator_is_frozen() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let before = coordinator.checkpoint();
    let active = coordinator.begin_transaction().unwrap();
    store.script_read(CheckpointReadBehavior::Unavailable);
    assert!(coordinator.begin_transaction().is_err());
    assert!(matches!(active.commit(), Err(DurableProviderError::Frozen)));
    assert_eq!(store.journal(), Some(before));
    drop(coordinator);
    assert_eq!(recover_provider(&database, store).checkpoint(), before);
}

#[test]
fn cached_checkpoint_cannot_authorize_reads_when_host_authority_is_lost() {
    for fault in [
        CheckpointReadBehavior::Unavailable,
        CheckpointReadBehavior::Corrupt,
    ] {
        let database = TempDatabase::new();
        let (coordinator, store) = initialize_provider(&database);
        let receipt = bootstrap_group(&coordinator).receipt;
        let before = store.journal();
        store.script_read(fault);
        assert!(coordinator.begin_transaction().is_err());
        assert!(coordinator.provider().is_frozen());
        assert_eq!(store.journal(), before);
        assert!(matches!(
            coordinator.begin_transaction(),
            Err(DurableProviderError::Frozen)
        ));
        drop(coordinator);
        let recovered = recover_provider(&database, store);
        assert_eq!(recovered.checkpoint().committed(), receipt);
    }
}

#[test]
fn stale_coordinator_rejects_external_pending_checkpoint_without_publishing() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let old = coordinator.checkpoint();
    let receipt = bootstrap_group(&coordinator).receipt;
    let pending = old.stage_pending(receipt).unwrap();
    store.state.borrow_mut().value = Some(pending.encode());
    assert!(matches!(
        coordinator.begin_transaction(),
        Err(DurableProviderError::CheckpointTransitionConflict)
    ));
    assert!(coordinator.provider().is_frozen());
    assert_eq!(store.journal(), Some(pending));
    drop(coordinator);
    let recovered = recover_provider(&database, store);
    assert_eq!(recovered.checkpoint().committed(), receipt);
    assert_eq!(
        recovered.recovery_action(),
        DurableCheckpointRecoveryAction::PromoteCommittedPending
    );
}
