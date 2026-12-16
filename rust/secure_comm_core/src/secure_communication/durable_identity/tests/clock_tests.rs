use super::*;

#[test]
fn clock_floor_survives_restart_and_equal_observations_do_not_publish() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let recovery = recovery_key();
    let mut registry = DurableIdentityRegistry::create_with_barrier(
        &directory.0,
        key(),
        anchor.clone(),
        &recovery,
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    registry.observe_time_slot(80).unwrap();
    let checkpoint = registry.anchor();
    registry.observe_time_slot(80).unwrap();
    assert_eq!(registry.anchor(), checkpoint);
    // Even an expiry/not-found failure records the later observation first.
    assert!(registry.recover_invitation(&[1; 16], 90).is_err());
    drop(registry);
    let mut registry = DurableIdentityRegistry::recover_with_barrier(
        &directory.0,
        key(),
        anchor,
        &recovery,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    assert_eq!(
        registry.observe_time_slot(89),
        Err(SecureCommunicationError::RollbackDetected)
    );
    registry.observe_time_slot(90).unwrap();
}

#[test]
fn failed_clock_publication_cannot_admit_an_operation() {
    let directory = TempDirectory::new();
    let anchor = RejectingAnchor::default();
    let mut registry = DurableIdentityRegistry::create_with_barrier(
        &directory.0,
        key(),
        anchor.clone(),
        &recovery_key(),
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    registry.observe_time_slot(20).unwrap();
    anchor.set_reject_writes(true);
    assert!(registry.observe_time_slot(21).is_err());
    assert!(registry.recover_invitation(&[1; 16], 21).is_err());
}
