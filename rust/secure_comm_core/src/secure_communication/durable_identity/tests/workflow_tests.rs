use super::*;
use crate::secure_communication::{DurableWorkflowEntry, PairingConfirmation};

#[path = "public_card_workflow_tests.rs"]
mod public_cards;

fn pending() -> DurableWorkflowEntry {
    DurableWorkflowEntry {
        conversation_generation: [1; 16],
        admission_id: [2; 16],
        role: 1,
        database_path: "L:/private/session.db".to_owned(),
        command_id: [3; 16],
        operation: 5,
        request_digest: [4; 32],
        base_receipt: [5; 48],
        completed: false,
        aborted: false,
    }
}

#[test]
fn pending_workflow_survives_restart_and_blocks_substitution_and_new_commands() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let recovery = recovery_key();
    let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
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
    registry.begin_workflow_command(pending()).unwrap();
    let committed = registry.anchor();
    registry.begin_workflow_command(pending()).unwrap();
    assert_eq!(registry.anchor(), committed);
    let mut alternate = pending();
    alternate.conversation_generation = [10; 16];
    alternate.database_path.push('x');
    assert_eq!(
        registry.begin_workflow_command(alternate),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(registry.anchor(), committed);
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
    let entry = registry.workflow_at(0, 0).unwrap().unwrap();
    assert!(entry == pending());
    for field in 0..4 {
        let mut changed = pending();
        match field {
            0 => changed.command_id = [7; 16],
            1 => changed.request_digest = [8; 32],
            2 => changed.database_path.push('x'),
            _ => changed.admission_id = [9; 16],
        }
        assert_eq!(
            registry.begin_workflow_command(changed),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(registry.anchor(), committed);
    }
    registry
        .complete_workflow_command(&[1; 16], &[9; 16])
        .unwrap();
    assert_eq!(registry.anchor(), committed);
    registry
        .complete_workflow_command(&[1; 16], &[3; 16])
        .unwrap();
    assert!(matches!(
        registry.workflow_at(1, committed.generation),
        Err(SecureCommunicationError::Conflict)
    ));
    let mut next = pending();
    next.command_id = [7; 16];
    registry.begin_workflow_command(next.clone()).unwrap();
    registry.abort_workflow_command(&[1; 16], &[7; 16]).unwrap();
    assert!(registry.workflow_at(0, 0).unwrap().unwrap().aborted);
    registry.begin_workflow_command(next).unwrap();
    assert!(!registry.workflow_at(0, 0).unwrap().unwrap().aborted);
}

#[test]
fn workflow_publication_failure_preserves_previous_catalog_and_anchor() {
    let directory = TempDirectory::new();
    let anchor = RejectingAnchor::default();
    let recovery = recovery_key();
    let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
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
    registry.begin_workflow_command(pending()).unwrap();
    let before = registry.anchor();
    anchor.reject_writes.store(true, Ordering::SeqCst);
    assert!(
        registry
            .complete_workflow_command(&[1; 16], &[3; 16])
            .is_err()
    );
    assert_eq!(registry.anchor(), before);
    drop(registry);
    anchor.reject_writes.store(false, Ordering::SeqCst);
    let mut reopened = DurableIdentityRegistry::recover_with_barrier(
        &directory.0,
        key(),
        anchor,
        &recovery,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    assert!(reopened.workflow_at(0, 0).unwrap().unwrap() == pending());
}

#[cfg(feature = "openmls-provider")]
#[test]
fn confirmation_rejects_root_invitation_and_generation_substitution_before_admission() {
    let directory = TempDirectory::new();
    let recovery = recovery_key();
    let mut registry = DurableIdentityRegistry::open_or_create_with_barrier(
        &directory.0,
        key(),
        SharedAnchor::default(),
        &recovery,
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap();
    let (_, _, peer) = provision_first_device(1, 100).unwrap();
    let encoded = encoded_peer_invitation(registry.device(), &peer, 0x51, false);
    let (facts, _) = registry.store_peer_invitation(&encoded, 20).unwrap();
    let confirmation = PairingConfirmation {
        identity_generation: registry.generation(),
        peer_root_public_key: facts.root_public_key(),
        invitation_digest: facts.invitation_digest(),
    };
    let before = registry.anchor();
    for field in 0..3 {
        let mut wrong = confirmation.clone();
        match field {
            0 => wrong.peer_root_public_key[0] ^= 1,
            1 => wrong.invitation_digest[0] ^= 1,
            _ => wrong.identity_generation += 1,
        }
        assert!(
            registry
                .admit_peer_confirmed(
                    facts.invitation_id(),
                    20,
                    PairingTrustMethod::QrFullMatch,
                    &wrong
                )
                .is_err()
        );
        assert_eq!(registry.anchor(), before);
    }
    let (binding, changed) = registry
        .admit_peer_confirmed(
            facts.invitation_id(),
            21,
            PairingTrustMethod::QrFullMatch,
            &confirmation,
        )
        .unwrap();
    assert!(changed);
    assert_eq!(binding.peer_root_public_key(), peer.root_public_key());
}
