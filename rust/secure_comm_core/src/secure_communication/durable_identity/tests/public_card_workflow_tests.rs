use super::*;
use crate::secure_communication::{
    PairingConfirmation, PublicCardEntryBinding, PublicCardSessionCardState, PublicContactCardV1,
    PublicKeyPackageEntryV1,
};

fn registry(directory: &TempDirectory) -> DurableIdentityRegistry<SharedAnchor, TestDurability> {
    DurableIdentityRegistry::open_or_create_with_barrier(
        &directory.0,
        key(),
        SharedAnchor::default(),
        &recovery_key(),
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap()
}

#[test]
fn shared_card_scope_keeps_path_admission_role_and_unresolved_intent_barriers() {
    let directory = TempDirectory::new();
    let mut registry = registry(&directory);
    let card = PublicCardSessionCardState::new(
        [21; 16],
        [22; 32],
        1,
        80,
        &[
            PublicCardEntryBinding::new([1; 16], [31; 32]).unwrap(),
            PublicCardEntryBinding::new([9; 16], [32; 32]).unwrap(),
        ],
    )
    .unwrap();
    let mut first = pending();
    first.role = 2;
    registry
        .begin_public_card_workflow_command(first.clone(), &card)
        .unwrap();
    let mut next = first.clone();
    next.conversation_generation = [9; 16];
    next.admission_id = [8; 16];
    assert!(
        registry
            .begin_public_card_workflow_command(next.clone(), &card)
            .is_err()
    );
    assert!(
        registry
            .verify_workflow_database_idle(&first.database_path)
            .is_err()
    );
    registry
        .complete_workflow_command(&first.conversation_generation, &first.command_id)
        .unwrap();
    registry
        .verify_workflow_database_idle(&first.database_path)
        .unwrap();
    assert!(registry.begin_workflow_command(next.clone()).is_err());
    for field in 0..3 {
        let mut invalid = next.clone();
        match field {
            0 => invalid.role = 1,
            1 => invalid.admission_id = first.admission_id,
            _ => invalid.conversation_generation = [77; 16],
        }
        assert!(
            registry
                .begin_public_card_workflow_command(invalid, &card)
                .is_err()
        );
    }
    registry
        .begin_public_card_workflow_command(next.clone(), &card)
        .unwrap();
    registry
        .complete_workflow_command(&next.conversation_generation, &next.command_id)
        .unwrap();
    next.database_path.push('x');
    next.command_id = [7; 16];
    assert!(
        registry
            .begin_public_card_workflow_command(next, &card)
            .is_err()
    );
}

#[cfg(feature = "openmls-provider")]
#[test]
fn signed_public_entry_passes_real_openmls_admission_only_after_native_confirmation() {
    let directory = TempDirectory::new();
    let mut registry = registry(&directory);
    let (_, _, peer) = provision_first_device(1, 100).unwrap();
    let encoded = encoded_peer_invitation(registry.device(), &peer, 0x63, false);
    let private =
        crate::secure_communication::invitation::PairingInvitationV1::decode(&encoded).unwrap();
    let entry = PublicKeyPackageEntryV1::for_local_card(
        &peer,
        [8; 16],
        private.key_package_ref(),
        private.key_package(),
    )
    .unwrap();
    let id = entry.entry_id([8; 16]).unwrap();
    let card = PublicContactCardV1::create_for_id(&peer, [8; 16], 10, 40, vec![entry]).unwrap();
    let proof = card.pairing_entry_envelope(id).unwrap();
    let (facts, _) = registry.store_peer_invitation(&proof, 20).unwrap();
    assert_eq!(facts.invitation_id(), id);
    let mut setup = PendingPairingSetup {
        revision: 1,
        generation: id,
        role: 1,
        public_card_sender: true,
        public_card_recipient: false,
        local_invitation: [0; 16],
        peer_invitation: id,
        admission: [0; 16],
    };
    registry.save_pairing_setup(&setup, 20).unwrap();
    assert_eq!(registry.read_pairing_setup().unwrap(), Some(setup.clone()));
    setup.revision += 1;
    setup.public_card_sender = false;
    assert_eq!(
        registry.save_pairing_setup(&setup, 20),
        Err(SecureCommunicationError::Conflict)
    );
    let mut confirmation = PairingConfirmation {
        identity_generation: registry.generation(),
        peer_root_public_key: facts.root_public_key(),
        invitation_digest: facts.invitation_digest(),
    };
    confirmation.invitation_digest[0] ^= 1;
    assert!(
        registry
            .admit_peer_confirmed(
                id,
                20,
                PairingTrustMethod::SafetyCodeConfirmed,
                &confirmation
            )
            .is_err()
    );
    confirmation.invitation_digest = facts.invitation_digest();
    let (binding, changed) = registry
        .admit_peer_confirmed(
            id,
            20,
            PairingTrustMethod::SafetyCodeConfirmed,
            &confirmation,
        )
        .unwrap();
    assert!(changed);
    assert_eq!(binding.peer_root_public_key(), peer.root_public_key());
    assert_eq!(binding.key_package_ref(), private.key_package_ref());
}
