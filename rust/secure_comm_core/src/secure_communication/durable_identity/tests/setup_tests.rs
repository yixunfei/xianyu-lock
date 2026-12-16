use super::*;

fn open(
    directory: &TempDirectory,
    anchor: SharedAnchor,
) -> DurableIdentityRegistry<SharedAnchor, TestDurability> {
    DurableIdentityRegistry::open_or_create_with_barrier(
        &directory.0,
        key(),
        anchor,
        &recovery_key(),
        1,
        100,
        DurableStoreLimits::default(),
        TestDurability,
    )
    .unwrap()
}

fn setup() -> PendingPairingSetup {
    PendingPairingSetup {
        revision: 1,
        generation: [1; 16],
        role: 1,
        public_card_recipient: false,
        public_card_sender: false,
        local_invitation: [0; 16],
        peer_invitation: [0; 16],
        admission: [0; 16],
    }
}

#[test]
fn pending_pairing_survives_restart_and_clear_cannot_erase_another_generation() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let mut registry = open(&directory, anchor.clone());
    let first = setup();
    registry.save_pairing_setup(&first, 20).unwrap();
    let committed = registry.anchor();
    registry.save_pairing_setup(&first, 20).unwrap();
    assert_eq!(registry.anchor(), committed);
    drop(registry);
    let mut registry = open(&directory, anchor);
    assert_eq!(registry.read_pairing_setup().unwrap(), Some(first.clone()));
    let mut next = first.clone();
    next.revision = 2;
    registry.save_pairing_setup(&next, 20).unwrap();
    assert_eq!(
        registry.save_pairing_setup(&first, 20),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(
        registry.clear_pairing_setup(&first),
        Err(SecureCommunicationError::Conflict)
    );
    registry.clear_pairing_setup(&next).unwrap();
    registry.clear_pairing_setup(&next).unwrap();
    assert_eq!(registry.read_pairing_setup().unwrap(), None);
    let mut replacement = first.clone();
    replacement.generation = [2; 16];
    registry.save_pairing_setup(&replacement, 20).unwrap();
    assert_eq!(
        registry.clear_pairing_setup(&first),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(registry.read_pairing_setup().unwrap(), Some(replacement));
}

#[test]
fn pairing_setup_authenticates_invitation_ownership_before_publication() {
    let directory = TempDirectory::new();
    let mut registry = open(&directory, SharedAnchor::default());
    let (_, _, peer) = provision_first_device(1, 100).unwrap();
    let encoded = encoded_peer_invitation(registry.device(), &peer, 0x61, false);
    let (facts, _) = registry.store_peer_invitation(&encoded, 20).unwrap();
    let before = registry.anchor();
    let mut value = setup();
    value.local_invitation = facts.invitation_id();
    assert_eq!(
        registry.save_pairing_setup(&value, 20),
        Err(SecureCommunicationError::AuthenticationFailed)
    );
    assert_eq!(registry.anchor(), before);
    value.local_invitation = [0; 16];
    value.peer_invitation = facts.invitation_id();
    registry.save_pairing_setup(&value, 20).unwrap();
    let committed = registry.anchor();
    value.revision += 1;
    value.peer_invitation = [0; 16];
    assert_eq!(
        registry.save_pairing_setup(&value, 20),
        Err(SecureCommunicationError::Conflict)
    );
    assert_eq!(registry.anchor(), committed);
}

#[test]
fn active_identity_detects_disk_rollback_without_releasing_its_handle() {
    let directory = TempDirectory::new();
    let mut registry = open(&directory, SharedAnchor::default());
    let mut value = setup();
    registry.save_pairing_setup(&value, 20).unwrap();
    let snapshots: Vec<_> = ["records.a.cvs2", "records.b.cvs2"]
        .into_iter()
        .map(|name| {
            (
                directory.0.join(name),
                fs::read(directory.0.join(name)).unwrap(),
            )
        })
        .collect();
    value.revision += 1;
    registry.save_pairing_setup(&value, 20).unwrap();
    registry
        .revalidate_persisted(&key(), &recovery_key())
        .unwrap();
    for (path, bytes) in snapshots {
        fs::write(path, bytes).unwrap();
    }
    assert_eq!(
        registry.revalidate_persisted(&key(), &recovery_key()),
        Err(SecureCommunicationError::RollbackDetected)
    );
}

#[test]
fn active_identity_rejects_tampered_files_and_wrong_recovery_keys() {
    let directory = TempDirectory::new();
    let mut registry = open(&directory, SharedAnchor::default());
    registry.save_pairing_setup(&setup(), 20).unwrap();
    let wrong = IdentityRecoveryKey::from_bytes([0x66; 32]).unwrap();
    assert!(registry.revalidate_persisted(&key(), &wrong).is_err());
    registry
        .revalidate_persisted(&key(), &recovery_key())
        .unwrap();
    let path = directory.0.join("records.b.cvs2");
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(path, bytes).unwrap();
    assert!(
        registry
            .revalidate_persisted(&key(), &recovery_key())
            .is_err()
    );
}

#[test]
fn setup_encoding_rejects_noncanonical_and_incomplete_admission() {
    let mut bytes = setup().encode().unwrap();
    bytes[34] = 1;
    assert_eq!(
        PendingPairingSetup::decode(&bytes),
        Err(SecureCommunicationError::NonCanonical)
    );
    assert!(PendingPairingSetup::decode(&bytes[..87]).is_err());
    let mut invalid = setup();
    invalid.admission = [3; 16];
    assert!(invalid.encode().is_err());
    invalid.admission = [0; 16];
    invalid.role = 3;
    assert!(invalid.encode().is_err());
}

#[test]
fn public_card_pending_scope_is_durable_and_cannot_change_on_revision() {
    let directory = TempDirectory::new();
    let anchor = SharedAnchor::default();
    let mut registry = open(&directory, anchor.clone());
    let mut pending = setup();
    pending.role = 2;
    pending.public_card_recipient = true;
    registry.save_pairing_setup(&pending, 20).unwrap();
    drop(registry);
    let mut registry = open(&directory, anchor);
    assert_eq!(
        registry.read_pairing_setup().unwrap(),
        Some(pending.clone())
    );
    pending.revision += 1;
    pending.public_card_recipient = false;
    assert_eq!(
        registry.save_pairing_setup(&pending, 20),
        Err(SecureCommunicationError::Conflict)
    );
}

#[test]
fn sender_setup_preserves_online_scope_and_rejects_private_peer_invitation() {
    let mut pending = setup();
    pending.public_card_sender = true;
    assert!(pending.encode().is_err());
    pending.peer_invitation = pending.generation;
    assert_eq!(
        PendingPairingSetup::decode(&pending.encode().unwrap()).unwrap(),
        pending
    );
    pending.public_card_recipient = true;
    assert!(pending.encode().is_err());
    pending.public_card_recipient = false;
    let directory = TempDirectory::new();
    let mut registry = open(&directory, SharedAnchor::default());
    let (_, _, peer) = provision_first_device(1, 100).unwrap();
    let encoded = encoded_peer_invitation(registry.device(), &peer, 0x62, false);
    let (facts, _) = registry.store_peer_invitation(&encoded, 20).unwrap();
    pending.peer_invitation = facts.invitation_id();
    pending.generation = facts.invitation_id();
    assert!(registry.save_pairing_setup(&pending, 20).is_err());
}
