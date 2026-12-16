#![cfg(feature = "product-openmls-session")]

use super::*;
use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
    OpenMlsSession, SessionRole, discard_local_key_package, verify_local_key_package,
};
use cipher_vault_secure_comm_core::secure_communication::{
    DeviceIdentity, PublicCardBurnReason, provision_first_device,
};
use secure_communication_durable_provider_probe::{
    StoredLocalKeyPackage, public_cards::PublicCardPublishOptions,
};
use std::sync::Arc;

fn new_identity() -> Arc<DeviceIdentity> {
    Arc::new(provision_first_device(1, 100).unwrap().2)
}

#[test]
fn first_card_cannot_take_over_an_existing_private_publication_database() {
    let database = TempDatabase::new();
    let (coordinator, _) = initialize_provider(&database);
    let identity = new_identity();
    let transaction = coordinator.begin_transaction().unwrap();
    let (bytes, reference) = cipher_vault_secure_comm_core::secure_communication::openmls_provider::publish_local_key_package(
        &transaction.openmls_provider(), Arc::clone(&identity), 2,
    ).unwrap();
    transaction
        .stage_local_key_package(
            &[91; 16],
            &StoredLocalKeyPackage {
                certificate_hash: identity.certificate().canonical_hash().unwrap(),
                initial_epoch: 1,
                key_package_ref: reference,
                exact_bytes: bytes,
                consumed: false,
            },
        )
        .unwrap();
    transaction.commit().unwrap();
    let before = coordinator.checkpoint().committed();
    assert!(
        coordinator
            .publish_public_card(identity, [92; 16], 2, 30, 1, false)
            .is_err()
    );
    assert_eq!(coordinator.checkpoint().committed(), before);
    let read = coordinator.begin_transaction().unwrap();
    assert!(read.provider().load_public_card_state().unwrap().is_none());
    assert!(
        !read
            .provider()
            .load_local_key_package(&[91; 16])
            .unwrap()
            .unwrap()
            .consumed
    );
    read.abort().unwrap();
}

#[test]
fn publication_recovers_exact_bytes_and_reservation_survives_restart() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let identity = new_identity();
    let publication = coordinator
        .publish_public_card(Arc::clone(&identity), [11; 16], 2, 30, 2, false)
        .unwrap();
    let expected = publication.card.encode().unwrap();
    let binding = publication.state.current_bindings()[0];
    let (reserved, _) = coordinator
        .reserve_public_card_entry([11; 16], binding.entry_id, 3)
        .unwrap();
    assert_eq!(reserved, PublicCardReservation::Reserved);
    drop(coordinator);
    let reopened = recover_provider(&database, store);
    let recovered = reopened.read_public_card(&identity).unwrap().unwrap();
    assert_eq!(recovered.card.encode().unwrap(), expected);
    assert_eq!(
        recovered.state.status(binding.entry_id).unwrap().reason,
        Some(PublicCardBurnReason::Reserved)
    );
    assert_eq!(
        reopened
            .reserve_public_card_entry([11; 16], binding.entry_id, 3)
            .unwrap()
            .0,
        PublicCardReservation::AlreadyBurned
    );
    reopened
        .reject_public_card_entry([11; 16], binding.entry_id, PublicCardBurnReason::ReadFailed)
        .unwrap();
    let transaction = reopened.begin_transaction().unwrap();
    let record = transaction
        .provider()
        .load_local_key_package(&binding.entry_id)
        .unwrap()
        .unwrap();
    assert!(record.consumed);
    assert!(
        verify_local_key_package(
            &transaction.openmls_provider(),
            &identity,
            3,
            &record.exact_bytes,
            &record.key_package_ref
        )
        .is_err()
    );
    transaction.abort().unwrap();
}

#[test]
fn rotation_retires_old_packages_and_cannot_resurrect_old_entries() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let identity = new_identity();
    let original = coordinator
        .publish_public_card(Arc::clone(&identity), [21; 16], 2, 30, 2, false)
        .unwrap();
    let old = original.state.current_bindings();
    let rotated = coordinator
        .publish_public_card(Arc::clone(&identity), [22; 16], 3, 40, 2, true)
        .unwrap();
    assert_eq!(rotated.state.card_generation(), 2);
    assert!(
        coordinator
            .reserve_public_card_entry([21; 16], old[0].entry_id, 4)
            .is_err()
    );
    let transaction = coordinator.begin_transaction().unwrap();
    for entry in old {
        let record = transaction
            .provider()
            .load_local_key_package(&entry.entry_id)
            .unwrap()
            .unwrap();
        assert!(record.consumed);
        assert!(
            verify_local_key_package(
                &transaction.openmls_provider(),
                &identity,
                4,
                &record.exact_bytes,
                &record.key_package_ref
            )
            .is_err()
        );
    }
    transaction.abort().unwrap();
    drop(coordinator);
    let recovered = recover_provider(&database, store);
    assert_eq!(
        recovered
            .read_public_card(&identity)
            .unwrap()
            .unwrap()
            .card
            .encode()
            .unwrap(),
        rotated.card.encode().unwrap()
    );
}

#[test]
fn invalid_rotation_rolls_back_generated_private_material_and_publication_rows() {
    let database = TempDatabase::new();
    let (coordinator, _) = initialize_provider(&database);
    let identity = new_identity();
    let original = coordinator
        .publish_public_card(Arc::clone(&identity), [31; 16], 2, 30, 2, false)
        .unwrap();
    let generation = original.receipt.generation();
    assert!(
        coordinator
            .publish_public_card(new_identity(), [32; 16], 3, 40, 2, true)
            .is_err()
    );
    assert!(
        coordinator
            .publish_public_card(Arc::clone(&identity), [31; 16], 3, 40, 2, true)
            .is_err()
    );
    assert_eq!(
        coordinator
            .provider()
            .current_receipt()
            .unwrap()
            .generation(),
        generation
    );
    assert_eq!(
        coordinator
            .read_public_card(&identity)
            .unwrap()
            .unwrap()
            .card
            .encode()
            .unwrap(),
        original.card.encode().unwrap()
    );
}

#[test]
fn expiry_and_false_404_retire_only_the_selected_entry() {
    let database = TempDatabase::new();
    let (coordinator, _) = initialize_provider(&database);
    let identity = new_identity();
    let publication = coordinator
        .publish_public_card(identity, [41; 16], 2, 30, 2, false)
        .unwrap();
    let bindings = publication.state.current_bindings();
    coordinator
        .reserve_public_card_entry([41; 16], bindings[0].entry_id, 3)
        .unwrap();
    coordinator
        .reject_public_card_entry(
            [41; 16],
            bindings[0].entry_id,
            PublicCardBurnReason::NotFound,
        )
        .unwrap();
    assert_eq!(
        coordinator
            .reserve_public_card_entry([41; 16], bindings[1].entry_id, 30)
            .unwrap()
            .0,
        PublicCardReservation::AlreadyBurned
    );
    let transaction = coordinator.begin_transaction().unwrap();
    let state = transaction
        .provider()
        .load_public_card_state()
        .unwrap()
        .unwrap();
    assert_eq!(
        state.status(bindings[0].entry_id).unwrap().reason,
        Some(PublicCardBurnReason::NotFound)
    );
    assert_eq!(
        state.status(bindings[1].entry_id).unwrap().reason,
        Some(PublicCardBurnReason::Expired)
    );
    transaction.abort().unwrap();
}

#[test]
fn card_acceptance_without_mls_consumption_cannot_commit() {
    let database = TempDatabase::new();
    let (coordinator, _) = initialize_provider(&database);
    let identity = new_identity();
    let publication = coordinator
        .publish_public_card(identity, [51; 16], 2, 30, 1, false)
        .unwrap();
    let binding = publication.state.current_bindings()[0];
    coordinator
        .reserve_public_card_entry([51; 16], binding.entry_id, 3)
        .unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    let state = transaction
        .provider()
        .load_public_card_state()
        .unwrap()
        .unwrap();
    let forged = state
        .consume_candidate(binding.entry_id, binding.key_package_ref)
        .unwrap();
    transaction.stage_public_card_state(&forged).unwrap();
    assert!(transaction.commit().is_err());
}

#[test]
fn online_return_real_mls_welcome_ack_and_consumption_commit_and_recover_together() {
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let recipient = new_identity();
    let sender = new_identity();
    let publication = coordinator
        .publish_public_card_with_service(
            Arc::clone(&recipient),
            PublicCardPublishOptions {
                card_id: [61; 16],
                current_slot: 2,
                expires_slot: 30,
                entry_count: 1,
                rotate: false,
                service: Some(online_service()),
            },
        )
        .unwrap();
    let entry = &publication.card.entries[0];
    let id = entry.entry_id(publication.card.card_id).unwrap();
    coordinator
        .reserve_public_card_entry([61; 16], id, 3)
        .unwrap();
    let mut sender_session = OpenMlsSession::create_with_generation(
        Arc::clone(&sender),
        &recipient.certificate().encode().unwrap(),
        recipient.certificate().mls_leaf_signature_public_key,
        recipient.certificate().root_public_key,
        None,
        id,
        3,
        1,
        SessionRole::Initiator,
    )
    .unwrap();
    verify_online_invitation(&coordinator, &recipient, &sender, id);
    let (welcome, _, _) = sender_session
        .prepare_bootstrap(&entry.key_package, id, entry.key_package_ref)
        .unwrap();
    let transaction = coordinator.begin_transaction().unwrap();
    let mut session = OpenMlsSession::create_with_provider_and_generation(
        transaction.openmls_provider(),
        Arc::clone(&recipient),
        &sender.certificate().encode().unwrap(),
        sender.certificate().mls_leaf_signature_public_key,
        sender.certificate().root_public_key,
        None,
        id,
        3,
        1,
        SessionRole::Recipient,
    )
    .unwrap();
    session
        .adopt_local_key_package(&entry.key_package, &entry.key_package_ref)
        .unwrap();
    session.join_bootstrap(&welcome).unwrap();
    transaction
        .stage_openmls_session_state(&session.export_durable_state().unwrap())
        .unwrap();
    let (ack, ack_digest, _) = session.prepare_bootstrap_ack().unwrap();
    transaction
        .stage_openmls_session_state(&session.export_durable_state().unwrap())
        .unwrap();
    session
        .confirm_bootstrap_ack_enqueued(ack_digest, 3)
        .unwrap();
    sender_session.receive_bootstrap_ack(&ack).unwrap();
    let state = session.export_durable_state().unwrap();
    drop(session);
    transaction.stage_openmls_inbound(&state, &welcome).unwrap();
    let ack_id = transaction.stage_openmls_outbound(&state, &ack).unwrap();
    discard_local_key_package(&transaction.openmls_provider(), &entry.key_package_ref).unwrap();
    transaction.consume_local_key_package(&id).unwrap();
    secure_communication_durable_provider_probe::public_cards::consume_public_card_entry(
        &transaction,
        id,
        entry.key_package_ref,
    )
    .unwrap();
    transaction.commit().unwrap();
    drop(coordinator);
    let recovered = recover_provider(&database, store);
    assert_recovered_consumption(
        &recovered,
        &recipient,
        id,
        entry.key_package_ref,
        ack_id,
        &ack,
    );
}

fn assert_recovered_consumption(
    recovered: &TestCoordinator,
    recipient: &DeviceIdentity,
    id: [u8; 16],
    reference: [u8; 32],
    ack_id: [u8; 32],
    ack: &[u8],
) {
    let publication = recovered.read_public_card(recipient).unwrap().unwrap();
    assert_eq!(
        publication.state.status(id).unwrap().reason,
        Some(PublicCardBurnReason::Accepted)
    );
    let transaction = recovered.begin_transaction().unwrap();
    assert_eq!(
        transaction
            .provider()
            .load_outbox_exact(&id, &ack_id)
            .unwrap()
            .unwrap(),
        ack
    );
    assert!(
        transaction
            .provider()
            .load_local_key_package(&id)
            .unwrap()
            .unwrap()
            .consumed
    );
    assert!(
        secure_communication_durable_provider_probe::public_cards::consume_public_card_entry(
            &transaction,
            id,
            reference
        )
        .is_err()
    );
    transaction.abort().unwrap();
}

#[test]
fn online_return_keys_recover_and_require_reserved_current_entry() {
    use cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineCardService;
    let database = TempDatabase::new();
    let (coordinator, store) = initialize_provider(&database);
    let identity = new_identity();
    let service = OnlineCardService {
        endpoint: "https://example.test/public-card/v1".into(),
        certificate_pem: b"-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
            .to_vec(),
    };
    let publication = coordinator
        .publish_public_card_with_service(
            Arc::clone(&identity),
            PublicCardPublishOptions {
                card_id: [81; 16],
                current_slot: 2,
                expires_slot: 30,
                entry_count: 2,
                rotate: false,
                service: Some(service.clone()),
            },
        )
        .unwrap();
    let entry = publication.state.current_bindings()[0].entry_id;
    let (card, token) = coordinator.read_online_card(&identity).unwrap().unwrap();
    let encoded = card.encode().unwrap();
    let sealed = card
        .seal_return(entry, 3, b"native invitation fixture")
        .unwrap();
    assert!(
        coordinator
            .open_online_return(&identity, entry, 3, &sealed)
            .is_err()
    );
    coordinator
        .reserve_public_card_entry([81; 16], entry, 3)
        .unwrap();
    drop(coordinator);
    let reopened = recover_provider(&database, store);
    let (recovered, recovered_token) = reopened.read_online_card(&identity).unwrap().unwrap();
    assert_eq!(recovered.encode().unwrap(), encoded);
    assert_eq!(*token, *recovered_token);
    assert_eq!(
        reopened
            .open_online_return(&identity, entry, 3, &sealed)
            .unwrap()
            .as_slice(),
        b"native invitation fixture"
    );
    reopened
        .reject_public_card_entry([81; 16], entry, PublicCardBurnReason::ReadFailed)
        .unwrap();
    assert!(
        reopened
            .open_online_return(&identity, entry, 3, &sealed)
            .is_err()
    );
    reopened
        .publish_public_card_with_service(
            Arc::clone(&identity),
            PublicCardPublishOptions {
                card_id: [82; 16],
                current_slot: 4,
                expires_slot: 31,
                entry_count: 2,
                rotate: true,
                service: Some(service),
            },
        )
        .unwrap();
    assert!(
        reopened
            .open_online_return(&identity, entry, 4, &sealed)
            .is_err()
    );
    assert_ne!(
        reopened
            .read_online_card(&identity)
            .unwrap()
            .unwrap()
            .0
            .encryption_public_key,
        card.encryption_public_key
    );
}

fn online_service()
-> cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineCardService {
    cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineCardService {
        endpoint: "https://localhost:10443/public-card/v1".into(),
        certificate_pem: b"-----BEGIN CERTIFICATE-----\nZml4dHVyZQ==\n-----END CERTIFICATE-----\n"
            .to_vec(),
    }
}

fn verify_online_invitation(
    coordinator: &TestCoordinator,
    recipient: &DeviceIdentity,
    sender: &Arc<DeviceIdentity>,
    id: [u8; 16],
) {
    use cipher_vault_secure_comm_core::secure_communication::openmls_provider::{
        StrictOpenMlsProvider, publish_local_key_package,
    };
    use cipher_vault_secure_comm_core::secure_communication::{
        create_encoded_pairing_invitation, inspect_encoded_pairing_invitation,
    };
    let provider = StrictOpenMlsProvider::new();
    let (key_package, reference) =
        publish_local_key_package(&provider, Arc::clone(sender), 3).unwrap();
    let invitation =
        create_encoded_pairing_invitation(sender, reference, &key_package, 3, 25, 0, &[]).unwrap();
    let (card, _) = coordinator.read_online_card(recipient).unwrap().unwrap();
    let encrypted = card.seal_return(id, 3, &invitation).unwrap();
    let opened = coordinator
        .open_online_return(recipient, id, 3, &encrypted)
        .unwrap();
    assert_eq!(*opened, *invitation);
    let facts = inspect_encoded_pairing_invitation(&opened, 3).unwrap();
    assert_eq!(facts.certificate, *sender.certificate());
    assert_eq!(facts.key_package_ref, reference);
    assert!(
        coordinator
            .open_online_return(sender, id, 3, &encrypted)
            .is_err()
    );
}
