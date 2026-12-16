use super::*;
use crate::secure_communication::capsule::{DeliveryChain, ObjectKind};
use crate::secure_communication::record_store::RecordDomain;

fn id(value: u8) -> [u8; PUBLIC_CARD_ENTRY_ID_BYTES] {
    [value; PUBLIC_CARD_ENTRY_ID_BYTES]
}

fn key_ref(value: u8) -> [u8; KEY_PACKAGE_REF_BYTES] {
    [value; KEY_PACKAGE_REF_BYTES]
}

fn entries() -> [PublicCardEntryBinding; 2] {
    [
        PublicCardEntryBinding::new(id(2), key_ref(3)).unwrap(),
        PublicCardEntryBinding::new(id(4), key_ref(5)).unwrap(),
    ]
}

fn session() -> MlsSessionState {
    MlsSessionState::new([9; 16], [10; 32], [11; 32], 0, 1).unwrap()
}

fn aggregate() -> PublicCardSessionAggregate {
    PublicCardSessionAggregate::new(
        StorageRootKey::from_bytes([7; 32]).unwrap(),
        session(),
        id(1),
        [12; 32],
        1,
        100,
        &entries(),
    )
    .unwrap()
}

fn capsule_with_id(object_id: [u8; 16]) -> DeliveryCapsule {
    let mut chain = DeliveryChain::for_sending([13; 32], [9; 16], [10; 32], [11; 32]).unwrap();
    chain
        .seal(ObjectKind::Invitation, object_id, 2, 50, b"welcome")
        .unwrap()
}

fn capsule() -> DeliveryCapsule {
    capsule_with_id([14; 16])
}

#[test]
fn authenticated_admission_binds_route_keypackage_session_and_outbox() {
    let mut aggregate = aggregate();
    let (reservation, _) = aggregate
        .transact_with_result(|transaction| transaction.reserve_entry_at(id(2), 2))
        .unwrap();
    assert_eq!(reservation, PublicCardReservation::Reserved);

    let mut session_state = MlsSessionState::from_snapshot(aggregate.session().snapshot()).unwrap();
    session_state
        .mark_bootstrap_prepared_with_transcript([15; 32], [16; 32])
        .unwrap();
    let mut transaction = aggregate.begin_transaction().unwrap();
    let ticket = transaction
        .admit_authenticated(id(2), key_ref(3), &capsule(), session_state.snapshot())
        .unwrap();
    assert_eq!(ticket.entry_id(), id(2));
    let receipt = transaction.commit().unwrap();
    assert_eq!(receipt.admission_entry_id(), Some(id(2)));
    assert_eq!(receipt.admission_key_package_ref(), Some(key_ref(3)));
    assert_eq!(aggregate.current_receipt().unwrap(), receipt);
    assert_eq!(
        aggregate.card().status(id(2)).unwrap().reason,
        Some(PublicCardBurnReason::Accepted)
    );
    assert!(
        aggregate
            .delivery()
            .key_package_is_consumed(&key_ref(3))
            .unwrap()
    );
    assert_eq!(aggregate.delivery().outbox_len(), 1);
    aggregate.verify_anchor().unwrap();
}

#[test]
fn standalone_outbox_commit_retains_its_exact_receipt() {
    let mut aggregate = aggregate();
    let capsule = capsule_with_id([19; 16]);
    let receipt = aggregate
        .transact(|transaction| transaction.enqueue_outbox_exact(&capsule).map(|_| ()))
        .unwrap();
    let outbox = receipt.outbox_receipt().unwrap();

    assert_eq!(receipt.admission_entry_id(), None);
    assert_eq!(aggregate.current_receipt().unwrap(), receipt);
    assert_eq!(
        aggregate
            .delivery()
            .outbox_bytes(&outbox.object_id())
            .unwrap(),
        capsule.bytes()
    );
    aggregate.verify_anchor().unwrap();
}

#[test]
fn expired_reservation_failure_keeps_all_transaction_components_unchanged() {
    let mut aggregate = aggregate();
    let mut transaction = aggregate.begin_transaction().unwrap();
    transaction.delivery = MemoryDeliveryStore::with_default_limits();
    let card_before = transaction.card.encode().unwrap();
    let delivery_before = transaction.delivery.transaction_state_digest().unwrap();

    assert_eq!(
        transaction.reserve_entry_at(id(2), 100),
        Err(SecureCommunicationError::NotFound)
    );
    assert_eq!(transaction.card.encode().unwrap(), card_before);
    assert_eq!(
        transaction.delivery.transaction_state_digest().unwrap(),
        delivery_before
    );
}

#[test]
fn failed_operation_does_not_publish_any_component() {
    let mut aggregate = aggregate();
    let before = aggregate.anchor();
    let result = aggregate.transact(|transaction| {
        transaction.reserve_entry_at(id(2), 2)?;
        transaction.burn_entry(id(2), PublicCardBurnReason::ReadFailed)?;
        Err(SecureCommunicationError::Conflict)
    });
    assert_eq!(result, Err(SecureCommunicationError::Conflict));
    assert_eq!(aggregate.anchor(), before);
    assert_eq!(aggregate.card().status(id(2)).unwrap().reason, None);
    assert!(
        !aggregate
            .delivery()
            .key_package_is_consumed(&key_ref(3))
            .unwrap()
    );
    aggregate.verify_anchor().unwrap();
}

#[test]
fn substituted_keypackage_or_unreserved_entry_cannot_commit() {
    let mut aggregate = aggregate();
    let mut unreserved = aggregate.begin_transaction().unwrap();
    assert_eq!(
        unreserved.admit_authenticated(id(2), key_ref(3), &capsule(), session().snapshot()),
        Err(SecureCommunicationError::AlreadyConsumed)
    );
    drop(unreserved);
    let mut transaction = aggregate.begin_transaction().unwrap();
    transaction.reserve_entry_at(id(2), 2).unwrap();
    assert_eq!(
        transaction.admit_authenticated(id(2), key_ref(6), &capsule(), session().snapshot()),
        Err(SecureCommunicationError::AuthenticationFailed)
    );
    assert_eq!(aggregate.card().status(id(2)).unwrap().reason, None);
}

#[test]
fn authenticated_admission_rejects_an_uncommitted_reservation() {
    let mut aggregate = aggregate();
    let mut transaction = aggregate.begin_transaction().unwrap();
    assert_eq!(
        transaction.reserve_entry_at(id(2), 2).unwrap(),
        PublicCardReservation::Reserved
    );
    let mut next_session =
        MlsSessionState::from_snapshot(transaction.session().snapshot()).unwrap();
    next_session
        .mark_bootstrap_prepared_with_transcript([15; 32], [16; 32])
        .unwrap();
    transaction
        .admit_authenticated(id(2), key_ref(3), &capsule(), next_session.snapshot())
        .unwrap();

    assert_eq!(
        transaction.commit(),
        Err(SecureCommunicationError::Conflict)
    );
    assert!(aggregate.is_frozen());
}

#[test]
fn rejection_consumes_keypackage_and_rotation_cannot_resurrect_it() {
    let mut aggregate = aggregate();
    let (reservation, _) = aggregate
        .transact_with_result(|transaction| transaction.reserve_entry_at(id(2), 2))
        .unwrap();
    assert_eq!(reservation, PublicCardReservation::Reserved);
    aggregate
        .reject_reserved(id(2), PublicCardBurnReason::AuthenticationRejected)
        .unwrap();
    assert!(
        aggregate
            .delivery()
            .key_package_is_consumed(&key_ref(3))
            .unwrap()
    );
    let result = aggregate.transact(|transaction| {
        transaction.rotate_card(
            id(7),
            [17; 32],
            2,
            200,
            &[PublicCardEntryBinding::new(id(8), key_ref(3))?],
        )
    });
    assert_eq!(result, Err(SecureCommunicationError::Conflict));
    assert_eq!(aggregate.card().card_id(), id(1));
}

#[test]
fn receipt_and_anchor_round_trip_rejects_fork() {
    let aggregate = aggregate();
    let receipt = aggregate.current_receipt().unwrap();
    let encoded = receipt.encode().unwrap();
    assert_eq!(
        PublicCardSessionCommitReceipt::decode(&encoded).unwrap(),
        receipt
    );
    let anchor = aggregate.anchor();
    let anchor_bytes = anchor.encode().unwrap();
    assert_eq!(
        PublicCardSessionAnchorV1::decode(&anchor_bytes).unwrap(),
        anchor
    );
    let mut fork = anchor;
    fork.card_digest[0] ^= 1;
    assert_eq!(
        receipt.verify_against(fork),
        Err(SecureCommunicationError::Conflict)
    );
}

#[test]
fn restore_rejects_receipt_claims_not_present_in_the_anchored_state() {
    let mut source = aggregate();
    let receipt = source
        .transact(|transaction| transaction.enqueue_outbox_exact(&capsule()).map(|_| ()))
        .unwrap();
    let anchor = source.anchor;
    let mut delivery = source.delivery.transaction_copy();
    delivery
        .acknowledge(receipt.outbox_receipt().unwrap())
        .unwrap_err();

    let forged = PublicCardSessionCommitReceipt {
        admission_entry_id: Some(id(2)),
        admission_key_package_ref: Some(key_ref(3)),
        ..receipt
    };
    assert_eq!(
        PublicCardSessionAggregate::restore(
            source.records.transaction_copy(),
            delivery,
            MlsSessionState::from_snapshot(source.session.snapshot()).unwrap(),
            source.card.clone(),
            anchor,
            forged,
            source.generation,
        )
        .unwrap_err(),
        SecureCommunicationError::RollbackDetected
    );
}

#[test]
fn acknowledged_outbox_receipt_remains_valid_for_the_same_commit() {
    let mut aggregate = aggregate();
    let capsule = capsule_with_id([20; 16]);
    let mut transaction = aggregate.begin_transaction().unwrap();
    let exact = transaction.enqueue_outbox_exact(&capsule).unwrap();
    transaction.mark_transport_accepted(exact).unwrap();
    transaction.acknowledge(exact).unwrap();
    let receipt = transaction.commit().unwrap();

    assert_eq!(receipt.outbox_receipt(), Some(exact));
    assert!(aggregate.delivery().is_acknowledged(exact).unwrap());
    aggregate.verify_anchor().unwrap();
}

#[test]
fn candidate_tampering_freezes_aggregate_before_publication() {
    let mut aggregate = aggregate();
    let result = aggregate.transact(|transaction| {
        transaction
            .records_mut()
            .put(RecordDomain::Identity, [18; 16], b"ok")?;
        transaction.records_mut().tamper_anchor_for_test();
        Ok(())
    });
    assert!(matches!(
        result,
        Err(SecureCommunicationError::RollbackDetected)
    ));
    assert!(aggregate.is_frozen());
}
