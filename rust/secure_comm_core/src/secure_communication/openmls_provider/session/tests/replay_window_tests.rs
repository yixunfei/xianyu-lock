use super::*;

#[test]
fn fifo_hash_index_is_evicted_and_rebuilt_from_snapshot_order() {
    let (initiator_identity, recipient_identity, mut initiator, mut recipient) =
        active_endpoint_pair_with_identities();
    let oldest = [1; 32];
    {
        let provider = recipient.orchestrator.provider_mut();
        provider.seen_application.push_back(oldest);
        provider.seen_application_set.insert(oldest);
        for n in 1_u32..2048 {
            let mut digest = [2; 32];
            digest[..4].copy_from_slice(&n.to_be_bytes());
            provider.seen_application.push_back(digest);
            provider.seen_application_set.insert(digest);
        }
    }
    let wire = initiator.send_at(b"newest", 11).unwrap();
    recipient.receive(&wire).unwrap();
    let provider = recipient.orchestrator.provider();
    assert_eq!(provider.seen_application.len(), 2048);
    assert_eq!(provider.seen_application_set.len(), 2048);
    assert!(!provider.seen_application_set.contains(&oldest));
    let order = provider.seen_application.clone();
    let receipt = trusted_receipt_for(&recipient, 0x42);
    let snapshot = recipient.export_provider_snapshot(&receipt).unwrap();
    assert_eq!(&snapshot.as_bytes()[8..10], &1_u16.to_be_bytes());
    let mut restored = OpenMlsSession::restore_provider_snapshot(
        recipient_identity,
        &initiator_identity.certificate().encode().unwrap(),
        initiator_identity.mls_leaf_public_key(),
        initiator_identity.root_public_key(),
        None,
        11,
        SessionRole::Recipient,
        &recipient.snapshot().unwrap(),
        &receipt,
        snapshot.as_bytes(),
    )
    .unwrap();
    assert_eq!(restored.orchestrator.provider().seen_application, order);
    assert_eq!(
        restored.orchestrator.provider().seen_application_set.len(),
        2048
    );
    assert_eq!(
        restored.receive(&wire),
        Err(SecureCommunicationError::ReplayDetected)
    );
}
