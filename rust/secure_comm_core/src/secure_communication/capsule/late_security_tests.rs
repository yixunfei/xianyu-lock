use super::*;

#[test]
fn compromised_late_capability_cannot_reconstruct_an_already_consumed_successor() {
    let secret = [71; SECRET_BYTES];
    let generation = [72; CONVERSATION_GENERATION_BYTES];
    let mut sender = DeliveryChain::for_sending(secret, generation, [1; 32], [2; 32]).unwrap();
    let mut receiver = DeliveryChain::for_receiving(secret, generation, [2; 32], [1; 32]).unwrap();
    let late = sender
        .seal(ObjectKind::Ack, [73; 16], 1, 0, b"late")
        .unwrap();
    let consumed = sender
        .seal(ObjectKind::Ack, [74; 16], 1, 0, b"consumed")
        .unwrap();
    receiver.open(&consumed).unwrap();

    let cached = &receiver.receive_window.as_ref().unwrap().by_counter[&0];
    assert!(cached.next_secret.is_none());
    let first_step = derive_step(&secret, &generation, receiver.direction, 0).unwrap();
    let snapshot = receiver.snapshot().unwrap();
    // The former schema persisted exactly this successor and exposed the next
    // consumed message's complete outer-ratchet chain to a late-cache compromise.
    assert!(
        !snapshot
            .as_bytes()
            .windows(SECRET_BYTES)
            .any(|row| row == &*first_step.next_secret)
    );
    assert_eq!(&snapshot.as_bytes()[..8], b"CVTDCS01");

    let mut attacker =
        DeliveryChain::for_receiving(*cached.capsule_material, generation, [2; 32], [1; 32])
            .unwrap();
    assert!(attacker.open(&consumed).is_err());
    let mut restored = DeliveryChain::from_snapshot(snapshot).unwrap();
    assert!(
        restored.receive_window.as_ref().unwrap().by_counter[&0]
            .next_secret
            .is_none()
    );
    assert_eq!(restored.open(&late).unwrap().payload.as_slice(), b"late");
    assert!(restored.open(&late).is_err());
    assert!(restored.open(&consumed).is_err());
}

#[test]
fn every_skipped_slot_remains_a_single_message_capability_after_another_jump() {
    let mut sender = DeliveryChain::for_sending([81; 32], [82; 16], [1; 32], [2; 32]).unwrap();
    let mut receiver = DeliveryChain::for_receiving([81; 32], [82; 16], [2; 32], [1; 32]).unwrap();
    let messages: Vec<_> = (0..5)
        .map(|i| {
            sender
                .seal(ObjectKind::Ack, [i + 1; 16], 1, 0, b"message")
                .unwrap()
        })
        .collect();
    receiver.open(&messages[2]).unwrap();
    receiver.open(&messages[4]).unwrap();
    let window = receiver.receive_window.as_ref().unwrap();
    for counter in [0, 1, 3] {
        assert!(window.by_counter[&counter].next_secret.is_none());
    }
    assert!(!window.by_counter.contains_key(&2));
    for counter in [1, 0, 3] {
        receiver.open(&messages[counter]).unwrap();
    }
    assert_eq!(receiver.counter(), 5);
    assert_eq!(
        receiver
            .receive_window
            .as_ref()
            .unwrap()
            .by_counter
            .range(..5)
            .count(),
        0
    );
}
