use super::*;

#[test]
fn ephemeral_clock_cannot_move_back_after_an_observed_expiry() {
    let mut endpoint = EphemeralEndpoint::create(10).unwrap();
    assert_eq!(endpoint.execute(INVITATION, 70, &[]), Err(Error::Expired));
    assert_eq!(
        endpoint.execute(INVITATION, 10, &[]),
        Err(Error::RollbackDetected)
    );
}

fn paired() -> (EphemeralEndpoint, EphemeralEndpoint) {
    let mut left = EphemeralEndpoint::create(10).unwrap();
    let mut right = EphemeralEndpoint::create(10).unwrap();
    let l = left.execute(INVITATION, 10, &[]).unwrap();
    let r = right.execute(INVITATION, 10, &[]).unwrap();
    let lc = left.execute(INSPECT_PEER, 10, &r).unwrap();
    let rc = right.execute(INSPECT_PEER, 10, &l).unwrap();
    let role = left.execute(CONFIRM_PEER, 10, &rc).unwrap()[0];
    right.execute(CONFIRM_PEER, 10, &lc).unwrap();
    if role == 1 {
        (left, right)
    } else {
        (right, left)
    }
}

fn active() -> (EphemeralEndpoint, EphemeralEndpoint) {
    let (mut a, mut b) = paired();
    let welcome = a.execute(WELCOME, 10, &[]).unwrap();
    let ack = b.execute(JOIN, 10, &welcome).unwrap();
    assert!(a.execute(SEND, 10, b"before ack").is_err());
    assert!(b.execute(SEND, 10, b"before flush").is_err());
    b.execute(ACK_WRITTEN, 10, &[]).unwrap();
    a.execute(ACCEPT_ACK, 10, &ack).unwrap();
    (a, b)
}

#[test]
fn ephemeral_real_mls_pairing_messages_and_two_epochs() {
    let (mut a, mut b) = active();
    for epoch in 1..=3 {
        assert_eq!(a.session.as_ref().unwrap().epoch(), epoch);
        let ab = a.execute(SEND, 10, b"A to B").unwrap();
        assert_eq!(&*b.execute(RECEIVE, 10, &ab).unwrap(), b"A to B");
        let ba = b.execute(SEND, 10, b"B to A").unwrap();
        assert_eq!(&*a.execute(RECEIVE, 10, &ba).unwrap(), b"B to A");
        if epoch == 3 {
            break;
        }
        let (coordinator, follower) = if a.session.as_ref().unwrap().state().local_is_coordinator()
        {
            (&mut a, &mut b)
        } else {
            (&mut b, &mut a)
        };
        let commit = coordinator.execute(UPDATE, 10, &[]).unwrap();
        assert_eq!(coordinator.session.as_ref().unwrap().epoch(), epoch);
        coordinator.execute(COMMIT_WRITTEN, 10, &[]).unwrap();
        let ack = follower.execute(ACCEPT_COMMIT, 10, &commit).unwrap();
        follower.execute(COMMIT_ACK_WRITTEN, 10, &[]).unwrap();
        coordinator.execute(ACCEPT_COMMIT_ACK, 10, &ack).unwrap();
    }
}

#[test]
fn ephemeral_rejects_wrong_peer_expired_and_duplicate_invitation() {
    let mut a = EphemeralEndpoint::create(10).unwrap();
    let mut b = EphemeralEndpoint::create(10).unwrap();
    let invitation = b.execute(INVITATION, 10, &[]).unwrap();
    assert!(a.execute(INSPECT_PEER, 14, &invitation).is_err());
    assert_eq!(
        a.execute(INSPECT_PEER, 10, &invitation),
        Err(Error::RollbackDetected)
    );
    // Duplicate/wrong-peer cases use a fresh endpoint; an expired observation
    // must not be reset by moving the caller's clock backwards.
    let mut a = EphemeralEndpoint::create(10).unwrap();
    a.execute(INSPECT_PEER, 10, &invitation).unwrap();
    assert!(a.execute(INSPECT_PEER, 10, &invitation).is_err());
    assert!(a.execute(CONFIRM_PEER, 10, &[0; 16]).is_err());
    assert!(a.session.is_none());
    assert!(a.execute(WELCOME, 10, &[]).is_err());
}

#[test]
fn ephemeral_replay_and_recreated_endpoint_cannot_receive_old_wire() {
    let (mut a, mut b) = active();
    let wire = a.execute(SEND, 10, b"ephemeral").unwrap();
    b.execute(RECEIVE, 10, &wire).unwrap();
    assert!(b.execute(RECEIVE, 10, &wire).is_err());
    drop(b);
    let mut fresh = EphemeralEndpoint::create(10).unwrap();
    assert!(fresh.execute(RECEIVE, 10, &wire).is_err());
}

#[test]
fn ephemeral_pairing_timeout_and_self_invitation_fail_closed() {
    let mut a = EphemeralEndpoint::create(10).unwrap();
    let own = a.execute(INVITATION, 10, &[]).unwrap();
    assert!(a.execute(INSPECT_PEER, 10, &own).is_err());
    a.created = Instant::now() - Duration::from_secs(121);
    assert!(a.execute(INVITATION, 10, &[]).is_err());
}

#[test]
fn ephemeral_threshold_requires_authenticated_update_before_next_body() {
    let (mut a, mut b) = active();
    let (coordinator, follower) = if a.session.as_ref().unwrap().state().local_is_coordinator() {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    for _ in 0..100 {
        let message = follower.execute(SEND, 10, b"threshold").unwrap();
        assert_eq!(
            &*coordinator.execute(RECEIVE, 10, &message).unwrap(),
            b"threshold"
        );
    }
    for endpoint in [&mut *coordinator, &mut *follower] {
        let status = endpoint.execute(STATUS, 10, &[]).unwrap();
        assert_eq!(status.len(), 11);
        assert_eq!(status[10], 1);
        assert!(endpoint.execute(SEND, 10, b"must update first").is_err());
    }
    let request = follower.execute(REQUEST_SEND, 10, &[]).unwrap();
    coordinator.execute(REQUEST_RECEIVE, 10, &request).unwrap();
    let commit = coordinator.execute(UPDATE, 10, &[]).unwrap();
    coordinator.execute(COMMIT_WRITTEN, 10, &[]).unwrap();
    let ack = follower.execute(ACCEPT_COMMIT, 10, &commit).unwrap();
    follower.execute(COMMIT_ACK_WRITTEN, 10, &[]).unwrap();
    coordinator.execute(ACCEPT_COMMIT_ACK, 10, &ack).unwrap();
    for endpoint in [&mut *coordinator, &mut *follower] {
        let status = endpoint.execute(STATUS, 10, &[]).unwrap();
        assert_eq!(&status[2..10], &2u64.to_le_bytes());
        assert_eq!(status[10], 0);
    }
    let message = follower.execute(SEND, 10, b"new epoch").unwrap();
    assert_eq!(
        &*coordinator.execute(RECEIVE, 10, &message).unwrap(),
        b"new epoch"
    );
}

#[test]
fn ephemeral_update_request_rejects_tampered_mls_ciphertext() {
    let (mut a, mut b) = active();
    let (coordinator, follower) = if a.session.as_ref().unwrap().state().local_is_coordinator() {
        (&mut a, &mut b)
    } else {
        (&mut b, &mut a)
    };
    let mut request = follower.execute(REQUEST_SEND, 10, &[]).unwrap();
    let last = request.len() - 1;
    request[last] ^= 1;
    assert!(coordinator.execute(REQUEST_RECEIVE, 10, &request).is_err());
}
