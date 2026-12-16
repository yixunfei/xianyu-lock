use super::*;
use crate::LanSendPhase;

fn endpoint() -> LanEndpoint {
    LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap()
}

fn raw_peer() -> (Endpoint, LanOffer) {
    let _entered = runtime().unwrap().enter();
    let (config, certificate) = tls::server().unwrap();
    let peer = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let offer = LanOffer {
        version: 1,
        address: peer.local_addr().unwrap(),
        certificate: URL_SAFE.encode(certificate),
        receive_capability: URL_SAFE.encode([7; 32]),
        expires: offer::unix_seconds().unwrap() + 120,
    };
    (peer, offer)
}

fn wait_for(
    endpoint: &LanEndpoint,
    id: u64,
    condition: impl Fn(&crate::LanSendSnapshot) -> bool,
) -> crate::LanSendSnapshot {
    let deadline = Instant::now() + Duration::from_secs(3);
    loop {
        let snapshot = endpoint.poll_send(id).unwrap();
        if condition(&snapshot) {
            return snapshot;
        }
        assert!(
            Instant::now() < deadline,
            "send did not reach the expected state: {snapshot:?}"
        );
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
fn targeted_cancel_keeps_listener_queue_and_subsequent_sends_alive() {
    let sender = endpoint();
    let receiver = endpoint();
    receiver
        .send_exact(sender.offer().unwrap(), b"already queued")
        .unwrap();
    let (passive, offer) = raw_peer();
    let id = sender
        .start_send(
            &offer,
            b"cancel",
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(sender.release_send(id), Err(LanError::Busy));
    assert_eq!(sender.cancel_send(id + 1), Err(LanError::InvalidInput));
    sender.cancel_send(id).unwrap();
    let stopped = wait_for(&sender, id, |s| s.result.is_some());
    assert_eq!(stopped.result, Some(Err(LanError::Cancelled)));
    assert_eq!(sender.take().unwrap().unwrap(), b"already queued");
    sender.release_send(id).unwrap();
    let next = sender
        .start_send(
            receiver.offer().unwrap(),
            b"next",
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
    assert_ne!(id, next);
    assert_eq!(sender.cancel_send(id), Err(LanError::InvalidInput));
    assert_eq!(
        wait_for(&sender, next, |s| s.result.is_some()).result,
        Some(Ok(()))
    );
    sender.release_send(next).unwrap();
    assert_eq!(receiver.take().unwrap().unwrap(), b"next");
    passive.close(VarInt::from_u32(0), b"finished");
}

#[test]
fn payload_progress_is_observable_before_receipt_and_completion() {
    let sender = endpoint();
    let (peer, offer) = raw_peer();
    let (first_chunk, observed) = std::sync::mpsc::channel();
    let (resume, paused) = tokio::sync::oneshot::channel();
    let (received, full) = std::sync::mpsc::channel();
    let (acknowledge, ack) = tokio::sync::oneshot::channel();
    let worker = runtime().unwrap().spawn(async move {
        tokio::time::timeout(Duration::from_secs(5), async {
            let connection = peer.accept().await.unwrap().await.unwrap();
            let (mut send, mut receive) = connection.accept_bi().await.unwrap();
            wire::admit(&mut receive, Some(&[7; 32])).await.unwrap();
            let mut header = [0_u8; 44];
            receive.read_exact(&mut header).await.unwrap();
            let mut bytes = vec![0; MAX_BYTES];
            receive.read_exact(&mut bytes[..16384]).await.unwrap();
            first_chunk.send(()).unwrap();
            paused.await.unwrap();
            receive.read_exact(&mut bytes[16384..]).await.unwrap();
            assert!(receive.read(&mut [0; 1]).await.unwrap().is_none());
            assert!(bytes.iter().all(|b| *b == 42));
            received.send(()).unwrap();
            ack.await.unwrap();
            wire::acknowledge(&mut send, &bytes, true).await;
        })
        .await
        .unwrap();
    });
    let id = sender
        .start_send(
            &offer,
            &vec![42; MAX_BYTES],
            Duration::from_secs(3),
            Duration::from_secs(5),
        )
        .unwrap();
    observed.recv_timeout(Duration::from_secs(2)).unwrap();
    let partial = wait_for(&sender, id, |s| s.bytes_transferred > 0);
    assert!(partial.bytes_transferred < MAX_BYTES);
    assert_eq!(partial.phase, LanSendPhase::Transferring);
    assert_eq!(partial.result, None);
    resume.send(()).unwrap();
    full.recv_timeout(Duration::from_secs(2)).unwrap();
    let waiting = wait_for(&sender, id, |s| s.phase == LanSendPhase::AwaitingReceipt);
    assert_eq!(waiting.bytes_transferred, MAX_BYTES);
    assert_eq!(waiting.result, None);
    acknowledge.send(()).unwrap();
    assert_eq!(
        wait_for(&sender, id, |s| s.result.is_some()).result,
        Some(Ok(()))
    );
    sender.release_send(id).unwrap();
    runtime().unwrap().block_on(worker).unwrap();
}

#[test]
fn cancelled_receipt_wait_does_not_claim_remote_delivery_was_undone() {
    let sender = endpoint();
    let (peer, offer) = raw_peer();
    let (received, full) = std::sync::mpsc::channel();
    let worker = runtime().unwrap().spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), async {
            let connection = peer.accept().await.unwrap().await.unwrap();
            let (_send, mut receive) = connection.accept_bi().await.unwrap();
            let bytes = wire::receive_admitted(&mut receive, Some(&[7; 32]))
                .await
                .unwrap();
            received.send(bytes).unwrap();
            connection.closed().await;
        })
        .await
        .unwrap();
    });
    let id = sender
        .start_send(
            &offer,
            b"opaque bytes",
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(
        full.recv_timeout(Duration::from_secs(2)).unwrap(),
        b"opaque bytes"
    );
    wait_for(&sender, id, |s| s.phase == LanSendPhase::AwaitingReceipt);
    sender.cancel_send(id).unwrap();
    assert_eq!(
        wait_for(&sender, id, |s| s.result.is_some()).result,
        Some(Err(LanError::Cancelled))
    );
    sender.release_send(id).unwrap();
    assert!(sender.status(None).is_ok());
    runtime().unwrap().block_on(worker).unwrap();
}

#[test]
fn handshake_timeout_is_classified_and_does_not_close_endpoint() {
    let sender = endpoint();
    let (peer, offer) = raw_peer();
    let id = sender
        .start_send(
            &offer,
            b"timeout",
            Duration::from_millis(80),
            Duration::from_secs(1),
        )
        .unwrap();
    assert_eq!(
        wait_for(&sender, id, |s| s.result.is_some()).result,
        Some(Err(LanError::ConnectTimeout))
    );
    sender.release_send(id).unwrap();
    assert!(sender.status(None).is_ok());
    peer.close(VarInt::from_u32(0), b"finished");
}

#[test]
fn receipt_idle_and_total_timeouts_are_independent() {
    for (delay, idle, total, expected) in [
        (0, 150, 1000, LanError::IdleTimeout),
        (200, 400, 500, LanError::Timeout),
    ] {
        let sender = endpoint();
        let (peer, offer) = raw_peer();
        let worker = runtime().unwrap().spawn(async move {
            tokio::time::timeout(Duration::from_secs(3), async {
                let incoming = peer.accept().await.unwrap();
                tokio::time::sleep(Duration::from_millis(delay)).await;
                let connection = incoming.await.unwrap();
                let (_send, mut receive) = connection.accept_bi().await.unwrap();
                wire::receive_admitted(&mut receive, Some(&[7; 32]))
                    .await
                    .unwrap();
                connection.closed().await;
            })
            .await
            .unwrap();
        });
        let id = sender
            .start_send(
                &offer,
                b"waiting",
                Duration::from_millis(idle),
                Duration::from_millis(total),
            )
            .unwrap();
        assert_eq!(
            wait_for(&sender, id, |s| s.result.is_some()).result,
            Some(Err(expected))
        );
        sender.release_send(id).unwrap();
        runtime().unwrap().block_on(worker).unwrap();
    }
}

#[test]
fn caller_budget_above_thirty_seconds_is_admitted_and_cancellable() {
    let sender = endpoint();
    let (peer, offer) = raw_peer();
    let id = sender
        .start_send(
            &offer,
            b"long transfer",
            Duration::from_secs(15),
            Duration::from_secs(30 * 60),
        )
        .unwrap();
    sender.cancel_send(id).unwrap();
    assert_eq!(
        wait_for(&sender, id, |s| s.result.is_some()).result,
        Some(Err(LanError::Cancelled))
    );
    sender.release_send(id).unwrap();
    assert_eq!(
        sender.start_send(
            &offer,
            b"too long",
            Duration::from_secs(15),
            Duration::from_secs(30 * 60 + 1)
        ),
        Err(LanError::InvalidInput)
    );
    peer.close(VarInt::from_u32(0), b"finished");
}
