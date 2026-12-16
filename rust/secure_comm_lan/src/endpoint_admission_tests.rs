//! Actual loopback QUIC competition and phased progress budgets.
use super::*;
use sha2::{Digest, Sha256};

fn endpoint(ip: &str) -> LanEndpoint {
    LanEndpoint::start(
        format!("{ip}:0").parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap()
}

#[test]
fn wrong_capability_never_allocates_a_queue_entry_and_valid_peer_can_follow() {
    let receiver = endpoint("127.0.0.1");
    let sender = endpoint("127.0.0.2");
    let mut wrong = receiver.offer().unwrap().clone();
    wrong.receive_capability = URL_SAFE.encode([7; 32]);
    assert!(sender.send_exact(&wrong, b"unauthorized").is_err());
    assert_eq!(receiver.status(None).unwrap().queued, 0);
    sender
        .send_exact(receiver.offer().unwrap(), b"authorized")
        .unwrap();
    assert_eq!(receiver.take().unwrap().unwrap(), b"authorized");
}

#[test]
fn four_unadmitted_slow_peers_do_not_starve_legitimate_transfer() {
    let receiver = endpoint("127.0.0.1");
    let rightful = endpoint("127.0.0.6");
    runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut attackers = Vec::new();
            for index in 2..=5 {
                let client =
                    Endpoint::client(format!("127.0.0.{index}:0").parse().unwrap()).unwrap();
                let peer = receiver.offer().unwrap();
                let connection = client
                    .connect_with(tls::client(peer).unwrap(), peer.address, tls::SERVER_NAME)
                    .unwrap()
                    .await
                    .unwrap();
                let (mut send, receive) = connection.open_bi().await.unwrap();
                send.write_all(&[0]).await.unwrap();
                attackers.push((client, connection, send, receive));
            }
            // Give the server an opportunity to enter all four capability reads.
            tokio::time::sleep(Duration::from_millis(20)).await;
            let peer = receiver.offer().unwrap().clone();
            let id = rightful
                .start_send(
                    &peer,
                    b"fair access",
                    Duration::from_secs(1),
                    Duration::from_secs(2),
                )
                .unwrap();
            loop {
                if let Some(result) = rightful.poll_send(id).unwrap().result {
                    result.unwrap();
                    rightful.release_send(id).unwrap();
                    break;
                }
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
            assert_eq!(receiver.take().unwrap().unwrap(), b"fair access");
            for (_, connection, _, _) in &attackers {
                tokio::time::timeout(Duration::from_secs(1), connection.closed())
                    .await
                    .unwrap();
            }
            assert_eq!(receiver.status(None).unwrap().queued, 0);
        })
        .await
        .unwrap();
    });
}

#[test]
fn authenticated_header_body_and_fin_each_have_total_progress_budgets() {
    let receiver = endpoint("127.0.0.1");
    runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(5), async {
            for phase in 0..3 {
                let client = Endpoint::client("127.0.0.2:0".parse().unwrap()).unwrap();
                let peer = receiver.offer().unwrap();
                let connection = client
                    .connect_with(tls::client(peer).unwrap(), peer.address, tls::SERVER_NAME)
                    .unwrap()
                    .await
                    .unwrap();
                let (mut send, _) = connection.open_bi().await.unwrap();
                send.write_all(&peer.capability_bytes().unwrap())
                    .await
                    .unwrap();
                let mut header = b"CVTLAN01".to_vec();
                header.extend_from_slice(&1024u32.to_be_bytes());
                header.extend_from_slice(&Sha256::digest(vec![42; 1024]));
                send.write_all(if phase == 0 { &header[..1] } else { &header })
                    .await
                    .unwrap();
                if phase == 1 {
                    send.write_all(&[42]).await.unwrap();
                }
                if phase == 2 {
                    send.write_all(&vec![42; 1024]).await.unwrap();
                }
                // No FIN and no sufficient application progress; QUIC traffic
                // or an open connection cannot refresh the phase deadline.
                tokio::time::timeout(Duration::from_millis(1500), connection.closed())
                    .await
                    .unwrap();
                assert_eq!(receiver.status(None).unwrap().queued, 0);
            }
        })
        .await
        .unwrap();
    });
}

#[test]
fn queue_per_source_budget_leaves_space_for_another_admitted_source() {
    let receiver = endpoint("127.0.0.1");
    let first = "192.168.1.2".parse().unwrap();
    let second = "192.168.1.3".parse().unwrap();
    assert!(receiver.inner.enqueue(first, vec![1]));
    assert!(receiver.inner.enqueue(first, vec![2]));
    assert!(!receiver.inner.enqueue(first, vec![3]));
    assert!(receiver.inner.enqueue(second, vec![4]));
    assert!(receiver.inner.enqueue(second, vec![5]));
    assert_eq!(receiver.status(None).unwrap().queued, 4);
}
