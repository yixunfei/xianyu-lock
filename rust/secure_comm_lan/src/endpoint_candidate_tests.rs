//! Shared candidate scheduler on real loopback QUIC; not public NAT acceptance.
use super::*;

fn endpoint() -> LanEndpoint {
    LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap()
}

fn finish(sender: &LanEndpoint, id: u64) -> LanResult<()> {
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = loop {
        if let Some(result) = sender.poll_send(id).unwrap().result {
            break result;
        }
        assert!(
            Instant::now() < deadline,
            "candidate operation did not terminate"
        );
        std::thread::sleep(Duration::from_millis(2));
    };
    sender.release_send(id).unwrap();
    result
}

#[test]
fn blackholed_preferred_route_does_not_block_the_reachable_candidate() {
    let sender = endpoint();
    let receiver = endpoint();
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let id = sender
        .inner
        .start_send_candidates(
            vec![
                blackhole.local_addr().unwrap(),
                receiver.offer().unwrap().address,
            ],
            receiver.offer().unwrap().certificate_bytes().unwrap(),
            Some(receiver.offer().unwrap().capability_bytes().unwrap()),
            b"one exact capsule",
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(finish(&sender, id), Ok(()));
    assert_eq!(receiver.take().unwrap().unwrap(), b"one exact capsule");
    assert!(receiver.take().unwrap().is_none());
    runtime().unwrap().block_on(async {
        // Quinn retains closed connections for three PTOs (about three seconds
        // before an RTT sample); allow bounded scheduler margin for draining.
        tokio::time::timeout(Duration::from_secs(5), sender.inner.endpoint.wait_idle())
            .await
            .unwrap();
    });
    assert_eq!(sender.inner.endpoint.open_connections(), 0);
}

#[test]
fn wrong_certificate_candidate_never_receives_application_bytes() {
    let sender = endpoint();
    let imposter = endpoint();
    let receiver = endpoint();
    let id = sender
        .inner
        .start_send_candidates(
            vec![
                imposter.offer().unwrap().address,
                receiver.offer().unwrap().address,
            ],
            receiver.offer().unwrap().certificate_bytes().unwrap(),
            Some(receiver.offer().unwrap().capability_bytes().unwrap()),
            b"pinned destination only",
            Duration::from_secs(2),
            Duration::from_secs(3),
        )
        .unwrap();
    assert_eq!(finish(&sender, id), Ok(()));
    assert!(imposter.take().unwrap().is_none());
    assert_eq!(
        receiver.take().unwrap().unwrap(),
        b"pinned destination only"
    );
}

#[test]
fn cancellation_and_total_deadline_stop_all_candidates_before_reuse() {
    let sender = endpoint();
    let receiver = endpoint();
    let blackhole = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let other = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    for cancel in [true, false] {
        let id = sender
            .inner
            .start_send_candidates(
                vec![blackhole.local_addr().unwrap(), other.local_addr().unwrap()],
                receiver.offer().unwrap().certificate_bytes().unwrap(),
                Some(receiver.offer().unwrap().capability_bytes().unwrap()),
                b"never sent",
                Duration::from_millis(250),
                Duration::from_millis(250),
            )
            .unwrap();
        if cancel {
            sender.cancel_send(id).unwrap();
        }
        let result = finish(&sender, id);
        if cancel {
            assert_eq!(result, Err(LanError::Cancelled));
        } else {
            assert!(matches!(
                result,
                Err(LanError::Timeout | LanError::ConnectTimeout)
            ));
        }
        runtime().unwrap().block_on(async {
            tokio::time::timeout(Duration::from_secs(5), sender.inner.endpoint.wait_idle())
                .await
                .unwrap();
        });
        assert_eq!(sender.inner.endpoint.open_connections(), 0);
    }
    sender
        .send_exact(receiver.offer().unwrap(), b"reuse")
        .unwrap();
    assert_eq!(receiver.take().unwrap().unwrap(), b"reuse");
}

#[test]
fn receipt_loss_never_retries_payload_on_another_candidate() {
    let sender = endpoint();
    let _entered = runtime().unwrap().enter();
    let (config, certificate) = tls::server().unwrap();
    let primary = Endpoint::server(config.clone(), "127.0.0.1:0".parse().unwrap()).unwrap();
    let backup = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let addresses = vec![primary.local_addr().unwrap(), backup.local_addr().unwrap()];
    let backup = Inner::start(
        backup,
        certificate.clone(),
        tls::Scope::Lan,
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap();
    let worker = runtime().unwrap().spawn(async move {
        tokio::time::timeout(Duration::from_secs(3), async {
            let connection = primary.accept().await.unwrap().await.unwrap();
            let (_, mut receive) = connection.accept_bi().await.unwrap();
            let bytes = wire::receive(&mut receive).await.unwrap();
            connection.close(0u32.into(), b"receipt lost");
            bytes
        })
        .await
        .unwrap()
    });
    let id = sender
        .inner
        .start_send_candidates(
            addresses,
            certificate,
            None,
            b"do not replay",
            Duration::from_secs(1),
            Duration::from_secs(2),
        )
        .unwrap();
    assert!(finish(&sender, id).is_err());
    assert_eq!(
        runtime().unwrap().block_on(worker).unwrap(),
        b"do not replay"
    );
    assert!(backup.take().unwrap().is_none());
    backup.close();
}

#[test]
fn direct_alpn_candidate_probe_sends_no_envelope() {
    runtime().unwrap().block_on(async {
        tokio::time::timeout(Duration::from_secs(4), async {
            let (config, certificate) = tls::server_for(tls::Scope::Direct).unwrap();
            let server = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
            let address = server.local_addr().unwrap();
            let passive = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            let client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
            let accept = tokio::spawn(async move {
                let connection = server.accept().await.unwrap().await.unwrap();
                assert!(connection.accept_bi().await.is_err());
            });
            let connection = connect::connect_candidates(
                &client,
                &[passive.local_addr().unwrap(), address],
                &certificate,
                tls::Scope::Direct,
                Duration::from_secs(1),
            )
            .await
            .unwrap();
            assert_eq!(connection.0.remote_address(), address);
            drop(connection);
            accept.await.unwrap();
            client.wait_idle().await;
            assert_eq!(client.open_connections(), 0);
        })
        .await
        .unwrap();
    });
}
