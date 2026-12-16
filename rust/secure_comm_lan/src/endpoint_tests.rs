use super::*;

#[test]
fn cancelling_a_pending_handshake_wakes_the_sender() {
    let first = Arc::new(
        LanEndpoint::start(
            "127.0.0.1:0".parse().unwrap(),
            Duration::from_secs(120),
            Arc::new(|| false),
        )
        .unwrap(),
    );
    let _entered = runtime().unwrap().enter();
    let (config, cert) = tls::server().unwrap();
    // Deliberately never accept the incoming handshake.
    let passive = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let peer = LanOffer {
        version: 1,
        address: passive.local_addr().unwrap(),
        certificate: URL_SAFE.encode(cert),
        receive_capability: URL_SAFE.encode([7; 32]),
        expires: offer::unix_seconds().unwrap() + 120,
    };
    let sender = first.clone();
    let (done, result) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        done.send(sender.send_exact(&peer, b"cancelled")).unwrap();
    });
    std::thread::sleep(Duration::from_millis(100));
    first.close();
    assert!(
        result
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .is_err()
    );
    worker.join().unwrap();
    passive.close(VarInt::from_u32(0), b"finished");
}

#[test]
fn malformed_lengths_and_trailing_bytes_never_enter_the_queue() {
    let first = LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap();
    let second = LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap();
    runtime().unwrap().block_on(async {
        for length in [0, MAX_BYTES + 1] {
            let peer = second.offer().unwrap();
            let connection = first
                .inner
                .endpoint
                .connect_with(tls::client(peer).unwrap(), peer.address, tls::SERVER_NAME)
                .unwrap()
                .await
                .unwrap();
            let (mut send, mut receive) = connection.open_bi().await.unwrap();
            let mut invalid = peer.capability_bytes().unwrap().to_vec();
            invalid.extend_from_slice(b"CVTLAN01");
            invalid.extend_from_slice(&(length as u32).to_be_bytes());
            invalid.extend_from_slice(&[0_u8; 32]);
            send.write_all(&invalid).await.unwrap();
            send.finish().unwrap();
            let result =
                tokio::time::timeout(Duration::from_secs(2), receive.read(&mut [0_u8; 1])).await;
            assert!(result.unwrap().is_err());
            assert_eq!(second.status(None).unwrap().queued, 0);
            connection.close(VarInt::from_u32(0), b"finished");
        }
    });
}

#[test]
fn direct_expiry_closes_admission_but_preserves_bounded_drain() {
    let revoked = Arc::new(AtomicBool::new(false));
    let flag = revoked.clone();
    let inner = {
        let _entered = runtime().unwrap().enter();
        let (config, certificate) = tls::server_for(tls::Scope::Direct).unwrap();
        let endpoint = Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        Inner::start(endpoint, certificate, tls::Scope::Direct,
            Duration::from_millis(40), Arc::new(move || flag.load(Ordering::Acquire))).unwrap()
    };
    assert_eq!(inner.check(), Ok(()));
    std::thread::sleep(Duration::from_millis(180));
    assert_eq!(inner.check(), Err(LanError::Expired));
    assert_eq!(inner.check_transport(), Ok(()));
    assert!(inner.enqueue("127.0.0.1".parse().unwrap(), b"admitted result".to_vec()));
    assert_eq!(inner.take().unwrap().unwrap(), b"admitted result");
    revoked.store(true, Ordering::Release);
    assert_eq!(inner.check_transport(), Err(LanError::Closed));
    inner.close();
    assert!(inner.take().is_err());
}
