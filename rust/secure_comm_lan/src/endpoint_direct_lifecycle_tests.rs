//! Real QUIC body transfer across the admission deadline. Loopback bypasses
//! only the public-address/ICE setup; ICE authentication has separate tests.
use super::*;
use sha2::{Digest, Sha256};

fn receiver(revoked: Arc<AtomicBool>) -> Arc<Inner> {
    let (config, certificate) = tls::server_for(tls::Scope::Direct).unwrap();
    Arc::new(Inner {
        scope: tls::Scope::Direct,
        certificate,
        endpoint: Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap(),
        queue: Mutex::new(VecDeque::new()),
        capability: None,
        admission: Arc::new(Admission::default()),
        discovery: Mutex::new(None),
        deadline: Instant::now() + Duration::from_millis(600),
        closed: AtomicBool::new(false),
        sending: Mutex::new(None),
        connections: Arc::new(Semaphore::new(8)),
        payloads: Arc::new(Semaphore::new(4)),
        revoked: Arc::new(move || revoked.load(Ordering::Acquire)),
    })
}

async fn transfer_across_expiry(termination: u8) {
    let revoked = Arc::new(AtomicBool::new(false));
    let inner = receiver(revoked.clone());
    let watching = tokio::spawn(watch_expiry(Arc::downgrade(&inner)));
    let serving = inner.clone();
    let receiving = tokio::spawn(async move {
        let incoming = serving.endpoint.accept().await.unwrap();
        receive_connection(&serving, incoming).await
    });
    let client = Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
    let connection = client
        .connect_with(
            tls::client_for(&inner.certificate, tls::Scope::Direct).unwrap(),
            inner.endpoint.local_addr().unwrap(),
            tls::Scope::Direct.server_name(),
        )
        .unwrap()
        .await
        .unwrap();
    let (mut send, mut receive) = connection.open_bi().await.unwrap();
    let body = b"authenticated before expiry, completed after expiry";
    let digest: [u8; 32] = Sha256::digest(body).into();
    let mut header = b"CVTLAN01".to_vec();
    header.extend_from_slice(&(body.len() as u32).to_be_bytes());
    header.extend_from_slice(&digest);
    send.write_all(&header).await.unwrap();
    tokio::time::timeout(Duration::from_millis(400), async {
        while inner.payloads.available_permits() == 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(inner.check(), Ok(()));
    tokio::time::sleep_until((inner.deadline + Duration::from_millis(120)).into()).await;
    assert_eq!(inner.check(), Err(LanError::Expired));
    match termination {
        1 => inner.close(),
        2 => revoked.store(true, Ordering::Release),
        _ => {}
    }
    let _ = send.write_all(body).await;
    let _ = send.finish();
    let receipt =
        tokio::time::timeout(Duration::from_secs(1), wire::receipt(&mut receive, digest)).await;
    let received = receiving.await.unwrap();
    if termination == 0 {
        assert_eq!(receipt.unwrap(), Ok(()));
        assert_eq!(received, Ok(()));
        assert_eq!(inner.take().unwrap().unwrap(), body);
        // Expiry watcher disables TLS admission, even though the drain lives.
        let late = client
            .connect_with(
                tls::client_for(&inner.certificate, tls::Scope::Direct).unwrap(),
                inner.endpoint.local_addr().unwrap(),
                tls::Scope::Direct.server_name(),
            )
            .unwrap();
        assert!(!matches!(
            tokio::time::timeout(Duration::from_millis(300), late).await,
            Ok(Ok(_))
        ));
    } else {
        assert!(received.is_err());
        assert!(inner.queue.lock().unwrap().is_empty());
    }
    inner.close();
    watching.await.unwrap();
    client.close(VarInt::from_u32(0), b"test complete");
}

#[test]
fn admitted_direct_body_survives_expiry_but_not_close_or_revocation() {
    runtime().unwrap().block_on(async {
        for termination in 0..3 {
            tokio::time::timeout(Duration::from_secs(4), transfer_across_expiry(termination))
                .await
                .unwrap();
        }
    });
}
