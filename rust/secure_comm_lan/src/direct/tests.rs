use super::*;

#[test]
fn public_addresses_exclude_lan_special_use_and_aliases() {
    for value in [
        "127.0.0.1:443",
        "192.168.1.1:443",
        "169.254.1.1:443",
        "0.1.1.1:443",
        "100.64.1.1:443",
        "192.0.0.1:443",
        "192.0.2.1:443",
        "198.18.1.1:443",
        "198.51.100.1:443",
        "203.0.113.1:443",
        "224.0.0.1:443",
        "255.255.255.255:443",
        "8.8.8.8:0",
        "[::1]:443",
        "[::ffff:8.8.8.8]:443",
        "[2001:db8::1]:443",
        "[2002::1]:443",
        "[2001::1]:443",
        "[3fff::1]:443",
    ] {
        assert!(!is_public_address(value.parse().unwrap()), "{value}");
    }
    for value in ["8.8.8.8:443", "1.1.1.1:443", "[2606:4700:4700::1111]:443"] {
        let address = value.parse().unwrap();
        assert!(is_public_address(address), "{value}");
        assert!(!crate::is_lan_address(address));
    }
}

#[test]
fn direct_offer_cannot_be_decoded_as_lan_or_accept_private_routes() {
    let mut value = DirectOffer {
        protocol: "cvt-direct-quic/1".into(),
        candidates: vec![DirectCandidate {
            kind: CandidateKind::Configured,
            address: "8.8.8.8:4433".parse().unwrap(),
        }],
        ice: ice::IceCredentials::new("peer-a", "password-for-peer-a").unwrap(),
        certificate: URL_SAFE.encode([1; 64]),
        expires: offer::unix_seconds().unwrap() + 60,
    };
    let bytes = value.encode().unwrap();
    assert!(DirectOffer::decode(&bytes).is_ok());
    assert!(crate::LanOffer::decode(&bytes).is_err());
    value.candidates[0].address = "127.0.0.1:4433".parse().unwrap();
    assert!(value.encode().is_err());
    value.candidates[0].address = "8.8.8.8:4433".parse().unwrap();
    value.protocol = "cvt-lan-envelope/1".into();
    assert!(value.encode().is_err());
}

fn stun_response(transaction: [u8; 12], address: SocketAddr) -> Vec<u8> {
    let mut value = vec![0, if address.is_ipv4() { 1 } else { 2 }];
    value.extend_from_slice(&(address.port() ^ 0x2112).to_be_bytes());
    let mut mask = vec![0x21, 0x12, 0xa4, 0x42];
    mask.extend_from_slice(&transaction);
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.octets().to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    value.extend(ip.iter().zip(mask).map(|(v, m)| v ^ m));
    let mut result = vec![1, 1];
    result.extend_from_slice(&((value.len() + 4) as u16).to_be_bytes());
    result.extend_from_slice(&[0x21, 0x12, 0xa4, 0x42]);
    result.extend_from_slice(&transaction);
    result.extend_from_slice(&[0, 0x20]);
    result.extend_from_slice(&(value.len() as u16).to_be_bytes());
    result.extend(value);
    result
}

#[test]
fn stun_transaction_lengths_duplicates_and_address_families_are_checked() {
    for address in ["8.8.8.8:4567", "[2606:4700:4700::1111]:12345"] {
        let address = address.parse().unwrap();
        let transaction = [7; 12];
        let bytes = stun_response(transaction, address);
        assert_eq!(stun::decode(&bytes, &transaction).unwrap(), address);
        assert!(stun::decode(&bytes, &[8; 12]).is_err());
        assert!(stun::decode(&bytes[..bytes.len() - 1], &transaction).is_err());
        let mut duplicate = bytes.clone();
        duplicate.extend_from_slice(&bytes[20..]);
        let size = (duplicate.len() - 20) as u16;
        duplicate[2..4].copy_from_slice(&size.to_be_bytes());
        assert!(stun::decode(&duplicate, &transaction).is_err());
        let mut wrong_cookie = bytes;
        wrong_cookie[4] = 0;
        assert!(stun::decode(&wrong_cookie, &transaction).is_err());
    }
}

#[test]
fn direct_and_lan_tls_use_distinct_names() {
    assert_ne!(
        tls::Scope::Lan.server_name(),
        tls::Scope::Direct.server_name()
    );
    assert!(tls::Scope::Lan.accepts("127.0.0.1:4433".parse().unwrap()));
    assert!(!tls::Scope::Direct.accepts("127.0.0.1:4433".parse().unwrap()));
}

#[test]
fn direct_tls_requires_its_protocol_and_exact_certificate_pin() {
    // Exercise TLS over loopback directly, without weakening production public
    // address admission in DirectEndpoint or Scope::Direct.
    crate::endpoint::runtime().unwrap().block_on(async {
        let (config, certificate) = tls::server_for(tls::Scope::Direct).unwrap();
        let server = quinn::Endpoint::server(config, "127.0.0.1:0".parse().unwrap()).unwrap();
        let address = server.local_addr().unwrap();
        let accept_endpoint = server.clone();
        let accepts = tokio::spawn(async move {
            let mut accepted = Vec::new();
            for _ in 0..3 {
                let incoming =
                    tokio::time::timeout(Duration::from_secs(3), accept_endpoint.accept())
                        .await
                        .unwrap()
                        .unwrap();
                if let Ok(Ok(connection)) =
                    tokio::time::timeout(Duration::from_secs(3), incoming).await
                {
                    accepted.push(connection);
                }
            }
            accepted
        });
        let client = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).unwrap();
        let direct = tls::client_for(&certificate, tls::Scope::Direct).unwrap();
        let connection = tokio::time::timeout(
            Duration::from_secs(3),
            client
                .connect_with(direct, address, tls::Scope::Direct.server_name())
                .unwrap(),
        )
        .await
        .unwrap()
        .unwrap();
        let wrong_protocol = tls::client_for(&certificate, tls::Scope::Lan).unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(3),
                client
                    .connect_with(wrong_protocol, address, tls::Scope::Direct.server_name())
                    .unwrap()
            )
            .await
            .unwrap()
            .is_err()
        );
        let (_, other_certificate) = tls::server_for(tls::Scope::Direct).unwrap();
        let wrong_pin = tls::client_for(&other_certificate, tls::Scope::Direct).unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_secs(3),
                client
                    .connect_with(wrong_pin, address, tls::Scope::Direct.server_name())
                    .unwrap()
            )
            .await
            .unwrap()
            .is_err()
        );
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(4), accepts)
                .await
                .unwrap()
                .unwrap()
                .len(),
            1
        );
        connection.close(0u32.into(), b"done");
        client.close(0u32.into(), b"done");
        server.close(0u32.into(), b"done");
    });
}
