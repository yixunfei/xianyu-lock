//! Loopback fixtures exercise the exchange without enabling local STUN in production.
use super::*;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

fn socket() -> UdpSocket {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    socket
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    socket
}

fn response(request: &[u8], mapped: SocketAddr) -> Vec<u8> {
    let mut bytes = vec![1, 1, 0, 12];
    bytes.extend_from_slice(&COOKIE);
    bytes.extend_from_slice(&request[8..20]);
    bytes.extend_from_slice(&[0, 0x20, 0, 8, 0, 1]);
    bytes.extend_from_slice(&(mapped.port() ^ 0x2112).to_be_bytes());
    let std::net::IpAddr::V4(ip) = mapped.ip() else {
        panic!("IPv4 fixture")
    };
    bytes.extend(
        ip.octets()
            .iter()
            .zip(COOKIE)
            .map(|(value, mask)| value ^ mask),
    );
    bytes
}

#[test]
fn exchange_filters_spoofed_source_and_wrong_transaction_on_the_same_socket() {
    let server = socket();
    let server_address = server.local_addr().unwrap();
    let client = socket();
    let original = client.local_addr().unwrap();
    let mapped = "8.8.8.8:4567".parse().unwrap();
    let worker = std::thread::spawn(move || {
        let mut request = [0u8; 20];
        let (size, peer) = server.recv_from(&mut request).unwrap();
        assert_eq!(size, 20);
        assert_eq!(peer, original);
        let attacker = socket();
        attacker
            .send_to(&response(&request, "9.9.9.9:4567".parse().unwrap()), peer)
            .unwrap();
        let mut wrong = response(&request, mapped);
        wrong[8] ^= 1;
        server.send_to(&wrong, peer).unwrap();
        server.send_to(&response(&request, mapped), peer).unwrap();
    });
    assert_eq!(
        exchange(&client, server_address, &|| false).unwrap(),
        mapped
    );
    worker.join().unwrap();
    assert_eq!(client.local_addr().unwrap(), original);
    assert_eq!(
        discover(&client, server_address, &|| false),
        Err(LanError::InvalidInput)
    );
}

#[test]
fn revocation_interrupts_a_silent_stun_exchange_without_waiting_for_retransmission() {
    let server = socket();
    let server_address = server.local_addr().unwrap();
    let revoked = Arc::new(AtomicBool::new(false));
    let signal = revoked.clone();
    let worker = std::thread::spawn(move || {
        let mut request = [0u8; 20];
        server.recv_from(&mut request).unwrap();
        signal.store(true, Ordering::Release);
        server
    });
    let started = Instant::now();
    assert_eq!(
        exchange(&socket(), server_address, &|| revoked
            .load(Ordering::Acquire)),
        Err(LanError::Closed)
    );
    assert!(started.elapsed() < Duration::from_secs(1));
    drop(worker.join().unwrap());
}

#[test]
fn a_valid_transaction_cannot_advertise_a_private_mapping() {
    let server = socket();
    let server_address = server.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let mut request = [0u8; 20];
        let (_, peer) = server.recv_from(&mut request).unwrap();
        server
            .send_to(&response(&request, "127.0.0.1:4433".parse().unwrap()), peer)
            .unwrap();
    });
    assert_eq!(
        exchange(&socket(), server_address, &|| false),
        Err(LanError::InvalidInput)
    );
    worker.join().unwrap();
}
