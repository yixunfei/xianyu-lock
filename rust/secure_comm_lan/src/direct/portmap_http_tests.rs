use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::*;

#[test]
fn production_url_policy_rejects_loopback_cross_gateway_controls_and_aliases() {
    let gateway = Ipv4Addr::new(192, 168, 1, 1);
    for value in [
        "http://127.0.0.1/x",
        "http://192.168.1.2/x",
        "https://192.168.1.1/x",
        "http://user@192.168.1.1/x",
        "http://192.168.1.1:0/x",
        "http://192.168.1.1/x\r\nX: yes",
        "http://192.168.1.1/x%0D%0Ax",
        "http://192.168.1.1/x#frag",
        "http://192.168.1.1\\evil/x",
    ] {
        assert!(GatewayUrl::parse(value, gateway).is_err(), "{value}");
    }
    let url = GatewayUrl::parse("http://192.168.1.1:8080/igd/desc.xml", gateway).unwrap();
    assert_eq!(url.resolve("../ctl?a=1").unwrap().target(), "/ctl?a=1");
    assert!(url.resolve("http://192.168.1.1:8081/ctl").is_err());
}

fn drip_fixture() -> (GatewayUrl, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let worker = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let mut request = [0; 1024];
        let _ = stream.read(&mut request);
        for byte in b"HTTP/1.0 200 OK\r\n\r\nhello" {
            if stream.write_all(&[*byte]).is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    });
    // Explicit test-only fixture construction bypasses production URL policy.
    let url = GatewayUrl {
        url: Url::parse(&format!("http://{address}/desc")).unwrap(),
        address: match address {
            SocketAddr::V4(value) => value,
            _ => unreachable!(),
        },
    };
    (url, worker)
}

#[test]
fn drip_read_obeys_total_deadline_and_partial_response_cancellation() {
    let (url, worker) = drip_fixture();
    let started = Instant::now();
    assert_eq!(
        url.get(started + Duration::from_millis(60), &|| false),
        Err(LanError::Timeout)
    );
    assert!(started.elapsed() < Duration::from_millis(300));
    worker.join().unwrap();
    let (url, worker) = drip_fixture();
    let revoked = Arc::new(AtomicBool::new(false));
    let pending = revoked.clone();
    let cancellation = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(40));
        pending.store(true, Ordering::Release);
    });
    let started = Instant::now();
    assert_eq!(
        url.get(started + Duration::from_secs(1), &|| revoked
            .load(Ordering::Acquire)),
        Err(LanError::Closed)
    );
    assert!(started.elapsed() < Duration::from_millis(300));
    cancellation.join().unwrap();
    worker.join().unwrap();
}

#[test]
fn strict_http_parser_rejects_false_status_duplicate_lengths_and_redirects() {
    for response in [
        b"HTTP/1.0 2000 OK\r\n\r\nx".as_slice(),
        b"HTTP/1.0 302 OK\r\nLocation: http://127.0.0.1\r\n\r\nx",
        b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx",
        b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nx",
    ] {
        assert!(parse_response(response).is_err());
    }
    assert_eq!(
        parse_response(b"HTTP/1.0 200 OK\r\nContent-Length: 1\r\n\r\nx").unwrap(),
        "x"
    );
}
