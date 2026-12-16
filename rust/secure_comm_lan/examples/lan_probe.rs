//! Two-process transport verification using public synthetic payloads only.
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use cipher_vault_secure_comm_lan::{LanEndpoint, LanOffer};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 4 {
        panic!("usage: lan_probe receive|send bind-address fresh-output-directory");
    }
    let endpoint = LanEndpoint::start(
        args[2].parse().expect("literal address"),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .expect("listener");
    let directory = Path::new(&args[3]);
    let local = if args[1] == "receive" {
        "receiver"
    } else {
        "sender"
    };
    let peer = if args[1] == "receive" {
        "sender"
    } else {
        "receiver"
    };
    std::fs::write(
        directory.join(format!("{local}.json")),
        endpoint.offer().unwrap().encode().unwrap(),
    )
    .unwrap();
    endpoint.discover().expect("mDNS start");
    let peer = wait_offer(&directory.join(format!("{peer}.json")));
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut found = false;
    while Instant::now() < deadline {
        if endpoint.status(Some(&peer)).unwrap().matching_peers > 0 {
            found = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    // mDNS success is reported independently of the manual pinned connection.
    if args[1] == "send" {
        endpoint.send_exact(&peer, b"public test bytes A").unwrap();
        endpoint.send_exact(&peer, b"public test bytes A").unwrap();
        std::fs::write(directory.join("sender.finished"), b"1").unwrap();
        assert_eq!(wait_bytes(&endpoint), b"public test bytes B");
    } else {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !directory.join("sender.finished").exists() {
            assert!(Instant::now() < deadline, "send completion deadline");
            std::thread::sleep(Duration::from_millis(50));
        }
        assert_eq!(endpoint.status(None).unwrap().queued, 1);
        assert_eq!(wait_bytes(&endpoint), b"public test bytes A");
        endpoint.send_exact(&peer, b"public test bytes B").unwrap();
    }
    endpoint.close();
    println!(
        "{{\"role\":\"{local}\",\"realQuic\":true,\"mdnsMatched\":{found},\"exactBytes\":true}}"
    );
}

fn wait_offer(path: &Path) -> LanOffer {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Ok(bytes) = std::fs::read(path)
            && let Ok(offer) = LanOffer::decode(&bytes)
        {
            return offer;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("peer offer deadline");
}

fn wait_bytes(endpoint: &LanEndpoint) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if let Some(bytes) = endpoint.take().unwrap() {
            return bytes;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("receive deadline");
}
