use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use crate::*;

fn endpoint(ipv6: bool) -> LanEndpoint {
    LanEndpoint::start(
        if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }
            .parse()
            .unwrap(),
        Duration::from_secs(120),
        Arc::new(|| false),
    )
    .unwrap()
}

#[test]
fn real_quic_preserves_exact_bytes_in_both_directions_and_bounds_queue() {
    let first = endpoint(false);
    let second = endpoint(false);
    let one = first.offer().unwrap().clone();
    let two = second.offer().unwrap().clone();
    let data: Vec<u8> = (0..MAX_BYTES).map(|v| v as u8).collect();
    first.send_exact(&two, &data).unwrap();
    first.send_exact(&two, &data).unwrap();
    assert_eq!(second.status(None).unwrap().queued, 1);
    assert_eq!(second.take().unwrap().unwrap(), data);
    assert!(second.take().unwrap().is_none());
    second.send_exact(&one, b"opaque reverse payload").unwrap();
    assert_eq!(first.take().unwrap().unwrap(), b"opaque reverse payload");
    for index in 0..crate::receive_admission::QUEUED_PER_SOURCE {
        first.send_exact(&two, &[index as u8]).unwrap();
    }
    assert_eq!(first.send_exact(&two, b"overflow"), Err(LanError::Rejected));
    assert_eq!(
        second.status(None).unwrap().queued,
        crate::receive_admission::QUEUED_PER_SOURCE
    );
}

#[test]
fn real_ipv6_quic_uses_pinned_certificate_and_rejects_substitution() {
    let first = endpoint(true);
    let second = endpoint(true);
    let third = endpoint(true);
    let mut wrong = second.offer().unwrap().clone();
    wrong.certificate = third.offer().unwrap().certificate.clone();
    assert!(first.send_exact(&wrong, b"must not be queued").is_err());
    assert_eq!(second.status(None).unwrap().queued, 0);
    first.send_exact(second.offer().unwrap(), b"ipv6").unwrap();
    assert_eq!(second.take().unwrap().unwrap(), b"ipv6");
}

#[test]
fn expired_revoked_and_closed_endpoints_cannot_transfer_or_retain_queue() {
    let revoked = Arc::new(AtomicBool::new(false));
    let signal = revoked.clone();
    let first = LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(120),
        Arc::new(move || signal.load(Ordering::Acquire)),
    )
    .unwrap();
    let second = endpoint(false);
    second
        .send_exact(first.offer().unwrap(), b"queued")
        .unwrap();
    revoked.store(true, Ordering::Release);
    assert_eq!(first.take(), Err(LanError::Closed));
    assert!(
        first
            .send_exact(second.offer().unwrap(), b"revoked")
            .is_err()
    );
    second.close();
    assert_eq!(second.take(), Err(LanError::Closed));
    let short = LanEndpoint::start(
        "127.0.0.1:0".parse().unwrap(),
        Duration::from_secs(1),
        Arc::new(|| false),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(1100));
    assert!(short.offer().is_err());
}

#[test]
fn offers_reject_global_routes_names_malformed_fields_and_expiry() {
    for value in [
        "8.8.8.8:443",
        "0.0.0.0:3",
        "224.0.0.251:5353",
        "[::]:3",
        "[::ffff:127.0.0.1]:3",
        "[2001:4860:4860::8888]:443",
        "[fe80::1]:3",
    ] {
        assert!(!is_lan_address(value.parse().unwrap()), "{value}");
    }
    assert!(is_lan_address("[fe80::1%2]:3".parse().unwrap()));
    let endpoint = endpoint(false);
    let mut offer = endpoint.offer().unwrap().clone();
    let encoded = offer.encode().unwrap();
    assert_eq!(LanOffer::decode(&encoded).unwrap().address, offer.address);
    let mut duplicate = encoded.clone();
    duplicate.pop();
    duplicate.extend_from_slice(b",\"version\":1}");
    assert!(LanOffer::decode(&duplicate).is_err());
    offer.expires = 1;
    assert_eq!(offer.validate(), Err(LanError::Expired));
}
