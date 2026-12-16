#![cfg(feature = "transport-api")]

use libp2p::{Multiaddr, PeerId};

#[test]
fn planned_libp2p_transport_primitives_are_reachable() {
    let peer_id = PeerId::random();
    let address: Multiaddr = "/ip4/127.0.0.1/tcp/443".parse().unwrap();
    assert!(!peer_id.to_bytes().is_empty());
    assert_eq!(address.to_string(), "/ip4/127.0.0.1/tcp/443");
}
