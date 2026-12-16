use super::*;

#[test]
fn gateway_only_and_failed_stun_still_attempt_mapping() {
    for servers in [vec![], vec!["1.1.1.1:3478".parse().unwrap()]] {
        let value = DirectAddressSources {
            configured: None,
            stun_servers: servers,
            gateway: Some("192.168.1.1".parse().unwrap()),
        };
        let mut mapped = false;
        let (candidates, lease) = value
            .gather_sources(
                |_| Err(LanError::Timeout),
                |_| {
                    mapped = true;
                    Ok(("8.8.8.8:4567".parse().unwrap(), ()))
                },
                &|| false,
            )
            .unwrap();
        assert!(mapped && lease.is_some());
        assert_eq!(
            candidates,
            vec![candidate("8.8.8.8:4567", CandidateKind::Mapped)]
        );
    }
}

#[test]
fn cancellation_from_stun_prevents_mapping() {
    let mut value = sources(false);
    value.gateway = Some("192.168.1.1".parse().unwrap());
    let result = value.gather_sources::<()>(
        |_| Err(LanError::Closed),
        |_| panic!("mapping after cancellation"),
        &|| false,
    );
    assert_eq!(result, Err(LanError::Closed));
}

fn candidate(value: &str, kind: CandidateKind) -> DirectCandidate {
    DirectCandidate {
        kind,
        address: value.parse().unwrap(),
    }
}

fn sources(configured: bool) -> DirectAddressSources {
    DirectAddressSources {
        configured: configured.then(|| "8.8.8.8:4433".parse().unwrap()),
        stun_servers: vec![
            "1.1.1.1:3478".parse().unwrap(),
            "9.9.9.9:3478".parse().unwrap(),
        ],
        gateway: None,
    }
}

#[test]
fn candidate_routes_are_bounded_unique_public_and_ordered() {
    use CandidateKind::{Configured, ServerReflexive};
    let first = candidate("8.8.8.8:4433", Configured);
    let second = candidate("1.1.1.1:4433", ServerReflexive);
    assert!(validate_candidates(&[first.clone(), second.clone()]).is_ok());
    // One mapped candidate alongside configured + two reflexive is accepted.
    assert!(
        validate_candidates(&[
            first.clone(),
            second.clone(),
            candidate("9.9.9.9:4433", ServerReflexive),
            candidate("9.9.9.9:4444", CandidateKind::Mapped),
        ])
        .is_ok()
    );
    for values in [
        vec![],
        vec![first.clone(); 5],
        vec![first.clone(), first.clone()],
        vec![second.clone(), first.clone()],
        vec![first.clone(), candidate("127.0.0.1:4433", ServerReflexive)],
        vec![
            first.clone(),
            candidate("[2606:4700:4700::1111]:4433", ServerReflexive),
        ],
        vec![
            second.clone(),
            candidate("8.8.8.8:4433", ServerReflexive),
            candidate("9.9.9.9:4433", ServerReflexive),
        ],
        // Two mapped candidates exceed the single-mapping bound.
        vec![
            first.clone(),
            candidate("9.9.9.9:4444", CandidateKind::Mapped),
            candidate("9.9.9.9:5555", CandidateKind::Mapped),
        ],
    ] {
        assert_eq!(validate_candidates(&values), Err(LanError::InvalidInput));
    }
}

#[test]
fn sources_reject_invalid_inputs_before_any_network_activity() {
    let listen = "0.0.0.0:0".parse().unwrap();
    let mut value = sources(true);
    assert!(value.validate(listen).is_ok());
    value.stun_servers.push(value.stun_servers[0]);
    assert_eq!(value.validate(listen), Err(LanError::InvalidInput));
    value.stun_servers.pop();
    value.stun_servers[1] = value.stun_servers[0];
    assert_eq!(value.validate(listen), Err(LanError::InvalidInput));
    value.stun_servers.clear();
    value.configured = None;
    assert_eq!(value.validate(listen), Err(LanError::InvalidInput));
    value.stun_servers.push("127.0.0.1:3478".parse().unwrap());
    assert_eq!(value.validate(listen), Err(LanError::InvalidInput));
    value.stun_servers[0] = "[2606:4700:4700::1111]:3478".parse().unwrap();
    assert_eq!(value.validate(listen), Err(LanError::InvalidInput));
}

#[test]
fn gateway_validation_bounds_mapping_to_ipv4_private_gateways() {
    let listen = "0.0.0.0:0".parse().unwrap();
    let mut value = sources(true);
    // Gateway alone is a valid candidate source.
    let mut only_gateway = DirectAddressSources {
        configured: None,
        stun_servers: vec![],
        gateway: Some("192.168.1.1".parse().unwrap()),
    };
    assert!(only_gateway.validate(listen).is_ok());
    // Public gateway is rejected: mapping must stay on the LAN side.
    only_gateway.gateway = Some("8.8.8.8".parse().unwrap());
    assert_eq!(only_gateway.validate(listen), Err(LanError::InvalidInput));
    // IPv6 listen socket cannot use an IPv4 gateway mapping.
    value.gateway = Some("192.168.1.1".parse().unwrap());
    assert_eq!(
        value.validate("[::]:0".parse().unwrap()),
        Err(LanError::InvalidInput)
    );
    assert!(value.validate(listen).is_ok());
}

#[test]
fn gather_preserves_priority_deduplicates_and_survives_one_failed_source() {
    let value = sources(true);
    let address = value.configured.unwrap();
    let gathered = value.gather_with(|_| Ok(address), &|| false).unwrap();
    assert_eq!(
        gathered,
        vec![candidate("8.8.8.8:4433", CandidateKind::Configured)]
    );
    let mut attempt = 0;
    let gathered = value
        .gather_with(
            |_| {
                attempt += 1;
                if attempt == 1 {
                    Err(LanError::Timeout)
                } else {
                    Ok("9.9.9.9:4444".parse().unwrap())
                }
            },
            &|| false,
        )
        .unwrap();
    assert_eq!(attempt, 2);
    assert_eq!(gathered.len(), 2);
    assert_eq!(gathered[0].kind, CandidateKind::Configured);
    assert_eq!(gathered[1].kind, CandidateKind::ServerReflexive);
}

#[test]
fn gather_failure_and_revocation_do_not_publish_an_offer() {
    assert_eq!(
        sources(false).gather_with(|_| Err(LanError::Timeout), &|| false),
        Err(LanError::Timeout)
    );
    assert_eq!(
        sources(true).gather_with(|_| panic!("network after revoke"), &|| true),
        Err(LanError::Closed)
    );
    let revoked = std::cell::Cell::new(false);
    let mut attempts = 0;
    assert_eq!(
        sources(true).gather_with(
            |_| {
                attempts += 1;
                revoked.set(true);
                Ok("8.8.8.8:4433".parse().unwrap())
            },
            &|| revoked.get()
        ),
        Err(LanError::Closed)
    );
    assert_eq!(attempts, 1);
}

#[test]
fn changing_reflexive_mappings_remain_distinct_hints_not_nat_proof() {
    let value = sources(false);
    let gathered = value
        .gather_with(
            |server| {
                Ok(SocketAddr::new(
                    "8.8.8.8".parse().unwrap(),
                    server.port()
                        + if server == value.stun_servers[0] {
                            1
                        } else {
                            2
                        },
                ))
            },
            &|| false,
        )
        .unwrap();
    assert_eq!(gathered.len(), 2);
    assert_ne!(gathered[0].address.port(), gathered[1].address.port());
}
