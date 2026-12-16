use super::*;
use crate::direct::{CandidateKind, DirectCandidate};

fn credentials_a() -> IceCredentials {
    IceCredentials::new("peer-a", "password-for-peer-a").unwrap()
}

fn credentials_b() -> IceCredentials {
    IceCredentials::new("peer-b", "password-for-peer-b").unwrap()
}

fn candidate(address: &str, kind: CandidateKind) -> DirectCandidate {
    DirectCandidate {
        kind,
        address: address.parse().unwrap(),
    }
}

fn one_pair(role: IceRole) -> IceAgent {
    IceAgent::new(
        role,
        7,
        credentials_a(),
        credentials_b(),
        &[candidate("8.8.8.8:4000", CandidateKind::Configured)],
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
    )
    .unwrap()
}

#[test]
fn candidate_pairs_are_bounded_and_family_checked() {
    let local = [
        candidate("8.8.8.8:4000", CandidateKind::Configured),
        candidate("1.1.1.1:4000", CandidateKind::ServerReflexive),
        candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
    ];
    let remote = [
        candidate("4.4.4.4:5000", CandidateKind::Configured),
        candidate("5.5.5.5:5000", CandidateKind::ServerReflexive),
        candidate("6.6.6.6:5000", CandidateKind::ServerReflexive),
    ];
    let agent = IceAgent::new(
        IceRole::Controlling,
        1,
        credentials_a(),
        credentials_b(),
        &local,
        &remote,
    )
    .unwrap();
    assert_eq!(agent.pairs().len(), MAX_PAIRS);

    // A four-candidate offer (configured + two reflexive + one mapped) is
    // accepted, but pair formation stays truncated to the legacy 3x3 square
    // so old peers interop; the mapped candidate remains a lower-priority hint.
    let with_mapped = [
        candidate("8.8.8.8:4000", CandidateKind::Configured),
        candidate("1.1.1.1:4000", CandidateKind::ServerReflexive),
        candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        candidate("4.4.4.4:4000", CandidateKind::Mapped),
    ];
    let agent = IceAgent::new(
        IceRole::Controlling,
        1,
        credentials_a(),
        credentials_b(),
        &with_mapped,
        &remote,
    )
    .unwrap();
    assert_eq!(agent.pairs().len(), MAX_PAIRS);

    let too_many = [
        candidate("8.8.8.8:4000", CandidateKind::Configured),
        candidate("1.1.1.1:4000", CandidateKind::ServerReflexive),
        candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        candidate("4.4.4.4:4000", CandidateKind::ServerReflexive),
    ];
    assert!(matches!(
        IceAgent::new(
            IceRole::Controlling,
            1,
            credentials_a(),
            credentials_b(),
            &too_many,
            &remote,
        ),
        Err(LanError::InvalidInput)
    ));

    let ipv6 = [candidate(
        "[2606:4700:4700::1111]:4000",
        CandidateKind::Configured,
    )];
    assert!(matches!(
        IceAgent::new(
            IceRole::Controlling,
            1,
            credentials_a(),
            credentials_b(),
            &ipv6,
            &remote,
        ),
        Err(LanError::InvalidInput)
    ));
}

#[test]
fn authenticated_response_rejects_tampering_without_consuming_check() {
    let now = Instant::now();
    let mut agent = one_pair(IceRole::Controlling);
    let check = agent.start_check(now).unwrap().unwrap();
    let mut tampered = check;
    tampered.transaction[0] ^= 1;
    assert_eq!(
        agent.accept_response(tampered, true, check.remote, now),
        Err(LanError::Rejected)
    );
    assert_eq!(
        agent.accept_response(check, true, check.remote, now),
        Ok(())
    );
    assert!(agent.selected_pair().is_some());
    assert_eq!(
        agent.accept_response(check, true, check.remote, now),
        Err(LanError::InvalidInput)
    );
}

#[test]
fn controlling_response_nomination_selects_pair() {
    let now = Instant::now();
    let mut agent = one_pair(IceRole::Controlling);
    let check = agent.start_check(now).unwrap().unwrap();
    assert!(check.use_candidate);
    agent
        .accept_response(check, true, check.remote, now)
        .unwrap();
    assert_eq!(agent.selected_pair().unwrap().state, PairState::Nominated);
}

#[test]
fn controlled_accepts_authenticated_remote_nomination() {
    let now = Instant::now();
    let mut controlling = one_pair(IceRole::Controlling);
    let check = controlling.start_check(now).unwrap().unwrap();
    let mut controlled = IceAgent::new(
        IceRole::Controlled,
        99,
        credentials_b(),
        credentials_a(),
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
        &[candidate("8.8.8.8:4000", CandidateKind::Configured)],
    )
    .unwrap();
    let bytes = controlling.encode_check(&check, 100, true).unwrap();
    controlled
        .receive_binding_request(&bytes, check.local, now)
        .unwrap();
    assert_eq!(
        controlled.selected_pair().unwrap().state,
        PairState::Nominated
    );
    assert_eq!(controlled.selected_pair().unwrap().local, check.remote);
    assert_eq!(
        controlled.receive_binding_request(&bytes, check.local, now),
        Err(LanError::Rejected)
    );
}

#[test]
fn non_nominated_authenticated_request_does_not_refresh_consent() {
    let now = Instant::now();
    let mut controlling = IceAgent::new(
        IceRole::Controlling,
        7,
        credentials_a(),
        credentials_b(),
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
    )
    .unwrap();
    let mut controlled = IceAgent::new(
        IceRole::Controlled,
        99,
        credentials_b(),
        credentials_a(),
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
    )
    .unwrap();

    let nominated = controlling.start_check(now).unwrap().unwrap();
    let response = controlled
        .receive_binding_request(
            &controlling.encode_check(&nominated, 100, true).unwrap(),
            nominated.local,
            now,
        )
        .unwrap();
    controlling
        .receive_binding_response(&response, nominated.remote, now)
        .unwrap();
    assert_eq!(controlled.last_consent, Some(now));

    let alternate_time = now + Duration::from_secs(1);
    let alternate = controlling.start_check(alternate_time).unwrap().unwrap();
    assert!(!alternate.use_candidate);
    controlled
        .receive_binding_request(
            &controlling.encode_check(&alternate, 100, true).unwrap(),
            alternate.local,
            alternate_time,
        )
        .unwrap();
    assert_eq!(controlled.last_consent, Some(now));
}

#[test]
fn peer_reflexive_candidates_are_bounded() {
    let now = Instant::now();
    let mut agent = IceAgent::new(
        IceRole::Controlling,
        7,
        credentials_a(),
        credentials_b(),
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
    )
    .unwrap();
    let first = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(first, true, "1.1.1.1:6000".parse().unwrap(), now)
        .unwrap();
    let second = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(second, true, "9.9.9.9:6000".parse().unwrap(), now)
        .unwrap();
    let consent = agent.start_check(now + CONSENT_INTERVAL).unwrap().unwrap();
    assert_eq!(
        agent.accept_response(consent, true, "4.4.4.4:6000".parse().unwrap(), now),
        Err(LanError::Busy)
    );
    assert_eq!(agent.pairs().len(), 4);
}

#[test]
fn consent_freshness_expires_after_timeout() {
    let now = Instant::now();
    let mut agent = one_pair(IceRole::Controlling);
    let check = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(check, true, check.remote, now)
        .unwrap();
    assert!(!agent.consent_expired(now + CONSENT_TIMEOUT));
    assert!(agent.consent_expired(now + CONSENT_TIMEOUT + Duration::from_secs(1)));
}

#[test]
fn lost_check_times_out_and_can_be_failed() {
    let now = Instant::now();
    let mut agent = one_pair(IceRole::Controlling);
    agent.start_check(now).unwrap().unwrap();
    assert!(!agent.in_flight_timed_out(now + CHECK_TIMEOUT - Duration::from_millis(1)));
    assert!(agent.in_flight_timed_out(now + CHECK_TIMEOUT));
    agent.fail_in_flight_check().unwrap();
    assert!(agent.in_flight_check().is_none());
}

#[test]
fn failed_consent_pair_is_cleared_and_next_probe_uses_another_candidate() {
    let now = Instant::now();
    let mut agent = IceAgent::new(
        IceRole::Controlling,
        7,
        credentials_a(),
        credentials_b(),
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
    )
    .unwrap();

    let nomination = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(nomination, true, nomination.remote, now)
        .unwrap();
    assert!(agent.selected_pair().is_some());

    let consent = agent.start_check(now + CONSENT_INTERVAL).unwrap().unwrap();
    assert!(consent.consent);
    agent.schedule_triggered_check(consent.pair).unwrap();
    agent
        .accept_response(consent, false, consent.remote, now + CONSENT_INTERVAL)
        .unwrap();
    assert!(agent.selected_pair().is_none());
    assert_eq!(agent.pairs()[consent.pair].state, PairState::Failed);

    let retry = agent
        .start_check(now + CONSENT_INTERVAL + Duration::from_secs(1))
        .unwrap()
        .unwrap();
    assert_eq!(retry.pair, 1);
    assert!(!retry.consent);
}

#[test]
fn timed_out_selected_pair_is_cleared_before_retrying() {
    let now = Instant::now();
    let mut agent = IceAgent::new(
        IceRole::Controlling,
        7,
        credentials_a(),
        credentials_b(),
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
    )
    .unwrap();
    let nomination = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(nomination, true, nomination.remote, now)
        .unwrap();
    let consent = agent.start_check(now + CONSENT_INTERVAL).unwrap().unwrap();
    assert!(agent.in_flight_timed_out(now + CONSENT_INTERVAL + CHECK_TIMEOUT));
    agent.fail_in_flight_check().unwrap();
    assert!(agent.selected_pair().is_none());
    assert_eq!(agent.pairs()[consent.pair].state, PairState::Failed);
    assert_eq!(
        agent
            .start_check(now + CONSENT_INTERVAL + CHECK_TIMEOUT + Duration::from_secs(1))
            .unwrap()
            .unwrap()
            .pair,
        1
    );
}

#[test]
fn mapping_keepalive_is_bounded_to_selected_pair() {
    let now = Instant::now();
    let mut agent = one_pair(IceRole::Controlling);
    assert!(!agent.mapping_keepalive_due(now));
    let check = agent.start_check(now).unwrap().unwrap();
    agent
        .accept_response(check, true, check.remote, now)
        .unwrap();
    assert!(!agent.mapping_keepalive_due(now));
    assert!(agent.mapping_keepalive_due(now + MAPPING_KEEPALIVE_INTERVAL));
    agent
        .mark_mapping_keepalive_sent(now + MAPPING_KEEPALIVE_INTERVAL)
        .unwrap();
    assert!(!agent.mapping_keepalive_due(now + MAPPING_KEEPALIVE_INTERVAL));
}

#[test]
fn wire_request_schedules_triggered_check_and_rejects_replay() {
    let now = Instant::now();
    let mut controlling = one_pair(IceRole::Controlling);
    let check = controlling.start_check(now).unwrap().unwrap();
    let bytes = controlling.encode_check(&check, 100, true).unwrap();
    let mut controlled = IceAgent::new(
        IceRole::Controlled,
        99,
        credentials_b(),
        credentials_a(),
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
        &[candidate("8.8.8.8:4000", CandidateKind::Configured)],
    )
    .unwrap();
    let response = controlled
        .receive_binding_request(&bytes, check.local, now)
        .unwrap();
    assert_eq!(
        controlled.selected_pair().unwrap().state,
        PairState::Nominated
    );
    assert_eq!(
        controlled.receive_binding_request(&bytes, check.local, now),
        Err(LanError::Rejected)
    );
    let decoded = ice_wire::decode(&response, "peer-b", b"password-for-peer-b").unwrap();
    assert_eq!(decoded.class, ice_wire::MessageClass::Success);
}

#[test]
fn binding_response_uses_the_remote_credentials_and_selects_both_agents() {
    let now = Instant::now();
    let local = [candidate("8.8.8.8:4000", CandidateKind::Configured)];
    let remote = [candidate("1.1.1.1:5000", CandidateKind::Configured)];
    let mut controlling = IceAgent::new(
        IceRole::Controlling,
        7,
        credentials_a(),
        credentials_b(),
        &local,
        &remote,
    )
    .unwrap();
    let mut controlled = IceAgent::new(
        IceRole::Controlled,
        9,
        credentials_b(),
        credentials_a(),
        &remote,
        &local,
    )
    .unwrap();
    let check = controlling.start_check(now).unwrap().unwrap();
    let response = controlled
        .receive_binding_request(
            &controlling.encode_check(&check, 100, true).unwrap(),
            check.local,
            now,
        )
        .unwrap();
    controlling
        .receive_binding_response(&response, check.remote, now)
        .unwrap();
    assert_eq!(
        controlling.selected_pair().unwrap().state,
        PairState::Nominated
    );
    assert_eq!(
        controlled.selected_pair().unwrap().state,
        PairState::Nominated
    );
}

#[test]
fn triggered_checks_are_bounded_and_prioritized() {
    let mut agent = IceAgent::new(
        IceRole::Controlling,
        1,
        credentials_a(),
        credentials_b(),
        &[
            candidate("8.8.8.8:4000", CandidateKind::Configured),
            candidate("9.9.9.9:4000", CandidateKind::ServerReflexive),
        ],
        &[
            candidate("1.1.1.1:5000", CandidateKind::Configured),
            candidate("4.4.4.4:5000", CandidateKind::ServerReflexive),
            candidate("5.5.5.5:5000", CandidateKind::ServerReflexive),
        ],
    )
    .unwrap();
    for pair in 0..MAX_TRIGGERED_CHECKS + 2 {
        agent
            .schedule_triggered_check(pair % agent.pairs().len())
            .unwrap();
    }
    let check = agent.start_check(Instant::now()).unwrap().unwrap();
    assert_eq!(check.pair, 5);
}

#[test]
fn role_conflict_uses_tie_breaker_to_switch_role() {
    let now = Instant::now();
    let mut remote = one_pair(IceRole::Controlling);
    let check = remote.start_check(now).unwrap().unwrap();
    let mut local = IceAgent::new(
        IceRole::Controlling,
        1,
        credentials_b(),
        credentials_a(),
        &[candidate("1.1.1.1:5000", CandidateKind::Configured)],
        &[candidate("8.8.8.8:4000", CandidateKind::Configured)],
    )
    .unwrap();
    local
        .receive_binding_request(
            &remote.encode_check(&check, 1, true).unwrap(),
            check.local,
            now,
        )
        .unwrap();
    assert_eq!(local.role(), IceRole::Controlled);
}
