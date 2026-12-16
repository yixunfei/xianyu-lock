//! Bounded ICE-style connectivity checks for the direct transport.
//!
//! This module owns authenticated negotiation state. `ice_socket` executes
//! it on the direct endpoint's UDP socket and gates Quinn traffic by the
//! nominated, consent-fresh candidate pair. Production NAT traversal still
//! requires physical-network validation and a relay path for unsupported NATs.
use std::collections::VecDeque;
use std::fmt;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::{DirectCandidate, candidates, ice_wire, is_public_address};
use crate::{LanError, LanResult};

// Pair formation is truncated to the legacy 3-candidate square so peer offers
// signed before the mapped-candidate bump interoperate with current ones.
const LEGACY_MAX_CANDIDATES: usize = 3;
pub const MAX_PAIRS: usize = LEGACY_MAX_CANDIDATES * LEGACY_MAX_CANDIDATES;
pub const MAX_PEER_REFLEXIVE: usize = 2;
pub const CONSENT_INTERVAL: Duration = Duration::from_secs(15);
pub const CONSENT_TIMEOUT: Duration = Duration::from_secs(30);
pub const MAPPING_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// A transaction must not pin the agent indefinitely when its response is
/// lost. This is longer than the normal retransmission schedule, while still
/// allowing maintenance to recover without waiting for consent expiry.
pub const CHECK_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_TRIGGERED_CHECKS: usize = 4;
const MAX_COMPLETED_TRANSACTIONS: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IceRole {
    Controlling,
    Controlled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PairState {
    Waiting,
    InProgress,
    Succeeded,
    Nominated,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidatePair {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub state: PairState,
}

/// Short-lived ICE credentials carried inside the signed direct offer.
///
/// The password remains confidential to the two authenticated offer holders;
/// it is never placed in logs or returned through a status API.
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IceCredentials {
    username: String,
    password: String,
}

impl fmt::Debug for IceCredentials {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("IceCredentials(<redacted>)")
    }
}

impl IceCredentials {
    pub fn new(username: impl Into<String>, password: impl Into<String>) -> LanResult<Self> {
        let value = Self {
            username: username.into(),
            password: password.into(),
        };
        value.validate()?;
        Ok(value)
    }

    pub(crate) fn validate(&self) -> LanResult<()> {
        if self.username.is_empty()
            || self.password.len() < 16
            || self.username.len() > 32
            || self.password.len() > 128
            || !self.username.is_ascii()
            || !self.password.is_ascii()
            || self.username.contains(':')
        {
            return Err(LanError::InvalidInput);
        }
        Ok(())
    }

    pub fn generate() -> LanResult<Self> {
        let mut username = [0u8; 8];
        let mut password = [0u8; 24];
        getrandom::getrandom(&mut username).map_err(|_| LanError::Unavailable)?;
        getrandom::getrandom(&mut password).map_err(|_| LanError::Unavailable)?;
        Self::new(hex(&username), hex(&password))
    }

    pub(crate) fn username(&self) -> &str {
        &self.username
    }

    pub(crate) fn password(&self) -> &[u8] {
        self.password.as_bytes()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IceCheck {
    pub pair: usize,
    /// Authenticated addresses let the controlled agent map the sender's
    /// pair ordering to its own pair ordering.
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub tie_breaker: u64,
    pub transaction: [u8; 12],
    pub use_candidate: bool,
    pub consent: bool,
    integrity: [u8; 32],
}

#[derive(Debug)]
pub struct IceAgent {
    role: IceRole,
    tie_breaker: u64,
    local_credentials: IceCredentials,
    remote_credentials: IceCredentials,
    pairs: Vec<CandidatePair>,
    in_flight: Option<IceCheck>,
    in_flight_since: Option<Instant>,
    selected: Option<usize>,
    last_consent: Option<Instant>,
    last_mapping_keepalive: Option<Instant>,
    peer_reflexive: usize,
    sequence: u64,
    triggered: VecDeque<usize>,
    completed_transactions: VecDeque<[u8; 12]>,
}

impl IceAgent {
    pub fn new(
        role: IceRole,
        tie_breaker: u64,
        local_credentials: IceCredentials,
        remote_credentials: IceCredentials,
        local: &[DirectCandidate],
        remote: &[DirectCandidate],
    ) -> LanResult<Self> {
        candidates::validate_candidates(local)?;
        candidates::validate_candidates(remote)?;
        if local[0].address.is_ipv4() != remote[0].address.is_ipv4() {
            return Err(LanError::InvalidInput);
        }
        let mut pairs = Vec::with_capacity(local.len() * remote.len());
        for local_candidate in local {
            for remote_candidate in remote {
                if pairs.len() >= MAX_PAIRS {
                    break;
                }
                pairs.push(CandidatePair {
                    local: local_candidate.address,
                    remote: remote_candidate.address,
                    state: PairState::Waiting,
                });
            }
        }
        Ok(Self {
            role,
            tie_breaker,
            local_credentials,
            remote_credentials,
            pairs,
            in_flight: None,
            in_flight_since: None,
            selected: None,
            last_consent: None,
            last_mapping_keepalive: None,
            peer_reflexive: 0,
            sequence: 0,
            triggered: VecDeque::new(),
            completed_transactions: VecDeque::new(),
        })
    }

    pub fn pairs(&self) -> &[CandidatePair] {
        &self.pairs
    }

    pub fn selected_pair(&self) -> Option<CandidatePair> {
        self.selected
            .and_then(|index| self.pairs.get(index).copied())
    }

    pub fn in_flight_check(&self) -> Option<IceCheck> {
        self.in_flight
    }

    pub fn in_flight_timed_out(&self, now: Instant) -> bool {
        self.in_flight_since
            .and_then(|started| now.checked_duration_since(started))
            .is_some_and(|elapsed| elapsed >= CHECK_TIMEOUT)
    }

    pub fn role(&self) -> IceRole {
        self.role
    }

    pub fn schedule_triggered_check(&mut self, pair: usize) -> LanResult<()> {
        if pair >= self.pairs.len() {
            return Err(LanError::InvalidInput);
        }
        if self.triggered.contains(&pair) {
            return Ok(());
        }
        if self.triggered.len() >= MAX_TRIGGERED_CHECKS {
            self.triggered.pop_back();
        }
        self.triggered.push_front(pair);
        Ok(())
    }

    pub fn encode_check(
        &self,
        check: &IceCheck,
        priority: u32,
        fingerprint: bool,
    ) -> LanResult<Vec<u8>> {
        let message = ice_wire::IceWireMessage::binding_request(
            check.transaction,
            priority,
            self.role,
            check.tie_breaker,
            check.use_candidate,
        );
        ice_wire::encode(
            &message,
            &self.outgoing_username(),
            self.remote_credentials.password(),
            fingerprint,
        )
    }

    pub fn receive_binding_request(
        &mut self,
        bytes: &[u8],
        observed_remote: SocketAddr,
        now: Instant,
    ) -> LanResult<Vec<u8>> {
        let request = ice_wire::decode(
            bytes,
            &self.incoming_username(),
            self.local_credentials.password(),
        )?;
        if request.class != ice_wire::MessageClass::Request {
            return Err(LanError::InvalidInput);
        }
        if self.completed_transactions.contains(&request.transaction) {
            return Err(LanError::Rejected);
        }
        let Some((remote_role, remote_tie)) = request.role else {
            return Err(LanError::Rejected);
        };
        if remote_role == self.role {
            if remote_tie > self.tie_breaker {
                self.role = match self.role {
                    IceRole::Controlling => IceRole::Controlled,
                    IceRole::Controlled => IceRole::Controlling,
                };
            } else {
                return Err(LanError::Rejected);
            }
        }
        let pair = self
            .pairs
            .iter()
            .position(|pair| pair.remote == observed_remote)
            .ok_or(LanError::Rejected)?;
        self.schedule_triggered_check(pair)?;
        self.pairs[pair].state = PairState::Succeeded;
        if request.use_candidate {
            if self.role != IceRole::Controlled {
                return Err(LanError::Rejected);
            }
            self.pairs[pair].state = PairState::Nominated;
            self.selected = Some(pair);
        }
        if self.selected == Some(pair) {
            self.last_consent = Some(now);
            self.last_mapping_keepalive = Some(now);
        }
        self.completed_transactions.push_front(request.transaction);
        while self.completed_transactions.len() > MAX_COMPLETED_TRANSACTIONS {
            self.completed_transactions.pop_back();
        }
        let response =
            ice_wire::IceWireMessage::binding_success(request.transaction, observed_remote);
        ice_wire::encode(
            &response,
            self.local_credentials.username(),
            self.local_credentials.password(),
            true,
        )
    }

    pub fn receive_binding_response(
        &mut self,
        bytes: &[u8],
        observed_remote: SocketAddr,
        now: Instant,
    ) -> LanResult<()> {
        let response = ice_wire::decode(
            bytes,
            self.remote_credentials.username(),
            self.remote_credentials.password(),
        )?;
        let check = self.in_flight.ok_or(LanError::Rejected)?;
        if response.transaction != check.transaction {
            return Err(LanError::Rejected);
        }
        match response.class {
            ice_wire::MessageClass::Success => {
                self.accept_response(check, true, observed_remote, now)
            }
            ice_wire::MessageClass::Error => {
                self.accept_response(check, false, observed_remote, now)
            }
            ice_wire::MessageClass::Request => Err(LanError::Rejected),
        }
    }

    pub fn fail_in_flight_check(&mut self) -> LanResult<()> {
        let check = self.in_flight.take().ok_or(LanError::InvalidInput)?;
        self.in_flight_since = None;
        self.fail_pair(check.pair);
        Ok(())
    }

    pub fn start_check(&mut self, now: Instant) -> LanResult<Option<IceCheck>> {
        if self.in_flight.is_some() {
            return Ok(None);
        }
        let consent = self.selected.is_some()
            && self
                .last_consent
                .is_none_or(|last| now.duration_since(last) >= CONSENT_INTERVAL);
        let pair = if let Some(triggered) = self.triggered.pop_front() {
            triggered
        } else if consent {
            self.selected.ok_or(LanError::Unavailable)?
        } else {
            self.pairs
                .iter()
                .position(|pair| pair.state == PairState::Waiting)
                .ok_or(LanError::Unavailable)?
        };
        let transaction = self.transaction();
        let check = IceCheck {
            pair,
            local: self.pairs[pair].local,
            remote: self.pairs[pair].remote,
            tie_breaker: self.tie_breaker,
            transaction,
            use_candidate: self.role == IceRole::Controlling && self.selected.is_none(),
            consent,
            integrity: [0; 32],
        };
        let check = IceCheck {
            integrity: self.integrity(&check),
            ..check
        };
        self.pairs[pair].state = PairState::InProgress;
        self.in_flight = Some(check);
        self.in_flight_since = Some(now);
        Ok(Some(check))
    }

    pub fn accept_response(
        &mut self,
        check: IceCheck,
        success: bool,
        observed_remote: SocketAddr,
        now: Instant,
    ) -> LanResult<()> {
        let expected = self.in_flight.as_ref().ok_or(LanError::InvalidInput)?;
        if *expected != check
            || check.pair >= self.pairs.len()
            || self.pairs[check.pair].local != check.local
            || self.pairs[check.pair].remote != check.remote
            || self.integrity(&check) != check.integrity
        {
            return Err(LanError::Rejected);
        }
        self.in_flight.take();
        self.in_flight_since = None;
        if !is_public_address(observed_remote)
            || observed_remote.is_ipv4() != self.pairs[check.pair].remote.is_ipv4()
        {
            self.fail_pair(check.pair);
            return Err(LanError::InvalidInput);
        }
        if !success {
            self.fail_pair(check.pair);
            return Ok(());
        }
        let pair = if observed_remote == self.pairs[check.pair].remote {
            check.pair
        } else {
            self.add_peer_reflexive(check.pair, observed_remote)?
        };
        if pair != check.pair {
            self.pairs[check.pair].state = PairState::Succeeded;
        }
        self.pairs[pair].state = if check.use_candidate {
            PairState::Nominated
        } else {
            PairState::Succeeded
        };
        if check.use_candidate || check.consent {
            self.selected = Some(pair);
            self.last_consent = Some(now);
            self.last_mapping_keepalive = Some(now);
        }
        Ok(())
    }

    fn fail_pair(&mut self, pair: usize) {
        self.pairs[pair].state = PairState::Failed;
        self.triggered.retain(|queued| *queued != pair);
        if self.selected == Some(pair) {
            self.selected = None;
            self.last_consent = None;
            self.last_mapping_keepalive = None;
        }
    }

    pub fn consent_expired(&self, now: Instant) -> bool {
        self.selected.is_some()
            && self
                .last_consent
                .is_none_or(|last| now.duration_since(last) > CONSENT_TIMEOUT)
    }

    pub fn mapping_keepalive_due(&self, now: Instant) -> bool {
        self.selected.is_some()
            && self
                .last_mapping_keepalive
                .is_none_or(|last| now.duration_since(last) >= MAPPING_KEEPALIVE_INTERVAL)
    }

    pub fn mark_mapping_keepalive_sent(&mut self, now: Instant) -> LanResult<()> {
        if self.selected.is_none() {
            return Err(LanError::Unavailable);
        }
        self.last_mapping_keepalive = Some(now);
        Ok(())
    }

    fn add_peer_reflexive(&mut self, source_pair: usize, address: SocketAddr) -> LanResult<usize> {
        if self.peer_reflexive >= MAX_PEER_REFLEXIVE {
            return Err(LanError::Busy);
        }
        let local = self.pairs[source_pair].local;
        if self
            .pairs
            .iter()
            .any(|pair| pair.local == local && pair.remote == address)
        {
            return Err(LanError::InvalidInput);
        }
        if self.pairs.len() >= MAX_PAIRS + MAX_PEER_REFLEXIVE {
            return Err(LanError::Busy);
        }
        self.peer_reflexive += 1;
        self.pairs.push(CandidatePair {
            local,
            remote: address,
            state: PairState::Waiting,
        });
        Ok(self.pairs.len() - 1)
    }

    fn transaction(&mut self) -> [u8; 12] {
        self.sequence = self.sequence.wrapping_add(1);
        let mut bytes = [0; 12];
        bytes[..8].copy_from_slice(&self.tie_breaker.to_be_bytes());
        bytes[8..].copy_from_slice(&self.sequence.to_be_bytes()[4..]);
        bytes
    }

    fn integrity(&self, check: &IceCheck) -> [u8; 32] {
        let mut data = Vec::with_capacity(128);
        data.extend_from_slice(b"cvt/communication/ice-check/v1\0");
        data.extend_from_slice(self.local_credentials.username().as_bytes());
        data.push(0);
        data.extend_from_slice(self.local_credentials.password());
        data.extend_from_slice(&check.tie_breaker.to_be_bytes());
        data.extend_from_slice(&(check.pair as u16).to_be_bytes());
        append_address(&mut data, check.local);
        append_address(&mut data, check.remote);
        data.extend_from_slice(&check.transaction);
        data.push(u8::from(check.use_candidate));
        data.push(u8::from(check.consent));
        hmac_sha256(self.local_credentials.password(), &data)
    }

    fn outgoing_username(&self) -> String {
        format!(
            "{}:{}",
            self.remote_credentials.username(),
            self.local_credentials.username()
        )
    }

    fn incoming_username(&self) -> String {
        format!(
            "{}:{}",
            self.local_credentials.username(),
            self.remote_credentials.username()
        )
    }
}

fn hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut value = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        value.push(HEX[(byte >> 4) as usize] as char);
        value.push(HEX[(byte & 0x0f) as usize] as char);
    }
    value
}

fn append_address(data: &mut Vec<u8>, address: SocketAddr) {
    data.push(u8::from(address.is_ipv4()));
    data.extend_from_slice(&address.port().to_be_bytes());
    match address.ip() {
        std::net::IpAddr::V4(value) => data.extend_from_slice(&value.octets()),
        std::net::IpAddr::V6(value) => data.extend_from_slice(&value.octets()),
    }
}

pub(crate) fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = [0x36u8; 64];
    let mut outer = [0x5cu8; 64];
    for index in 0..64 {
        inner[index] ^= block[index];
        outer[index] ^= block[index];
    }
    let mut digest = Sha256::new();
    digest.update(inner);
    digest.update(message);
    let inner_digest = digest.finalize();
    let mut digest = Sha256::new();
    digest.update(outer);
    digest.update(inner_digest);
    digest.finalize().into()
}

#[cfg(test)]
#[path = "ice_tests.rs"]
mod tests;
