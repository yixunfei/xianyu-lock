//! Public QUIC transport, deliberately distinct from local-only LAN offers.
//! Callers must sign offers and bind the endpoint to a verified MLS session.
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::{Deserialize, Serialize};

use crate::endpoint::{Inner, runtime};
use crate::{
    LanError, LanResult, LanSendSnapshot, MAX_LIFETIME_SECONDS, MAX_OFFER_BYTES, offer, tls,
};

mod candidates;
pub mod ice;
mod ice_socket;
pub mod ice_wire;
pub mod portmap;
mod stun;
pub use candidates::{CandidateKind, DirectAddressSources, DirectCandidate, MAX_CANDIDATES};
#[cfg(test)]
mod tests;

#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectOffer {
    pub protocol: String,
    pub candidates: Vec<DirectCandidate>,
    pub ice: ice::IceCredentials,
    pub certificate: String,
    pub expires: u64,
}

impl DirectOffer {
    pub fn decode(bytes: &[u8]) -> LanResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_OFFER_BYTES {
            return Err(LanError::InvalidInput);
        }
        let value: Self = serde_json::from_slice(bytes).map_err(|_| LanError::InvalidInput)?;
        value.validate()?;
        Ok(value)
    }

    pub fn encode(&self) -> LanResult<Vec<u8>> {
        self.validate()?;
        serde_json::to_vec(self).map_err(|_| LanError::InvalidInput)
    }

    pub fn validate(&self) -> LanResult<()> {
        let now = offer::unix_seconds()?;
        if self.protocol != "cvt-direct-quic/1" {
            return Err(LanError::InvalidInput);
        }
        candidates::validate_candidates(&self.candidates)?;
        self.ice.validate()?;
        if self.expires <= now {
            return Err(LanError::Expired);
        }
        if self.expires > now + MAX_LIFETIME_SECONDS {
            return Err(LanError::InvalidInput);
        }
        self.certificate_bytes()?;
        Ok(())
    }

    pub fn certificate_bytes(&self) -> LanResult<Vec<u8>> {
        if self.certificate.len() > 2048 {
            return Err(LanError::InvalidInput);
        }
        let bytes = URL_SAFE
            .decode(&self.certificate)
            .map_err(|_| LanError::InvalidInput)?;
        if bytes.is_empty() || bytes.len() > 1536 || URL_SAFE.encode(&bytes) != self.certificate {
            return Err(LanError::InvalidInput);
        }
        Ok(bytes)
    }
}

/// Conservative global unicast allowlist. No DNS or IPv4-mapped aliases.
// Each exclusion is enumerated on its own line for auditability; collapsing
// the boolean tree via De Morgan's laws would harm review of a security
// allowlist, so the simplification lint is waived locally.
#[allow(clippy::nonminimal_bool)]
pub fn is_public_address(address: SocketAddr) -> bool {
    if address.port() == 0 {
        return false;
    }
    match address.ip() {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            !ip.is_private()
                && !ip.is_loopback()
                && !ip.is_link_local()
                && (1..224).contains(&a)
                && !(a == 100 && (64..=127).contains(&b))
                && !(a == 192 && b == 0 && (c == 0 || c == 2))
                && !(a == 192 && b == 88 && c == 99)
                && !(a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                && !(a == 203 && b == 0 && c == 113)
        }
        IpAddr::V6(ip) => {
            let s = ip.segments();
            // 2000::/3, excluding Teredo, benchmarking, ORCHID, documentation,
            // 6to4 and special protocol assignments in 2001::/23.
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && (s[1] < 0x200 || s[1] == 0xdb8))
                && s[0] != 0x2002
                && !(s[0] == 0x3fff && s[1] < 0x1000)
                && matches!(address, SocketAddr::V6(v) if v.scope_id() == 0 && v.flowinfo() == 0)
        }
    }
}

pub struct DirectEndpoint {
    inner: Arc<Inner>,
    offer: DirectOffer,
    ice_socket: Arc<ice_socket::IceSocket>,
    // Held so the PCP/UPnP mapping is deleted exactly when the endpoint dies.
    _port_mapping: Option<portmap::PortMapping>,
}

impl DirectEndpoint {
    pub fn start(
        listen: SocketAddr,
        sources: DirectAddressSources,
        lifetime: Duration,
        revoked: Arc<dyn Fn() -> bool + Send + Sync>,
    ) -> LanResult<Self> {
        if listen.ip().is_multicast()
            || listen.ip().is_loopback()
            || lifetime < Duration::from_secs(10)
            || lifetime > Duration::from_secs(MAX_LIFETIME_SECONDS)
            || revoked()
        {
            return Err(LanError::InvalidInput);
        }
        sources.validate(listen)?;
        let socket = UdpSocket::bind(listen).map_err(|_| LanError::Unavailable)?;
        let (candidates, port_mapping) = sources.gather(&socket, &*revoked)?;
        socket
            .set_read_timeout(None)
            .map_err(|_| LanError::Unavailable)?;
        socket
            .set_write_timeout(None)
            .map_err(|_| LanError::Unavailable)?;
        let _entered = runtime()?.enter();
        let (config, certificate) = tls::server_for(tls::Scope::Direct)?;
        let credentials = ice::IceCredentials::generate()?;
        let ice_socket =
            ice_socket::IceSocket::new(socket, candidates.clone(), credentials.clone())?;
        // STUN and QUIC use this exact socket so all checks retain one NAT mapping.
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            Default::default(),
            Some(config),
            ice_socket.clone(),
            Arc::new(quinn::TokioRuntime),
        )
        .map_err(|_| LanError::Unavailable)?;
        let offer = DirectOffer {
            protocol: "cvt-direct-quic/1".into(),
            candidates,
            ice: credentials,
            certificate: URL_SAFE.encode(&certificate),
            expires: offer::unix_seconds()? + lifetime.as_secs(),
        };
        offer.validate()?;
        let inner = Inner::start(
            endpoint,
            certificate,
            tls::Scope::Direct,
            lifetime,
            revoked.clone(),
        )?;
        runtime()?.spawn(ice_socket.clone().maintain(lifetime + Duration::from_secs(30 * 60), revoked.clone()));
        Ok(Self {
            inner,
            offer,
            ice_socket,
            _port_mapping: port_mapping,
        })
    }

    pub fn offer(&self) -> LanResult<&DirectOffer> {
        self.inner.check()?;
        Ok(&self.offer)
    }
    pub fn status(&self) -> LanResult<(usize, Duration)> {
        Ok((self.inner.queued()?, self.inner.remaining()))
    }
    pub fn configure_peer(&self, peer: &DirectOffer) -> LanResult<()> {
        self.inner.check()?;
        peer.validate()?;
        self.ice_socket.configure_peer(peer)
    }
    pub fn start_send(
        &self,
        peer: &DirectOffer,
        bytes: &[u8],
        idle: Duration,
        total: Duration,
    ) -> LanResult<u64> {
        peer.validate()?;
        if bytes.is_empty() {
            return Err(LanError::InvalidInput);
        }
        self.start_transfer(peer, bytes, idle, total)
    }
    /// TLS reachability only; no envelope is sent or placed in the peer queue.
    pub fn start_probe(&self, peer: &DirectOffer) -> LanResult<u64> {
        peer.validate()?;
        self.start_transfer(peer, &[], Duration::from_secs(5), Duration::from_secs(8))
    }
    fn start_transfer(
        &self,
        peer: &DirectOffer,
        bytes: &[u8],
        idle: Duration,
        total: Duration,
    ) -> LanResult<u64> {
        if idle.is_zero() || idle > total || total > Duration::from_secs(30 * 60) {
            return Err(LanError::InvalidInput);
        }
        let remaining = Duration::from_secs(peer.expires.saturating_sub(offer::unix_seconds()?));
        if remaining.is_zero() {
            return Err(LanError::Expired);
        }
        self.configure_peer(peer)?;
        let selection_budget = total.min(remaining);
        self.inner.start_send_after_selection(
            self.ice_socket.clone().select_candidate(selection_budget),
            peer.certificate_bytes()?,
            bytes,
            idle,
            total,
        )
    }
    pub fn poll_send(&self, id: u64) -> LanResult<LanSendSnapshot> {
        self.inner.poll_send(id)
    }
    pub fn cancel_send(&self, id: u64) -> LanResult<()> {
        self.inner.cancel_send(id)
    }
    pub fn release_send(&self, id: u64) -> LanResult<()> {
        self.inner.release_send(id)
    }
    pub fn take(&self) -> LanResult<Option<Vec<u8>>> {
        self.inner.take()
    }
    pub fn close(&self) {
        self.ice_socket.close();
        self.inner.close();
    }
}

impl Drop for DirectEndpoint {
    fn drop(&mut self) {
        self.close();
    }
}
