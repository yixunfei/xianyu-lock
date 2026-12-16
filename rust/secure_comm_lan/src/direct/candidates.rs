//! Bounded, explicitly configured routes for one UDP socket. This is not an ICE agent.
use std::net::{SocketAddr, UdpSocket};

use serde::{Deserialize, Serialize};

use super::{is_public_address, stun};
use crate::{LanError, LanResult};

pub const MAX_CANDIDATES: usize = 4;
pub const MAX_STUN_SERVERS: usize = 2;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CandidateKind {
    Configured,
    ServerReflexive,
    Mapped,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectCandidate {
    pub kind: CandidateKind,
    pub address: SocketAddr,
}

pub fn validate_candidates(candidates: &[DirectCandidate]) -> LanResult<()> {
    if candidates.is_empty()
        || candidates.len() > MAX_CANDIDATES
        || candidates
            .iter()
            .filter(|c| c.kind == CandidateKind::ServerReflexive)
            .count()
            > MAX_STUN_SERVERS
        || candidates
            .iter()
            .filter(|c| c.kind == CandidateKind::Mapped)
            .count()
            > 1
    {
        return Err(LanError::InvalidInput);
    }
    for (index, candidate) in candidates.iter().enumerate() {
        if !is_public_address(candidate.address)
            || candidate.address.is_ipv4() != candidates[0].address.is_ipv4()
            || (candidate.kind == CandidateKind::Configured && index != 0)
            || candidates[..index]
                .iter()
                .any(|c| c.address == candidate.address)
        {
            return Err(LanError::InvalidInput);
        }
    }
    Ok(())
}

pub struct DirectAddressSources {
    pub configured: Option<SocketAddr>,
    pub stun_servers: Vec<SocketAddr>,
    /// Explicit private IPv4 gateway for bounded PCP/UPnP port mapping.
    /// Disabled when absent; never discovered automatically.
    pub gateway: Option<std::net::Ipv4Addr>,
}

impl DirectAddressSources {
    pub(super) fn validate(&self, listen: SocketAddr) -> LanResult<()> {
        if (self.configured.is_none() && self.stun_servers.is_empty() && self.gateway.is_none())
            || self.stun_servers.len() > MAX_STUN_SERVERS
        {
            return Err(LanError::InvalidInput);
        }
        for address in self.configured.iter().chain(self.stun_servers.iter()) {
            if !is_public_address(*address) || address.is_ipv4() != listen.is_ipv4() {
                return Err(LanError::InvalidInput);
            }
        }
        if let Some(gateway) = self.gateway
            && (!gateway.is_private() || listen.is_ipv6())
        {
            return Err(LanError::InvalidInput);
        }
        if self.stun_servers.len() == 2 && self.stun_servers[0] == self.stun_servers[1] {
            return Err(LanError::InvalidInput);
        }
        Ok(())
    }

    /// Gather candidates and the optional port mapping lease. The mapping is
    /// returned separately so the endpoint owns its drop/delete lifecycle.
    pub(super) fn gather(
        &self,
        socket: &UdpSocket,
        revoked: &dyn Fn() -> bool,
    ) -> LanResult<(Vec<DirectCandidate>, Option<super::portmap::PortMapping>)> {
        self.gather_sources(
            |server| stun::discover(socket, server, revoked),
            |gateway| {
                super::portmap::probe(socket, gateway, revoked)
                    .map(|mapping| (SocketAddr::V4(mapping.external), mapping))
            },
            revoked,
        )
    }

    fn gather_sources<M>(
        &self,
        mut discover: impl FnMut(SocketAddr) -> LanResult<SocketAddr>,
        mut map: impl FnMut(std::net::Ipv4Addr) -> LanResult<(SocketAddr, M)>,
        revoked: &dyn Fn() -> bool,
    ) -> LanResult<(Vec<DirectCandidate>, Option<M>)> {
        let mut candidates = Vec::with_capacity(MAX_CANDIDATES);
        if let Some(address) = self.configured {
            candidates.push(DirectCandidate {
                kind: CandidateKind::Configured,
                address,
            });
        }
        let mut failure = LanError::Unavailable;
        for &server in &self.stun_servers {
            if revoked() {
                return Err(LanError::Closed);
            }
            match discover(server) {
                Ok(address) if !candidates.iter().any(|c| c.address == address) => {
                    candidates.push(DirectCandidate {
                        kind: CandidateKind::ServerReflexive,
                        address,
                    });
                }
                Ok(_) => {}
                Err(LanError::Closed) => return Err(LanError::Closed),
                Err(error) => failure = error,
            }
        }
        if revoked() {
            return Err(LanError::Closed);
        }
        let mut mapping = None;
        if let Some(gateway) = self.gateway {
            match map(gateway) {
                Ok((address, lease)) => {
                    if !candidates.iter().any(|c| c.address == address) {
                        candidates.push(DirectCandidate {
                            kind: CandidateKind::Mapped,
                            address,
                        });
                    }
                    mapping = Some(lease);
                }
                Err(LanError::Closed) => return Err(LanError::Closed),
                Err(error) => failure = error,
            }
        }
        if revoked() {
            return Err(LanError::Closed);
        }
        if candidates.is_empty() {
            return Err(failure);
        }
        validate_candidates(&candidates)?;
        Ok((candidates, mapping))
    }

    #[cfg(test)]
    fn gather_with(
        &self,
        discover: impl FnMut(SocketAddr) -> LanResult<SocketAddr>,
        revoked: &dyn Fn() -> bool,
    ) -> LanResult<Vec<DirectCandidate>> {
        self.gather_sources::<()>(discover, |_| Err(LanError::Unavailable), revoked)
            .map(|(candidates, _)| candidates)
    }
}

#[cfg(test)]
#[path = "candidate_tests.rs"]
mod tests;
