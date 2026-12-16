use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{LanError, LanResult, MAX_LIFETIME_SECONDS, MAX_OFFER_BYTES};

/// Short-lived endpoint information containing a bearer receive capability.
/// Share only through the admitted contact/entry exchange; never advertise
/// the capability over mDNS. MLS still authenticates the contact and message.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LanOffer {
    pub version: u32,
    pub address: SocketAddr,
    pub certificate: String,
    pub receive_capability: String,
    pub expires: u64,
}

impl LanOffer {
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
        let now = unix_seconds()?;
        if self.version != 1 || self.address.port() == 0 || !is_lan_address(self.address) {
            return Err(LanError::InvalidInput);
        }
        if self.expires <= now {
            return Err(LanError::Expired);
        }
        if self.expires > now + MAX_LIFETIME_SECONDS {
            return Err(LanError::InvalidInput);
        }
        self.certificate_bytes()?;
        self.capability_bytes()?;
        Ok(())
    }

    pub fn capability_bytes(&self) -> LanResult<[u8; 32]> {
        let bytes = URL_SAFE
            .decode(&self.receive_capability)
            .map_err(|_| LanError::InvalidInput)?;
        if bytes.len() != 32
            || URL_SAFE.encode(&bytes) != self.receive_capability
            || bytes.iter().all(|byte| *byte == 0)
        {
            return Err(LanError::InvalidInput);
        }
        bytes.try_into().map_err(|_| LanError::InvalidInput)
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

    pub fn nonce(&self) -> LanResult<String> {
        let hash = Sha256::digest(self.certificate_bytes()?);
        Ok(hash[..16].iter().map(|b| format!("{b:02x}")).collect())
    }
}

pub(crate) fn unix_seconds() -> LanResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs())
        .map_err(|_| LanError::Unavailable)
}

/// Literal local-scope addresses only: no DNS, global routes or multicast.
/// IPv6 link-local addresses must name their local interface explicitly.
pub fn is_lan_address(address: SocketAddr) -> bool {
    match address.ip() {
        IpAddr::V4(ip) => ip.is_private() || ip.is_loopback() || ip.is_link_local(),
        IpAddr::V6(ip) => {
            if ip.to_ipv4_mapped().is_some() {
                return false;
            }
            ip.is_loopback()
                || ip.is_unique_local()
                || (ip.is_unicast_link_local()
                    && matches!(address, SocketAddr::V6(v) if v.scope_id() != 0))
        }
    }
}
