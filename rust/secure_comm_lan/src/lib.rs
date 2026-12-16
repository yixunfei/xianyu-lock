//! Short-lived LAN byte transport. Peer/contact authentication belongs to MLS.
//! Product callers must enforce platform admission before creating an endpoint.
#[cfg(not(any(target_os = "ios", target_os = "macos")))]
mod discovery;
// Apple local-network privacy requires system Bonjour APIs. Raw multicast
// sockets would additionally require a restricted entitlement on iOS.
pub mod direct;
#[cfg(any(target_os = "ios", target_os = "macos"))]
#[path = "discovery_apple.rs"]
mod discovery;
mod endpoint;
mod offer;
mod receive_admission;
mod send_operation;
mod tls;
mod wire;

pub use endpoint::{LanEndpoint, LanStatus};
pub use offer::{LanOffer, is_lan_address};
pub use send_operation::{LanSendPhase, LanSendSnapshot};

pub const MAX_BYTES: usize = 768 * 1024;
pub const MAX_QUEUE: usize = 8;
pub const MAX_OFFER_BYTES: usize = 4096;
pub const MAX_LIFETIME_SECONDS: u64 = 120;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LanError {
    InvalidInput,
    Expired,
    Unavailable,
    Connection,
    Rejected,
    Timeout,
    Closed,
    Busy,
    Cancelled,
    ConnectTimeout,
    IdleTimeout,
}

pub type LanResult<T> = Result<T, LanError>;

#[cfg(test)]
mod tests;
