//! Device-local evidence of an authenticated, committed command/outbox pair.
//! There is no FFI accepting arbitrary bytes to sign.

use super::{SecureCommunicationError, send_catalog_anchor::load_origin_key};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

pub(crate) const ORIGIN_BYTES: usize = 160;
const SIGNED_BYTES: usize = 128;
const MAGIC: &[u8; 8] = b"CVTORG01";
type Result<T> = std::result::Result<T, SecureCommunicationError>;

pub(super) struct SendOriginFacts {
    pub operation: u32,
    pub role: u32,
    pub conversation: [u8; 16],
    pub identity: [u8; 32],
    pub command: [u8; 16],
    pub object: [u8; 32],
    pub slot: u64,
    pub wire_length: u32,
}

pub(super) fn kind(operation: u32) -> Result<&'static str> {
    match operation {
        2 => Ok("bootstrap"),
        3 => Ok("bootstrapAck"),
        5 => Ok("message"),
        7 | 17 => Ok("commit"),
        8 => Ok("commitAck"),
        16 => Ok("updateRequest"),
        _ => Err(SecureCommunicationError::InvalidParameter),
    }
}

pub(super) fn attest(facts: &SendOriginFacts) -> Result<[u8; ORIGIN_BYTES]> {
    let mut bytes = [0; ORIGIN_BYTES];
    bytes[..8].copy_from_slice(MAGIC);
    bytes[8..12].copy_from_slice(&facts.operation.to_be_bytes());
    bytes[12..16].copy_from_slice(&facts.role.to_be_bytes());
    bytes[16..32].copy_from_slice(&facts.conversation);
    bytes[32..64].copy_from_slice(&facts.identity);
    bytes[64..80].copy_from_slice(&facts.command);
    bytes[80..112].copy_from_slice(&facts.object);
    bytes[112..120].copy_from_slice(&facts.slot.to_be_bytes());
    bytes[120..124].copy_from_slice(&facts.wire_length.to_be_bytes());
    decode(&bytes)?;
    let tag = mac(&bytes[..SIGNED_BYTES])?.finalize().into_bytes();
    bytes[SIGNED_BYTES..].copy_from_slice(&tag);
    Ok(bytes)
}

pub(super) fn verify(bytes: &[u8]) -> Result<SendOriginFacts> {
    let facts = decode(bytes)?;
    mac(&bytes[..SIGNED_BYTES])?
        .verify_slice(&bytes[SIGNED_BYTES..])
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
    Ok(facts)
}

fn mac(bytes: &[u8]) -> Result<Hmac<Sha256>> {
    let key = load_origin_key()?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&*key)
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
    mac.update(b"cvt.secure-comm/committed-send-origin/v1");
    mac.update(bytes);
    Ok(mac)
}

fn decode(bytes: &[u8]) -> Result<SendOriginFacts> {
    if bytes.len() != ORIGIN_BYTES || &bytes[..8] != MAGIC || bytes[124..128] != [0; 4] {
        return Err(SecureCommunicationError::InvalidLength);
    }
    let facts = SendOriginFacts {
        operation: u32::from_be_bytes(
            bytes[8..12]
                .try_into()
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        ),
        role: u32::from_be_bytes(
            bytes[12..16]
                .try_into()
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        ),
        conversation: bytes[16..32]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
        identity: bytes[32..64]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
        command: bytes[64..80]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
        object: bytes[80..112]
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)?,
        slot: u64::from_be_bytes(
            bytes[112..120]
                .try_into()
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        ),
        wire_length: u32::from_be_bytes(
            bytes[120..124]
                .try_into()
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        ),
    };
    kind(facts.operation)?;
    if !matches!(facts.role, 1 | 2)
        || facts.conversation == [0; 16]
        || facts.identity == [0; 32]
        || facts.command == [0; 16]
        || facts.object == [0; 32]
        || facts.slot > i64::MAX as u64
        || facts.wire_length == 0
        || facts.wire_length > 524416
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    Ok(facts)
}

impl SendOriginFacts {
    pub(super) fn matches(
        &self,
        kind_name: &str,
        conversation: &[u8],
        role: u32,
        slot: u64,
        wire: &[u8],
    ) -> bool {
        kind(self.operation).ok() == Some(kind_name)
            && self.conversation == conversation
            && self.role == role
            && self.slot == slot
            && self.wire_length as usize == wire.len()
            && self.object == <[u8; 32]>::from(Sha256::digest(wire))
    }
    pub(super) fn business_id(&self) -> [u8; 80] {
        let mut id = [0; 80];
        id[..32].copy_from_slice(&self.identity);
        id[32..48].copy_from_slice(&self.conversation);
        id[48..].copy_from_slice(&self.object);
        id
    }
}
