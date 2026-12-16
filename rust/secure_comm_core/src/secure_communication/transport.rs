//! Bounded transport framing and exact-capsule delivery primitives.
//!
//! The transport layer deliberately carries opaque `DeliveryCapsule` bytes. It
//! does not authenticate a peer or replace the MLS layer. These types are used
//! by native adapters and by deterministic loopback tests while platform
//! transports are being brought up.

use std::collections::BTreeMap;

use super::codec::{Reader, Writer};
use super::crypto::sha256;
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::MAX_CAPSULE_BYTES;

pub const FRAME_MAGIC: [u8; 8] = *b"CVTFRM01";
pub const FRAME_VERSION: u16 = 1;
pub const FRAME_HEADER_BYTES: usize = 8 + 2 + 4 + 4 + 4 + 4 + 4;
pub const FRAME_TRAILER_BYTES: usize = 4;
pub const MAX_FRAGMENT_PAYLOAD: usize = 16 * 1024;
pub const MAX_FRAGMENTS: usize = 1024;
pub const MAX_OPERATION_ID_BYTES: usize = 128;
pub const MAX_ENDPOINT_BYTES: usize = 512;

/// A concrete byte transport. This enum is intentionally independent from
/// peer identity: a transport identity is short-lived and is never a contact
/// identity.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransportKind {
    Direct = 1,
    Lan = 2,
    Ble = 3,
    Relay = 4,
    Mailbox = 5,
    PublicCarrier = 6,
    AirGap = 7,
}

impl TryFrom<u8> for TransportKind {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Direct),
            2 => Ok(Self::Lan),
            3 => Ok(Self::Ble),
            4 => Ok(Self::Relay),
            5 => Ok(Self::Mailbox),
            6 => Ok(Self::PublicCarrier),
            7 => Ok(Self::AirGap),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentDisposition {
    Accepted,
    Duplicate,
}

/// One connection-local fragment. CRC32 only detects accidental transmission
/// damage; it provides no authenticity and is checked before any reassembly
/// allocation is enlarged.
#[derive(Clone, Eq, PartialEq)]
pub struct CapsuleFragmentV1 {
    pub stream_id: u32,
    pub capsule_length: u32,
    pub fragment_index: u32,
    pub fragment_count: u32,
    pub payload: Vec<u8>,
}

impl core::fmt::Debug for CapsuleFragmentV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("CapsuleFragmentV1")
            .field("stream_id", &self.stream_id)
            .field("capsule_length", &self.capsule_length)
            .field("fragment_index", &self.fragment_index)
            .field("fragment_count", &self.fragment_count)
            .field("payload_bytes", &self.payload.len())
            .finish()
    }
}

impl CapsuleFragmentV1 {
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate()?;
        let mut writer = Writer::new(FRAME_HEADER_BYTES + self.payload.len() + FRAME_TRAILER_BYTES);
        writer.put_fixed(&FRAME_MAGIC)?;
        writer.put_u16(FRAME_VERSION)?;
        writer.put_u32(self.stream_id)?;
        writer.put_u32(self.capsule_length)?;
        writer.put_u32(self.fragment_index)?;
        writer.put_u32(self.fragment_count)?;
        writer.put_u32(self.payload.len() as u32)?;
        writer.put_fixed(&self.payload)?;
        let body = writer.finish();
        let checksum = crc32(&body);
        let mut encoded = body;
        encoded.extend_from_slice(&checksum.to_be_bytes());
        Ok(encoded)
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        let minimum = FRAME_HEADER_BYTES + FRAME_TRAILER_BYTES;
        let maximum = FRAME_HEADER_BYTES + MAX_FRAGMENT_PAYLOAD + FRAME_TRAILER_BYTES;
        if bytes.len() < minimum || bytes.len() > maximum {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let checksum_offset = bytes
            .len()
            .checked_sub(FRAME_TRAILER_BYTES)
            .ok_or(SecureCommunicationError::InvalidLength)?;
        let expected = u32::from_be_bytes(
            bytes[checksum_offset..]
                .try_into()
                .map_err(|_| SecureCommunicationError::InvalidLength)?,
        );
        if crc32(&bytes[..checksum_offset]) != expected {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let mut reader = Reader::new(&bytes[..checksum_offset]);
        if reader.fixed::<8>()? != FRAME_MAGIC || reader.u16()? != FRAME_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let fragment = Self {
            stream_id: reader.u32()?,
            capsule_length: reader.u32()?,
            fragment_index: reader.u32()?,
            fragment_count: reader.u32()?,
            payload: reader.vec(MAX_FRAGMENT_PAYLOAD)?,
        };
        reader.finish()?;
        fragment.validate()?;
        Ok(fragment)
    }

    fn validate(&self) -> SecureResult {
        let capsule_length = usize::try_from(self.capsule_length)
            .map_err(|_| SecureCommunicationError::InvalidLength)?;
        let fragment_count = usize::try_from(self.fragment_count)
            .map_err(|_| SecureCommunicationError::InvalidLength)?;
        if self.stream_id == 0
            || capsule_length == 0
            || capsule_length > MAX_CAPSULE_BYTES
            || fragment_count == 0
            || fragment_count > MAX_FRAGMENTS
            || self.fragment_index >= self.fragment_count
            || self.payload.is_empty()
            || self.payload.len() > MAX_FRAGMENT_PAYLOAD
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

pub fn fragment_capsule(
    stream_id: u32,
    capsule: &[u8],
    maximum_payload: usize,
) -> SecureResult<Vec<CapsuleFragmentV1>> {
    if stream_id == 0
        || capsule.is_empty()
        || capsule.len() > MAX_CAPSULE_BYTES
        || maximum_payload == 0
        || maximum_payload > MAX_FRAGMENT_PAYLOAD
    {
        return Err(SecureCommunicationError::InvalidParameter);
    }
    let count = capsule
        .len()
        .checked_add(maximum_payload - 1)
        .ok_or(SecureCommunicationError::InvalidLength)?
        / maximum_payload;
    if count == 0 || count > MAX_FRAGMENTS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let capsule_length =
        u32::try_from(capsule.len()).map_err(|_| SecureCommunicationError::InvalidLength)?;
    let fragment_count =
        u32::try_from(count).map_err(|_| SecureCommunicationError::InvalidLength)?;
    capsule
        .chunks(maximum_payload)
        .enumerate()
        .map(|(index, payload)| {
            Ok(CapsuleFragmentV1 {
                stream_id,
                capsule_length,
                fragment_index: u32::try_from(index)
                    .map_err(|_| SecureCommunicationError::InvalidLength)?,
                fragment_count,
                payload: payload.to_vec(),
            })
        })
        .collect::<SecureResult<Vec<_>>>()
}

/// Reassembles one bounded capsule while accepting out-of-order fragments.
pub struct CapsuleReassembler {
    stream_id: u32,
    capsule_length: usize,
    fragment_count: usize,
    received_bytes: usize,
    fragments: BTreeMap<u32, Vec<u8>>,
}

impl CapsuleReassembler {
    pub fn new(stream_id: u32, capsule_length: u32, fragment_count: u32) -> SecureResult<Self> {
        let capsule_length =
            usize::try_from(capsule_length).map_err(|_| SecureCommunicationError::InvalidLength)?;
        let fragment_count =
            usize::try_from(fragment_count).map_err(|_| SecureCommunicationError::InvalidLength)?;
        if stream_id == 0
            || capsule_length == 0
            || capsule_length > MAX_CAPSULE_BYTES
            || fragment_count == 0
            || fragment_count > MAX_FRAGMENTS
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            stream_id,
            capsule_length,
            fragment_count,
            received_bytes: 0,
            fragments: BTreeMap::new(),
        })
    }

    pub fn push(&mut self, fragment: CapsuleFragmentV1) -> SecureResult<FragmentDisposition> {
        fragment.validate()?;
        if usize::try_from(fragment.capsule_length).ok() != Some(self.capsule_length)
            || usize::try_from(fragment.fragment_count).ok() != Some(self.fragment_count)
            || fragment.stream_id != self.stream_id
        {
            return Err(SecureCommunicationError::Conflict);
        }
        if let Some(previous) = self.fragments.get(&fragment.fragment_index) {
            return if previous == &fragment.payload {
                Ok(FragmentDisposition::Duplicate)
            } else {
                Err(SecureCommunicationError::Conflict)
            };
        }
        let next_bytes = self
            .received_bytes
            .checked_add(fragment.payload.len())
            .ok_or(SecureCommunicationError::CapacityExceeded)?;
        if next_bytes > self.capsule_length {
            return Err(SecureCommunicationError::InvalidLength);
        }
        self.received_bytes = next_bytes;
        self.fragments
            .insert(fragment.fragment_index, fragment.payload);
        Ok(FragmentDisposition::Accepted)
    }

    pub fn is_complete(&self) -> bool {
        self.fragments.len() == self.fragment_count && self.received_bytes == self.capsule_length
    }

    pub fn finish(self) -> SecureResult<Vec<u8>> {
        if !self.is_complete() {
            return Err(SecureCommunicationError::InvalidState);
        }
        let mut output = Vec::with_capacity(self.capsule_length);
        for index in 0..self.fragment_count {
            let payload = self
                .fragments
                .get(&(index as u32))
                .ok_or(SecureCommunicationError::InvalidState)?;
            output.extend_from_slice(payload);
        }
        if output.len() != self.capsule_length {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(output)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct ExactCapsuleRetry {
    bytes: Vec<u8>,
    digest: [u8; 32],
}

impl ExactCapsuleRetry {
    pub fn new(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CAPSULE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self {
            bytes: bytes.to_vec(),
            digest: sha256(bytes),
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn digest(&self) -> [u8; 32] {
        self.digest
    }
}

/// A deterministic transport offer used by discovery adapters. `endpoint` is
/// opaque bytes and is never interpreted as an arbitrary URL by this layer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TransportOfferV1 {
    pub kind: TransportKind,
    pub expires_slot: u64,
    pub nonce: [u8; 16],
    pub endpoint: Vec<u8>,
}

impl TransportOfferV1 {
    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        if self.expires_slot == 0 || self.nonce.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if self.endpoint.is_empty() || self.endpoint.len() > MAX_ENDPOINT_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut writer = Writer::new(1024);
        writer.put_u16(FRAME_VERSION)?;
        writer.put_u8(self.kind as u8)?;
        writer.put_u64(self.expires_slot)?;
        writer.put_fixed(&self.nonce)?;
        writer.put_vec(&self.endpoint, MAX_ENDPOINT_BYTES)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        const MINIMUM_BYTES: usize = 2 + 1 + 8 + 16 + 4 + 1;
        const MAXIMUM_BYTES: usize = 2 + 1 + 8 + 16 + 4 + MAX_ENDPOINT_BYTES;
        if bytes.len() < MINIMUM_BYTES || bytes.len() > MAXIMUM_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        let offer = Self {
            kind: TransportKind::try_from({
                if reader.u16()? != FRAME_VERSION {
                    return Err(SecureCommunicationError::UnsupportedVersion);
                }
                reader.u8()?
            })?,
            expires_slot: reader.u64()?,
            nonce: reader.fixed()?,
            endpoint: reader.vec(MAX_ENDPOINT_BYTES)?,
        };
        reader.finish()?;
        offer.encode()?;
        Ok(offer)
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xffff_ffff_u32;
    for byte in bytes {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0_u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xedb8_8320_u32 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fragments_round_trip_out_of_order_and_exactly_reassemble() {
        let capsule = vec![0x5a; 40_001];
        let fragments = fragment_capsule(7, &capsule, 1024).unwrap();
        let mut receiver =
            CapsuleReassembler::new(7, capsule.len() as u32, fragments.len() as u32).unwrap();
        for fragment in fragments.iter().rev() {
            assert_eq!(
                receiver.push(fragment.clone()).unwrap(),
                FragmentDisposition::Accepted
            );
        }
        assert!(receiver.is_complete());
        assert_eq!(receiver.finish().unwrap(), capsule);
    }

    #[test]
    fn duplicate_fragment_is_idempotent_but_conflicting_duplicate_fails() {
        let fragments = fragment_capsule(9, b"hello world", 5).unwrap();
        let mut receiver = CapsuleReassembler::new(9, 11, fragments.len() as u32).unwrap();
        assert_eq!(
            receiver.push(fragments[0].clone()).unwrap(),
            FragmentDisposition::Accepted
        );
        assert_eq!(
            receiver.push(fragments[0].clone()).unwrap(),
            FragmentDisposition::Duplicate
        );
        let mut conflicting = fragments[0].clone();
        conflicting.payload[0] ^= 1;
        assert_eq!(
            receiver.push(conflicting),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn frame_crc_and_geometry_are_checked_before_acceptance() {
        let fragment = fragment_capsule(3, b"payload", 64).unwrap().remove(0);
        let mut encoded = fragment.encode().unwrap();
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        assert_eq!(
            CapsuleFragmentV1::decode(&encoded),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
        let mut malformed = fragment;
        malformed.fragment_index = malformed.fragment_count;
        assert_eq!(
            malformed.encode(),
            Err(SecureCommunicationError::InvalidParameter)
        );
    }

    #[test]
    fn exact_retry_keeps_digest_and_bytes_stable() {
        let retry = ExactCapsuleRetry::new(b"same bytes").unwrap();
        assert_eq!(retry.bytes(), b"same bytes");
        assert_eq!(retry.digest(), sha256(b"same bytes"));
    }

    #[test]
    fn transport_offer_is_canonical_and_bounded() {
        let offer = TransportOfferV1 {
            kind: TransportKind::Lan,
            expires_slot: 4,
            nonce: [8; 16],
            endpoint: b"opaque-endpoint".to_vec(),
        };
        let encoded = offer.encode().unwrap();
        assert_eq!(TransportOfferV1::decode(&encoded).unwrap(), offer);
        let mut trailing = encoded;
        trailing.push(0);
        assert_eq!(
            TransportOfferV1::decode(&trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn oversized_transport_inputs_are_rejected_before_unbounded_checksum_work() {
        let oversized_frame =
            vec![0_u8; FRAME_HEADER_BYTES + MAX_FRAGMENT_PAYLOAD + FRAME_TRAILER_BYTES + 1];
        assert_eq!(
            CapsuleFragmentV1::decode(&oversized_frame),
            Err(SecureCommunicationError::InvalidLength)
        );

        let oversized_offer = vec![0_u8; 2 + 1 + 8 + 16 + 4 + MAX_ENDPOINT_BYTES + 1];
        assert_eq!(
            TransportOfferV1::decode(&oversized_offer),
            Err(SecureCommunicationError::InvalidLength)
        );
    }
}
