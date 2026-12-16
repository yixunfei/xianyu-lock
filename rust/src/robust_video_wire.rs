//! Versioned outer framing and capacity policy for the robust-video channel.
//!
//! This module does not implement signal embedding or error correction. It
//! freezes the bytes and geometry those later stages must consume. Public
//! checksums detect framing damage only; authenticity remains the responsibility
//! of the AEAD-authenticated `CVSB` block carried by [`encode_payload_frame`].

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const BOOTSTRAP_MAGIC: [u8; 4] = *b"CVRV";
pub const PAYLOAD_MAGIC: [u8; 4] = *b"CVRP";
pub const WIRE_VERSION: u8 = 1;
pub const PROFILE_ID: u8 = 1;
pub const SIGNAL_DOMAIN_ID: u8 = 1;
pub const ECC_SUITE_ID: u8 = 1;
pub const INTERLEAVER_ID: u8 = 1;
pub const FLAGS: u8 = 0;

pub const LOCATOR_DESCRIPTOR_BYTES: usize = 23;
pub const SESSION_ID_BYTES: usize = 16;
pub const FORMAT_CHECKSUM_BYTES: usize = 16;
pub const BOOTSTRAP_BYTES: usize = 80;
pub const PAYLOAD_HEADER_BYTES: usize = 32;
pub const PAYLOAD_BUCKET_BYTES: usize = 1024;
pub const MAX_PAYLOAD_BLOCK_BYTES: usize = 64 * 1024;
pub const MAX_PROTECTED_FRAME_BYTES: usize =
    PAYLOAD_HEADER_BYTES + MAX_PAYLOAD_BLOCK_BYTES + FORMAT_CHECKSUM_BYTES;

pub const OUTER_RS_DATA_BYTES: usize = 223;
pub const OUTER_RS_PARITY_BYTES: usize = 32;
pub const OUTER_RS_FIELD_POLYNOMIAL: u16 = 0x011d;
pub const MAX_OUTER_RS_BLOCKS: usize = MAX_PROTECTED_FRAME_BYTES.div_ceil(OUTER_RS_DATA_BYTES);
pub const MAX_OUTER_RS_CODED_BYTES: usize =
    MAX_PROTECTED_FRAME_BYTES + MAX_OUTER_RS_BLOCKS * OUTER_RS_PARITY_BYTES;
pub const CONVOLUTIONAL_CONSTRAINT_LENGTH: u8 = 7;
pub const CONVOLUTIONAL_POLYNOMIAL_A_OCTAL: u8 = 0o171;
pub const CONVOLUTIONAL_POLYNOMIAL_B_OCTAL: u8 = 0o133;
pub const CONVOLUTIONAL_RATE_DENOMINATOR: u64 = 2;
pub const CONVOLUTIONAL_TAIL_BITS: u64 = 6;
pub const BOOTSTRAP_REPETITIONS: u8 = 5;
pub const PAYLOAD_REPETITIONS: u8 = 2;

pub const MINIMUM_DURATION_MICROS: u64 = 10_000_000;
pub const MINIMUM_SHORT_EDGE: u32 = 480;
pub const MINIMUM_LONG_EDGE: u32 = 640;

const BOOTSTRAP_CHECKSUM_DOMAIN: &[u8] =
    b"cipher-vault/steganography/robust-video/bootstrap-checksum/v1";
const PAYLOAD_CHECKSUM_DOMAIN: &[u8] =
    b"cipher-vault/steganography/robust-video/payload-checksum/v1";
pub const INTERLEAVER_DOMAIN: &[u8] = b"cipher-vault/steganography/robust-video/interleaver/v1";
const BOOTSTRAP_CHECKSUM_OFFSET: usize = BOOTSTRAP_BYTES - FORMAT_CHECKSUM_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RobustVideoWireError {
    InvalidLength,
    InvalidMagic,
    UnsupportedVersion,
    UnsupportedProfile,
    InvalidFlags,
    InvalidField,
    ChecksumMismatch,
    SessionMismatch,
    ResourceLimit,
    CarrierTooShort,
    CarrierTooSmall,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RobustVideoBootstrap {
    pub session_id: [u8; SESSION_ID_BYTES],
    pub locator_descriptor: [u8; LOCATOR_DESCRIPTOR_BYTES],
    pub protected_frame_bytes: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RobustVideoCarrierFacts {
    pub width: u32,
    pub height: u32,
    pub duration_micros: u64,
    pub eligible_frames: u32,
    pub candidate_symbols: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RobustVideoCapacity {
    pub candidate_symbols: u64,
    pub bootstrap_symbols: u64,
    pub payload_symbol_budget: u64,
    pub maximum_payload_block_bytes: usize,
    pub minimum_symbols_for_one_bucket: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub struct RobustVideoPayloadFrame<'a> {
    pub session_id: [u8; SESSION_ID_BYTES],
    pub payload_block: &'a [u8],
    pub padding: &'a [u8],
}

pub fn encode_bootstrap(
    value: &RobustVideoBootstrap,
) -> Result<[u8; BOOTSTRAP_BYTES], RobustVideoWireError> {
    validate_session_and_locator(&value.session_id, &value.locator_descriptor)?;
    let protected_bytes = usize::try_from(value.protected_frame_bytes)
        .map_err(|_| RobustVideoWireError::ResourceLimit)?;
    validate_protected_frame_length(protected_bytes)?;
    let coded_bits = coded_stream_bits(protected_bytes)?;
    let coded_bits_u32 =
        u32::try_from(coded_bits).map_err(|_| RobustVideoWireError::ResourceLimit)?;

    let mut output = [0_u8; BOOTSTRAP_BYTES];
    output[0..4].copy_from_slice(&BOOTSTRAP_MAGIC);
    output[4] = WIRE_VERSION;
    output[5] = PROFILE_ID;
    output[6] = SIGNAL_DOMAIN_ID;
    output[7] = ECC_SUITE_ID;
    output[8] = INTERLEAVER_ID;
    output[9] = FLAGS;
    write_u16(&mut output, 10, BOOTSTRAP_BYTES as u16);
    write_u32(&mut output, 12, value.protected_frame_bytes);
    write_u32(&mut output, 16, coded_bits_u32);
    output[20..36].copy_from_slice(&value.session_id);
    output[36..59].copy_from_slice(&value.locator_descriptor);
    output[59] = BOOTSTRAP_REPETITIONS;
    output[60] = PAYLOAD_REPETITIONS;
    let checksum = format_checksum(
        BOOTSTRAP_CHECKSUM_DOMAIN,
        &output[..BOOTSTRAP_CHECKSUM_OFFSET],
    );
    output[BOOTSTRAP_CHECKSUM_OFFSET..].copy_from_slice(&checksum);
    Ok(output)
}

pub fn decode_bootstrap(input: &[u8]) -> Result<RobustVideoBootstrap, RobustVideoWireError> {
    if input.len() != BOOTSTRAP_BYTES {
        return Err(RobustVideoWireError::InvalidLength);
    }
    validate_bootstrap_header(input)?;
    let expected = format_checksum(
        BOOTSTRAP_CHECKSUM_DOMAIN,
        &input[..BOOTSTRAP_CHECKSUM_OFFSET],
    );
    if expected
        .ct_eq(&input[BOOTSTRAP_CHECKSUM_OFFSET..])
        .unwrap_u8()
        != 1
    {
        return Err(RobustVideoWireError::ChecksumMismatch);
    }
    let protected_frame_bytes = read_u32(input, 12)?;
    let protected_bytes =
        usize::try_from(protected_frame_bytes).map_err(|_| RobustVideoWireError::ResourceLimit)?;
    validate_protected_frame_length(protected_bytes)?;
    let declared_coded_bits = u64::from(read_u32(input, 16)?);
    if coded_stream_bits(protected_bytes)? != declared_coded_bits {
        return Err(RobustVideoWireError::InvalidField);
    }
    let session_id = copy_array::<SESSION_ID_BYTES>(input, 20)?;
    let locator_descriptor = copy_array::<LOCATOR_DESCRIPTOR_BYTES>(input, 36)?;
    validate_session_and_locator(&session_id, &locator_descriptor)?;
    Ok(RobustVideoBootstrap {
        session_id,
        locator_descriptor,
        protected_frame_bytes,
    })
}

pub fn encode_payload_frame(
    session_id: &[u8; SESSION_ID_BYTES],
    payload_block: &[u8],
    padding: &[u8],
) -> Result<Vec<u8>, RobustVideoWireError> {
    validate_session_id(session_id)?;
    validate_payload_layout(payload_block.len(), padding.len())?;
    let padded_bytes = payload_block
        .len()
        .checked_add(padding.len())
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    let frame_bytes = PAYLOAD_HEADER_BYTES
        .checked_add(padded_bytes)
        .and_then(|value| value.checked_add(FORMAT_CHECKSUM_BYTES))
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    let mut output = vec![0_u8; frame_bytes];
    output[0..4].copy_from_slice(&PAYLOAD_MAGIC);
    output[4] = WIRE_VERSION;
    output[5] = PROFILE_ID;
    output[6] = FLAGS;
    output[7] = PAYLOAD_HEADER_BYTES as u8;
    output[8..24].copy_from_slice(session_id);
    write_u32(&mut output, 24, payload_block.len() as u32);
    write_u32(&mut output, 28, padded_bytes as u32);
    output[PAYLOAD_HEADER_BYTES..PAYLOAD_HEADER_BYTES + payload_block.len()]
        .copy_from_slice(payload_block);
    output[PAYLOAD_HEADER_BYTES + payload_block.len()..frame_bytes - FORMAT_CHECKSUM_BYTES]
        .copy_from_slice(padding);
    let checksum_offset = frame_bytes - FORMAT_CHECKSUM_BYTES;
    let checksum = format_checksum(PAYLOAD_CHECKSUM_DOMAIN, &output[..checksum_offset]);
    output[checksum_offset..].copy_from_slice(&checksum);
    Ok(output)
}

pub fn decode_payload_frame<'a>(
    input: &'a [u8],
    expected_session_id: &[u8; SESSION_ID_BYTES],
) -> Result<RobustVideoPayloadFrame<'a>, RobustVideoWireError> {
    if input.len() < PAYLOAD_HEADER_BYTES + FORMAT_CHECKSUM_BYTES {
        return Err(RobustVideoWireError::InvalidLength);
    }
    validate_payload_header(input)?;
    let session_id = copy_array::<SESSION_ID_BYTES>(input, 8)?;
    if session_id.ct_eq(expected_session_id).unwrap_u8() != 1 {
        return Err(RobustVideoWireError::SessionMismatch);
    }
    let payload_bytes =
        usize::try_from(read_u32(input, 24)?).map_err(|_| RobustVideoWireError::ResourceLimit)?;
    let padded_bytes =
        usize::try_from(read_u32(input, 28)?).map_err(|_| RobustVideoWireError::ResourceLimit)?;
    validate_decoded_payload_length(input.len(), payload_bytes, padded_bytes)?;
    let checksum_offset = PAYLOAD_HEADER_BYTES + padded_bytes;
    let expected = format_checksum(PAYLOAD_CHECKSUM_DOMAIN, &input[..checksum_offset]);
    if expected.ct_eq(&input[checksum_offset..]).unwrap_u8() != 1 {
        return Err(RobustVideoWireError::ChecksumMismatch);
    }
    let payload_end = PAYLOAD_HEADER_BYTES + payload_bytes;
    Ok(RobustVideoPayloadFrame {
        session_id,
        payload_block: &input[PAYLOAD_HEADER_BYTES..payload_end],
        padding: &input[payload_end..checksum_offset],
    })
}

pub fn estimate_capacity(
    facts: RobustVideoCarrierFacts,
) -> Result<RobustVideoCapacity, RobustVideoWireError> {
    validate_carrier_facts(facts)?;
    let bootstrap_symbols = bootstrap_reserved_symbols()?;
    let payload_symbol_budget = facts.candidate_symbols.saturating_sub(bootstrap_symbols);
    let minimum_symbols_for_one_bucket =
        required_candidate_symbols_for_payload(PAYLOAD_BUCKET_BYTES)?;
    let mut maximum_payload_block_bytes = 0;
    for bucket in 1..=MAX_PAYLOAD_BLOCK_BYTES / PAYLOAD_BUCKET_BYTES {
        let payload_bytes = bucket * PAYLOAD_BUCKET_BYTES;
        if required_candidate_symbols_for_payload(payload_bytes)? > facts.candidate_symbols {
            break;
        }
        maximum_payload_block_bytes = payload_bytes;
    }
    Ok(RobustVideoCapacity {
        candidate_symbols: facts.candidate_symbols,
        bootstrap_symbols,
        payload_symbol_budget,
        maximum_payload_block_bytes,
        minimum_symbols_for_one_bucket,
    })
}

pub fn required_candidate_symbols_for_payload(
    payload_block_bytes: usize,
) -> Result<u64, RobustVideoWireError> {
    if payload_block_bytes == 0 || payload_block_bytes > MAX_PAYLOAD_BLOCK_BYTES {
        return Err(RobustVideoWireError::ResourceLimit);
    }
    let padded_bytes = payload_block_bytes.div_ceil(PAYLOAD_BUCKET_BYTES) * PAYLOAD_BUCKET_BYTES;
    let protected_bytes = PAYLOAD_HEADER_BYTES + padded_bytes + FORMAT_CHECKSUM_BYTES;
    let data_symbols = coded_stream_bits(protected_bytes)?
        .checked_mul(u64::from(PAYLOAD_REPETITIONS))
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    bootstrap_reserved_symbols()?
        .checked_add(data_symbols)
        .ok_or(RobustVideoWireError::ResourceLimit)
}

pub fn coded_symbols_per_lane_for_protected_bytes(
    protected_bytes: usize,
) -> Result<u64, RobustVideoWireError> {
    coded_stream_bits(protected_bytes)
}

fn validate_bootstrap_header(input: &[u8]) -> Result<(), RobustVideoWireError> {
    if input[0..4] != BOOTSTRAP_MAGIC {
        return Err(RobustVideoWireError::InvalidMagic);
    }
    if input[4] != WIRE_VERSION {
        return Err(RobustVideoWireError::UnsupportedVersion);
    }
    if input[5] != PROFILE_ID
        || input[6] != SIGNAL_DOMAIN_ID
        || input[7] != ECC_SUITE_ID
        || input[8] != INTERLEAVER_ID
    {
        return Err(RobustVideoWireError::UnsupportedProfile);
    }
    if input[9] != FLAGS {
        return Err(RobustVideoWireError::InvalidFlags);
    }
    if read_u16(input, 10)? != BOOTSTRAP_BYTES as u16
        || input[59] != BOOTSTRAP_REPETITIONS
        || input[60] != PAYLOAD_REPETITIONS
        || input[61..64] != [0_u8; 3]
    {
        return Err(RobustVideoWireError::InvalidField);
    }
    Ok(())
}

fn validate_payload_header(input: &[u8]) -> Result<(), RobustVideoWireError> {
    if input[0..4] != PAYLOAD_MAGIC {
        return Err(RobustVideoWireError::InvalidMagic);
    }
    if input[4] != WIRE_VERSION {
        return Err(RobustVideoWireError::UnsupportedVersion);
    }
    if input[5] != PROFILE_ID {
        return Err(RobustVideoWireError::UnsupportedProfile);
    }
    if input[6] != FLAGS {
        return Err(RobustVideoWireError::InvalidFlags);
    }
    if input[7] != PAYLOAD_HEADER_BYTES as u8 {
        return Err(RobustVideoWireError::InvalidField);
    }
    Ok(())
}

fn validate_payload_layout(
    payload_bytes: usize,
    padding_bytes: usize,
) -> Result<(), RobustVideoWireError> {
    if payload_bytes == 0 || payload_bytes > MAX_PAYLOAD_BLOCK_BYTES {
        return Err(RobustVideoWireError::ResourceLimit);
    }
    let padded_bytes = payload_bytes
        .checked_add(padding_bytes)
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    let expected = payload_bytes.div_ceil(PAYLOAD_BUCKET_BYTES) * PAYLOAD_BUCKET_BYTES;
    if padded_bytes != expected || padded_bytes > MAX_PAYLOAD_BLOCK_BYTES {
        return Err(RobustVideoWireError::InvalidLength);
    }
    Ok(())
}

fn validate_decoded_payload_length(
    input_bytes: usize,
    payload_bytes: usize,
    padded_bytes: usize,
) -> Result<(), RobustVideoWireError> {
    let padding_bytes = padded_bytes
        .checked_sub(payload_bytes)
        .ok_or(RobustVideoWireError::InvalidLength)?;
    validate_payload_layout(payload_bytes, padding_bytes)?;
    let expected = PAYLOAD_HEADER_BYTES
        .checked_add(padded_bytes)
        .and_then(|value| value.checked_add(FORMAT_CHECKSUM_BYTES))
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    if expected != input_bytes {
        return Err(RobustVideoWireError::InvalidLength);
    }
    Ok(())
}

fn validate_protected_frame_length(frame_bytes: usize) -> Result<(), RobustVideoWireError> {
    let minimum = PAYLOAD_HEADER_BYTES + PAYLOAD_BUCKET_BYTES + FORMAT_CHECKSUM_BYTES;
    if !(minimum..=MAX_PROTECTED_FRAME_BYTES).contains(&frame_bytes) {
        return Err(RobustVideoWireError::ResourceLimit);
    }
    let padded_bytes = frame_bytes - PAYLOAD_HEADER_BYTES - FORMAT_CHECKSUM_BYTES;
    if !padded_bytes.is_multiple_of(PAYLOAD_BUCKET_BYTES) {
        return Err(RobustVideoWireError::InvalidLength);
    }
    Ok(())
}

fn validate_carrier_facts(facts: RobustVideoCarrierFacts) -> Result<(), RobustVideoWireError> {
    if facts.duration_micros < MINIMUM_DURATION_MICROS || facts.eligible_frames == 0 {
        return Err(RobustVideoWireError::CarrierTooShort);
    }
    let short_edge = facts.width.min(facts.height);
    let long_edge = facts.width.max(facts.height);
    if short_edge < MINIMUM_SHORT_EDGE || long_edge < MINIMUM_LONG_EDGE {
        return Err(RobustVideoWireError::CarrierTooSmall);
    }
    Ok(())
}

fn validate_session_and_locator(
    session_id: &[u8; SESSION_ID_BYTES],
    locator_descriptor: &[u8; LOCATOR_DESCRIPTOR_BYTES],
) -> Result<(), RobustVideoWireError> {
    validate_session_id(session_id)?;
    if locator_descriptor.iter().all(|value| *value == 0) {
        return Err(RobustVideoWireError::InvalidField);
    }
    Ok(())
}

fn validate_session_id(session_id: &[u8; SESSION_ID_BYTES]) -> Result<(), RobustVideoWireError> {
    if session_id.iter().all(|value| *value == 0) {
        return Err(RobustVideoWireError::InvalidField);
    }
    Ok(())
}

fn bootstrap_reserved_symbols() -> Result<u64, RobustVideoWireError> {
    coded_stream_bits(BOOTSTRAP_BYTES)?
        .checked_mul(u64::from(BOOTSTRAP_REPETITIONS))
        .ok_or(RobustVideoWireError::ResourceLimit)
}

fn coded_stream_bits(protected_bytes: usize) -> Result<u64, RobustVideoWireError> {
    let blocks = protected_bytes.div_ceil(OUTER_RS_DATA_BYTES);
    let encoded_bytes = protected_bytes
        .checked_add(
            blocks
                .checked_mul(OUTER_RS_PARITY_BYTES)
                .ok_or(RobustVideoWireError::ResourceLimit)?,
        )
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    let data_bits = u64::try_from(encoded_bytes)
        .map_err(|_| RobustVideoWireError::ResourceLimit)?
        .checked_mul(8)
        .and_then(|value| value.checked_add(CONVOLUTIONAL_TAIL_BITS))
        .ok_or(RobustVideoWireError::ResourceLimit)?;
    data_bits
        .checked_mul(CONVOLUTIONAL_RATE_DENOMINATOR)
        .ok_or(RobustVideoWireError::ResourceLimit)
}

fn format_checksum(domain: &[u8], bytes: &[u8]) -> [u8; FORMAT_CHECKSUM_BYTES] {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update([0]);
    digest.update(bytes);
    let full = digest.finalize();
    let mut output = [0_u8; FORMAT_CHECKSUM_BYTES];
    output.copy_from_slice(&full[..FORMAT_CHECKSUM_BYTES]);
    output
}

fn read_u16(input: &[u8], offset: usize) -> Result<u16, RobustVideoWireError> {
    let bytes = input
        .get(offset..offset + 2)
        .ok_or(RobustVideoWireError::InvalidLength)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(input: &[u8], offset: usize) -> Result<u32, RobustVideoWireError> {
    let bytes = input
        .get(offset..offset + 4)
        .ok_or(RobustVideoWireError::InvalidLength)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn write_u16(output: &mut [u8], offset: usize, value: u16) {
    output[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

fn write_u32(output: &mut [u8], offset: usize, value: u32) {
    output[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}

fn copy_array<const N: usize>(
    input: &[u8],
    offset: usize,
) -> Result<[u8; N], RobustVideoWireError> {
    input
        .get(offset..offset + N)
        .ok_or(RobustVideoWireError::InvalidLength)?
        .try_into()
        .map_err(|_| RobustVideoWireError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hex_literal::hex;

    const SESSION_ID: [u8; SESSION_ID_BYTES] = [0x5a; SESSION_ID_BYTES];
    const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x33; LOCATOR_DESCRIPTOR_BYTES];

    #[test]
    fn bootstrap_round_trip_freezes_profile_geometry() {
        let protected_frame_bytes =
            (PAYLOAD_HEADER_BYTES + PAYLOAD_BUCKET_BYTES + FORMAT_CHECKSUM_BYTES) as u32;
        let value = RobustVideoBootstrap {
            session_id: SESSION_ID,
            locator_descriptor: LOCATOR,
            protected_frame_bytes,
        };
        let encoded = encode_bootstrap(&value).unwrap();

        assert_eq!(&encoded[..4], b"CVRV");
        assert_eq!(&encoded[4..10], &[1, 1, 1, 1, 1, 0]);
        assert_eq!(read_u16(&encoded, 10).unwrap(), BOOTSTRAP_BYTES as u16);
        assert_eq!(
            encoded,
            hex!(
                "4356525601010101010000500000043000004d0c
                 5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a
                 3333333333333333333333333333333333333333333333
                 05020000001c7d9147582eaf643cf3cd0a27878f8a"
            )
        );
        assert_eq!(decode_bootstrap(&encoded).unwrap(), value);
    }

    #[test]
    fn bootstrap_parser_rejects_unknown_reserved_and_damaged_fields() {
        let value = RobustVideoBootstrap {
            session_id: SESSION_ID,
            locator_descriptor: LOCATOR,
            protected_frame_bytes: 1072,
        };
        let encoded = encode_bootstrap(&value).unwrap();
        for (offset, error) in [
            (0, RobustVideoWireError::InvalidMagic),
            (4, RobustVideoWireError::UnsupportedVersion),
            (5, RobustVideoWireError::UnsupportedProfile),
            (9, RobustVideoWireError::InvalidFlags),
            (61, RobustVideoWireError::InvalidField),
        ] {
            let mut damaged = encoded;
            damaged[offset] ^= 0x40;
            assert_eq!(decode_bootstrap(&damaged), Err(error));
        }
        let mut checksum_damage = encoded;
        checksum_damage[20] ^= 1;
        assert_eq!(
            decode_bootstrap(&checksum_damage),
            Err(RobustVideoWireError::ChecksumMismatch)
        );
        assert_eq!(
            decode_bootstrap(&encoded[..BOOTSTRAP_BYTES - 1]),
            Err(RobustVideoWireError::InvalidLength)
        );
    }

    #[test]
    fn payload_frame_round_trip_binds_session_and_bucket() {
        let payload = vec![0x42; 1000];
        let padding = vec![0x7d; 24];
        let encoded = encode_payload_frame(&SESSION_ID, &payload, &padding).unwrap();
        let decoded = decode_payload_frame(&encoded, &SESSION_ID).unwrap();

        assert_eq!(decoded.session_id, SESSION_ID);
        assert_eq!(decoded.payload_block, payload);
        assert_eq!(decoded.padding, padding);
        assert_eq!(encoded.len(), 1072);
        assert_eq!(
            decode_payload_frame(&encoded, &[0x6b; SESSION_ID_BYTES]),
            Err(RobustVideoWireError::SessionMismatch)
        );
    }

    #[test]
    fn payload_parser_rejects_length_checksum_and_trailing_damage() {
        let encoded = encode_payload_frame(&SESSION_ID, &[7; 32], &[9; 992]).unwrap();
        let mut damaged = encoded.clone();
        damaged[PAYLOAD_HEADER_BYTES] ^= 1;
        assert_eq!(
            decode_payload_frame(&damaged, &SESSION_ID),
            Err(RobustVideoWireError::ChecksumMismatch)
        );
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(
            decode_payload_frame(&trailing, &SESSION_ID),
            Err(RobustVideoWireError::InvalidLength)
        );
        assert_eq!(
            encode_payload_frame(&SESSION_ID, &[1; 32], &[]),
            Err(RobustVideoWireError::InvalidLength)
        );
    }

    #[test]
    fn capacity_is_symbol_driven_bucketed_and_product_bounded() {
        let one_bucket = required_candidate_symbols_for_payload(1).unwrap();
        assert_eq!(
            one_bucket,
            required_candidate_symbols_for_payload(PAYLOAD_BUCKET_BYTES).unwrap()
        );
        let facts = RobustVideoCarrierFacts {
            width: 854,
            height: 480,
            duration_micros: MINIMUM_DURATION_MICROS,
            eligible_frames: 240,
            candidate_symbols: one_bucket,
        };
        let capacity = estimate_capacity(facts).unwrap();
        assert_eq!(capacity.maximum_payload_block_bytes, PAYLOAD_BUCKET_BYTES);
        assert!(capacity.bootstrap_symbols > 0);
        assert_eq!(capacity.minimum_symbols_for_one_bucket, one_bucket);

        let maximum = required_candidate_symbols_for_payload(MAX_PAYLOAD_BLOCK_BYTES).unwrap();
        let capacity = estimate_capacity(RobustVideoCarrierFacts {
            candidate_symbols: maximum + 1_000_000,
            ..facts
        })
        .unwrap();
        assert_eq!(
            capacity.maximum_payload_block_bytes,
            MAX_PAYLOAD_BLOCK_BYTES
        );
    }

    #[test]
    fn capacity_rejects_unadmitted_video_geometry() {
        let facts = RobustVideoCarrierFacts {
            width: 854,
            height: 480,
            duration_micros: MINIMUM_DURATION_MICROS - 1,
            eligible_frames: 240,
            candidate_symbols: u64::MAX,
        };
        assert_eq!(
            estimate_capacity(facts),
            Err(RobustVideoWireError::CarrierTooShort)
        );
        assert_eq!(
            estimate_capacity(RobustVideoCarrierFacts {
                width: 639,
                height: 480,
                duration_micros: MINIMUM_DURATION_MICROS,
                ..facts
            }),
            Err(RobustVideoWireError::CarrierTooSmall)
        );
    }
}
