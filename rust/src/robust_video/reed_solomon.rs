//! Bounded shortened RS(255,223) segmentation and correction adapter.

use std::panic::{AssertUnwindSafe, catch_unwind};

use reed_solomon::{Decoder, Encoder};

use crate::robust_video::soft_decision::RS_ERASURE_LLR_THRESHOLD;
use crate::robust_video_wire::{
    MAX_OUTER_RS_CODED_BYTES, MAX_PROTECTED_FRAME_BYTES, OUTER_RS_DATA_BYTES, OUTER_RS_PARITY_BYTES,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ReedSolomonError {
    InvalidLength,
    ResourceLimit,
    TooManyErasures,
    Uncorrectable,
    DependencyFailure,
    ResidualSyndrome,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ReedSolomonDecodeStats {
    pub blocks: usize,
    pub low_confidence_bytes: usize,
    pub declared_erasures: usize,
    pub reported_corrections: usize,
    pub residual_blocks_verified: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ReedSolomonDecodeResult {
    pub bytes: Vec<u8>,
    pub stats: ReedSolomonDecodeStats,
}

pub(crate) fn encoded_len(data_bytes: usize) -> Result<usize, ReedSolomonError> {
    if data_bytes == 0 || data_bytes > MAX_PROTECTED_FRAME_BYTES {
        return Err(ReedSolomonError::ResourceLimit);
    }
    let blocks = data_bytes.div_ceil(OUTER_RS_DATA_BYTES);
    data_bytes
        .checked_add(
            blocks
                .checked_mul(OUTER_RS_PARITY_BYTES)
                .ok_or(ReedSolomonError::ResourceLimit)?,
        )
        .filter(|length| *length <= MAX_OUTER_RS_CODED_BYTES)
        .ok_or(ReedSolomonError::ResourceLimit)
}

pub(crate) fn encode(input: &[u8]) -> Result<Vec<u8>, ReedSolomonError> {
    let expected_len = encoded_len(input.len())?;
    let encoder = Encoder::new(OUTER_RS_PARITY_BYTES);
    let encoded = catch_unwind(AssertUnwindSafe(|| {
        let mut output = Vec::with_capacity(expected_len);
        for block in input.chunks(OUTER_RS_DATA_BYTES) {
            output.extend_from_slice(&encoder.encode(block));
        }
        output
    }))
    .map_err(|_| ReedSolomonError::DependencyFailure)?;
    if encoded.len() != expected_len {
        return Err(ReedSolomonError::DependencyFailure);
    }
    Ok(encoded)
}

pub(crate) fn decode(
    encoded: &[u8],
    expected_data_bytes: usize,
    byte_reliability: &[u16],
) -> Result<ReedSolomonDecodeResult, ReedSolomonError> {
    if encoded.len() != encoded_len(expected_data_bytes)? || byte_reliability.len() != encoded.len()
    {
        return Err(ReedSolomonError::InvalidLength);
    }
    let encoder = Encoder::new(OUTER_RS_PARITY_BYTES);
    let decoder = Decoder::new(OUTER_RS_PARITY_BYTES);
    let mut output = Vec::with_capacity(expected_data_bytes);
    let mut stats = ReedSolomonDecodeStats::default();
    let mut data_offset = 0;
    let mut encoded_offset = 0;
    while data_offset < expected_data_bytes {
        let data_bytes = (expected_data_bytes - data_offset).min(OUTER_RS_DATA_BYTES);
        let coded_bytes = data_bytes + OUTER_RS_PARITY_BYTES;
        let block = &encoded[encoded_offset..encoded_offset + coded_bytes];
        let reliability = &byte_reliability[encoded_offset..encoded_offset + coded_bytes];
        decode_block(
            block,
            reliability,
            &encoder,
            &decoder,
            &mut output,
            &mut stats,
        )?;
        data_offset += data_bytes;
        encoded_offset += coded_bytes;
    }
    if output.len() != expected_data_bytes {
        return Err(ReedSolomonError::DependencyFailure);
    }
    Ok(ReedSolomonDecodeResult {
        bytes: output,
        stats,
    })
}

fn decode_block(
    block: &[u8],
    reliability: &[u16],
    encoder: &Encoder,
    decoder: &Decoder,
    output: &mut Vec<u8>,
    stats: &mut ReedSolomonDecodeStats,
) -> Result<(), ReedSolomonError> {
    let erasures: Vec<u8> = reliability
        .iter()
        .enumerate()
        .filter(|(_, confidence)| **confidence < RS_ERASURE_LLR_THRESHOLD)
        .map(|(index, _)| u8::try_from(index).map_err(|_| ReedSolomonError::ResourceLimit))
        .collect::<Result<_, _>>()?;
    if erasures.len() > OUTER_RS_PARITY_BYTES {
        return Err(ReedSolomonError::TooManyErasures);
    }
    let corrected = catch_unwind(AssertUnwindSafe(|| {
        decoder.correct_err_count(block, Some(&erasures))
    }))
    .map_err(|_| ReedSolomonError::DependencyFailure)?
    .map_err(|_| ReedSolomonError::Uncorrectable)?;
    let (corrected, reported_corrections) = corrected;
    let canonical = catch_unwind(AssertUnwindSafe(|| encoder.encode(corrected.data())))
        .map_err(|_| ReedSolomonError::DependencyFailure)?;
    if canonical[..] != corrected[..] {
        return Err(ReedSolomonError::ResidualSyndrome);
    }
    output.extend_from_slice(corrected.data());
    stats.blocks += 1;
    stats.low_confidence_bytes += erasures.len();
    stats.declared_erasures += erasures.len();
    stats.reported_corrections += reported_corrections;
    stats.residual_blocks_verified += 1;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reliable(length: usize) -> Vec<u16> {
        vec![4096; length]
    }

    #[test]
    fn full_and_shortened_blocks_round_trip_with_fixed_parity_geometry() {
        let input: Vec<u8> = (0..=255).cycle().take(500).collect();
        let encoded = encode(&input).unwrap();
        assert_eq!(encoded.len(), 500 + 3 * OUTER_RS_PARITY_BYTES);
        assert_eq!(
            &encoded[OUTER_RS_DATA_BYTES..OUTER_RS_DATA_BYTES + 32],
            &[
                65, 132, 17, 131, 177, 31, 219, 83, 116, 33, 147, 150, 150, 205, 167, 14, 29, 181,
                200, 102, 132, 175, 34, 37, 100, 184, 156, 198, 6, 159, 23, 46,
            ]
        );
        let decoded = decode(&encoded, input.len(), &reliable(encoded.len())).unwrap();
        assert_eq!(decoded.bytes, input);
        assert_eq!(decoded.stats.blocks, 3);
        assert_eq!(decoded.stats.residual_blocks_verified, 3);
    }

    #[test]
    fn decoder_corrects_unknown_errors_and_known_erasures_at_the_rs_bound() {
        let input: Vec<u8> = (0..OUTER_RS_DATA_BYTES).map(|value| value as u8).collect();
        let encoded = encode(&input).unwrap();

        let mut unknown_damage = encoded.clone();
        for byte in unknown_damage.iter_mut().take(16) {
            *byte ^= 0x5a;
        }
        let corrected = decode(
            &unknown_damage,
            input.len(),
            &reliable(unknown_damage.len()),
        )
        .unwrap();
        assert_eq!(corrected.bytes, input);
        assert_eq!(corrected.stats.reported_corrections, 16);

        let mut erased = encoded;
        let mut confidence = reliable(erased.len());
        for index in 0..32 {
            erased[index] ^= 0xa5;
            confidence[index] = 0;
        }
        let corrected = decode(&erased, input.len(), &confidence).unwrap();
        assert_eq!(corrected.bytes, input);
        assert_eq!(corrected.stats.declared_erasures, 32);
    }

    #[test]
    fn too_many_erasures_and_errors_fail_closed() {
        let input = vec![0x42; OUTER_RS_DATA_BYTES];
        let mut encoded = encode(&input).unwrap();
        let mut confidence = reliable(encoded.len());
        confidence[..33].fill(0);
        assert_eq!(
            decode(&encoded, input.len(), &confidence),
            Err(ReedSolomonError::TooManyErasures)
        );

        for byte in encoded.iter_mut().take(17) {
            *byte ^= 0x3c;
        }
        assert_eq!(
            decode(&encoded, input.len(), &reliable(encoded.len())),
            Err(ReedSolomonError::Uncorrectable)
        );
    }

    #[test]
    fn mixed_errors_and_erasures_follow_the_two_e_plus_s_bound() {
        let input: Vec<u8> = (0..OUTER_RS_DATA_BYTES)
            .map(|value| (value as u8).wrapping_mul(17))
            .collect();
        let encoded = encode(&input).unwrap();
        let mut within_bound = encoded.clone();
        let mut confidence = reliable(encoded.len());
        for index in 0..16 {
            within_bound[index] ^= 0x6d;
            confidence[index] = 0;
        }
        for byte in within_bound.iter_mut().skip(32).take(8) {
            *byte ^= 0xb7;
        }
        assert_eq!(
            decode(&within_bound, input.len(), &confidence)
                .unwrap()
                .bytes,
            input
        );

        let mut beyond_bound = within_bound;
        beyond_bound[48] ^= 0xb7;
        assert_eq!(
            decode(&beyond_bound, input.len(), &confidence),
            Err(ReedSolomonError::Uncorrectable)
        );
    }

    #[test]
    fn rs_adapter_rejects_wrong_lengths_before_the_dependency() {
        assert_eq!(encode(&[]), Err(ReedSolomonError::ResourceLimit));
        assert_eq!(
            decode(&[0; 64], 32, &[4096; 63]),
            Err(ReedSolomonError::InvalidLength)
        );
    }
}
