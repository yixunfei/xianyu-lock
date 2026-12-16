use libjpeg_turbo_rs::JpegCoefficients;

use crate::error::{NativeError, NativeResult};
use crate::jpeg_candidates::{JpegCandidateCoordinate, JpegCandidateOrder};

pub(crate) const MATRIX_MESSAGE_BITS: usize = 3;
pub(crate) const MATRIX_GROUP_COEFFICIENTS: usize = (1 << MATRIX_MESSAGE_BITS) - 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JpegMatrixEmbeddingStats {
    pub(crate) payload_bits: usize,
    pub(crate) groups: usize,
    pub(crate) visited_coefficients: usize,
    pub(crate) modified_coefficients: usize,
}

pub(crate) fn matrix_payload_capacity_bits(order: &JpegCandidateOrder) -> usize {
    (order.count() / MATRIX_GROUP_COEFFICIENTS) * MATRIX_MESSAGE_BITS
}

pub(crate) fn ensure_matrix_capacity(
    order: &JpegCandidateOrder,
    payload_bits: usize,
) -> NativeResult {
    if payload_bits > matrix_payload_capacity_bits(order) {
        return Err(NativeError::BufferTooSmall);
    }
    Ok(())
}

pub(crate) fn embed_matrix_bits(
    coefficients: &mut JpegCoefficients,
    order: &JpegCandidateOrder,
    payload: &[u8],
    payload_bits: usize,
) -> NativeResult<JpegMatrixEmbeddingStats> {
    validate_payload_length(payload, payload_bits)?;
    let groups = payload_bits.div_ceil(MATRIX_MESSAGE_BITS);
    let visited_coefficients = groups
        .checked_mul(MATRIX_GROUP_COEFFICIENTS)
        .ok_or(NativeError::InvalidLength)?;
    ensure_matrix_capacity(order, payload_bits)?;
    let mut modified_coefficients = 0;
    for group_index in 0..groups {
        let coordinates = group_coordinates(order, group_index)?;
        let syndrome = coefficient_syndrome(coefficients, &coordinates)?;
        let desired = message_group(payload, payload_bits, group_index);
        let change = syndrome ^ desired;
        if change != 0 {
            let coordinate = coordinates[usize::from(change - 1)];
            toggle_pair_stable(coefficient_mut(coefficients, coordinate)?)?;
            modified_coefficients += 1;
        }
    }
    Ok(JpegMatrixEmbeddingStats {
        payload_bits,
        groups,
        visited_coefficients,
        modified_coefficients,
    })
}

pub(crate) fn extract_matrix_bits(
    coefficients: &JpegCoefficients,
    order: &JpegCandidateOrder,
    payload_bits: usize,
) -> NativeResult<Vec<u8>> {
    let groups = payload_bits.div_ceil(MATRIX_MESSAGE_BITS);
    let _visited_coefficients = groups
        .checked_mul(MATRIX_GROUP_COEFFICIENTS)
        .ok_or(NativeError::InvalidLength)?;
    ensure_matrix_capacity(order, payload_bits)?;
    let mut output = vec![0_u8; payload_bits.div_ceil(8)];
    for group_index in 0..groups {
        let coordinates = group_coordinates(order, group_index)?;
        let syndrome = coefficient_syndrome(coefficients, &coordinates)?;
        for offset in 0..MATRIX_MESSAGE_BITS {
            let output_bit = group_index * MATRIX_MESSAGE_BITS + offset;
            if output_bit >= payload_bits {
                break;
            }
            let bit = (syndrome >> (MATRIX_MESSAGE_BITS - 1 - offset)) & 1;
            set_bit(&mut output, output_bit, bit);
        }
    }
    Ok(output)
}

fn validate_payload_length(payload: &[u8], payload_bits: usize) -> NativeResult {
    let available_bits = payload
        .len()
        .checked_mul(8)
        .ok_or(NativeError::InvalidLength)?;
    if payload_bits > available_bits {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn group_coordinates(
    order: &JpegCandidateOrder,
    group_index: usize,
) -> NativeResult<[JpegCandidateCoordinate; MATRIX_GROUP_COEFFICIENTS]> {
    let start = group_index
        .checked_mul(MATRIX_GROUP_COEFFICIENTS)
        .ok_or(NativeError::InvalidLength)?;
    let mut coordinates = [JpegCandidateCoordinate {
        block_index: 0,
        coefficient_index: 0,
    }; MATRIX_GROUP_COEFFICIENTS];
    for (offset, coordinate) in coordinates.iter_mut().enumerate() {
        *coordinate = order.at(start + offset)?;
    }
    Ok(coordinates)
}

fn coefficient_syndrome(
    coefficients: &JpegCoefficients,
    coordinates: &[JpegCandidateCoordinate; MATRIX_GROUP_COEFFICIENTS],
) -> NativeResult<u8> {
    let mut syndrome = 0_u8;
    for (index, coordinate) in coordinates.iter().copied().enumerate() {
        let coefficient = coefficient(coefficients, coordinate)?;
        validate_pair_stable(coefficient)?;
        if coefficient.unsigned_abs() & 1 == 1 {
            syndrome ^= (index + 1) as u8;
        }
    }
    Ok(syndrome)
}

fn message_group(payload: &[u8], payload_bits: usize, group_index: usize) -> u8 {
    let mut value = 0_u8;
    for offset in 0..MATRIX_MESSAGE_BITS {
        let bit_index = group_index * MATRIX_MESSAGE_BITS + offset;
        value <<= 1;
        if bit_index < payload_bits {
            value |= read_bit(payload, bit_index);
        }
    }
    value
}

fn coefficient(
    coefficients: &JpegCoefficients,
    coordinate: JpegCandidateCoordinate,
) -> NativeResult<i16> {
    coefficients
        .components
        .first()
        .and_then(|component| component.blocks.get(coordinate.block_index as usize))
        .and_then(|block| block.get(coordinate.coefficient_index as usize))
        .copied()
        .ok_or(NativeError::InvalidParameter)
}

fn coefficient_mut(
    coefficients: &mut JpegCoefficients,
    coordinate: JpegCandidateCoordinate,
) -> NativeResult<&mut i16> {
    coefficients
        .components
        .first_mut()
        .and_then(|component| component.blocks.get_mut(coordinate.block_index as usize))
        .and_then(|block| block.get_mut(coordinate.coefficient_index as usize))
        .ok_or(NativeError::InvalidParameter)
}

fn validate_pair_stable(coefficient: i16) -> NativeResult {
    if coefficient == i16::MIN || coefficient.unsigned_abs() & !1 < 2 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn toggle_pair_stable(coefficient: &mut i16) -> NativeResult {
    validate_pair_stable(*coefficient)?;
    let magnitude = coefficient.unsigned_abs();
    let new_magnitude = if magnitude & 1 == 0 {
        magnitude + 1
    } else {
        magnitude - 1
    };
    *coefficient = if coefficient.is_negative() {
        -(new_magnitude as i16)
    } else {
        new_magnitude as i16
    };
    Ok(())
}

fn read_bit(bytes: &[u8], index: usize) -> u8 {
    (bytes[index / 8] >> (7 - (index % 8))) & 1
}

fn set_bit(bytes: &mut [u8], index: usize, bit: u8) {
    bytes[index / 8] |= (bit & 1) << (7 - (index % 8));
}

#[cfg(test)]
mod tests {
    use libjpeg_turbo_rs::{
        PixelFormat, Subsampling, compress, read_coefficients, write_coefficients_optimized,
    };

    use super::*;
    use crate::jpeg_candidates::JpegCandidateOrder;

    #[test]
    fn matrix_round_trip_changes_at_most_one_coefficient_per_three_bits() {
        let mut coefficients = fixture_coefficients();
        let key = [0x5a_u8; 32];
        let order = JpegCandidateOrder::from_coefficients_with_key(&coefficients, &key)
            .expect("candidate order");
        let payload = b"matrix-coded JPEG payload";
        let payload_bits = payload.len() * 8 - 3;
        let before = coefficients.components[0].blocks.clone();

        let stats = embed_matrix_bits(&mut coefficients, &order, payload, payload_bits)
            .expect("matrix embed");
        assert_eq!(stats.groups, payload_bits.div_ceil(MATRIX_MESSAGE_BITS));
        assert!(stats.modified_coefficients <= stats.groups);
        assert_eq!(stats.visited_coefficients, stats.groups * 7);
        assert_eq!(
            count_changes(&before, &coefficients.components[0].blocks),
            stats.modified_coefficients
        );
        assert_all_changes_are_pair_stable(&before, &coefficients.components[0].blocks);

        let rebuilt = JpegCandidateOrder::from_coefficients_with_key(&coefficients, &key)
            .expect("rebuilt candidate order");
        assert_eq!(
            ordered_prefix(&rebuilt, stats.visited_coefficients),
            ordered_prefix(&order, stats.visited_coefficients)
        );
        let extracted =
            extract_matrix_bits(&coefficients, &rebuilt, payload_bits).expect("matrix extract");
        assert_bits_equal(payload, &extracted, payload_bits);
    }

    #[test]
    fn rewritten_jpeg_preserves_matrix_payload_and_decodes_coefficients() {
        let mut coefficients = fixture_coefficients();
        let key = [0x33_u8; 32];
        let order = JpegCandidateOrder::from_coefficients_with_key(&coefficients, &key)
            .expect("candidate order");
        let payload = b"coefficient writer";
        embed_matrix_bits(&mut coefficients, &order, payload, payload.len() * 8)
            .expect("matrix embed");
        let output = write_coefficients_optimized(&coefficients).expect("JPEG writer");
        let reread = read_coefficients(&output).expect("JPEG coefficient reread");
        let rebuilt = JpegCandidateOrder::from_coefficients_with_key(&reread, &key)
            .expect("rewritten candidate order");
        let extracted = extract_matrix_bits(&reread, &rebuilt, payload.len() * 8)
            .expect("rewritten extraction");
        assert_eq!(extracted, payload);
    }

    #[test]
    fn insufficient_capacity_fails_before_mutating_coefficients() {
        let mut coefficients = fixture_coefficients();
        let order = JpegCandidateOrder::from_coefficients_with_key(&coefficients, &[1_u8; 32])
            .expect("candidate order");
        let before = coefficients.components[0].blocks.clone();
        let oversized_bits = matrix_payload_capacity_bits(&order) + 1;
        let payload = vec![0xff_u8; oversized_bits.div_ceil(8)];

        assert_eq!(
            embed_matrix_bits(&mut coefficients, &order, &payload, oversized_bits),
            Err(NativeError::BufferTooSmall)
        );
        assert_eq!(coefficients.components[0].blocks, before);
    }

    #[test]
    fn zero_length_payload_is_a_no_op() {
        let mut coefficients = fixture_coefficients();
        let order = JpegCandidateOrder::from_coefficients_with_key(&coefficients, &[2_u8; 32])
            .expect("candidate order");
        let before = coefficients.components[0].blocks.clone();
        let stats = embed_matrix_bits(&mut coefficients, &order, &[], 0).expect("empty embed");
        assert_eq!(stats.modified_coefficients, 0);
        assert_eq!(
            extract_matrix_bits(&coefficients, &order, 0).expect("empty extract"),
            Vec::<u8>::new()
        );
        assert_eq!(coefficients.components[0].blocks, before);
    }

    fn fixture_coefficients() -> JpegCoefficients {
        const WIDTH: usize = 160;
        const HEIGHT: usize = 120;
        let mut pixels = Vec::with_capacity(WIDTH * HEIGHT * 3);
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let noise = ((x * 31 + y * 71 + x * y * 5) & 0xff) as u8;
                pixels.extend_from_slice(&[
                    noise,
                    noise.rotate_left(2).wrapping_add((x * 3) as u8),
                    noise.rotate_right(3).wrapping_add((y * 9) as u8),
                ]);
            }
        }
        let jpeg = compress(
            &pixels,
            WIDTH,
            HEIGHT,
            PixelFormat::Rgb,
            84,
            Subsampling::S420,
        )
        .expect("JPEG fixture");
        read_coefficients(&jpeg).expect("fixture coefficients")
    }

    fn count_changes(before: &[[i16; 64]], after: &[[i16; 64]]) -> usize {
        before
            .iter()
            .zip(after)
            .map(|(left, right)| left.iter().zip(right).filter(|(a, b)| a != b).count())
            .sum()
    }

    fn assert_all_changes_are_pair_stable(before: &[[i16; 64]], after: &[[i16; 64]]) {
        for (left, right) in before.iter().zip(after) {
            for (old, new) in left.iter().zip(right) {
                if old == new {
                    continue;
                }
                assert_eq!(old.is_negative(), new.is_negative());
                assert_eq!(old.unsigned_abs() & !1, new.unsigned_abs() & !1);
                assert!(*new != 0 && new.unsigned_abs() > 1);
            }
        }
    }

    fn ordered_prefix(order: &JpegCandidateOrder, count: usize) -> Vec<(u32, u8)> {
        (0..count)
            .map(|index| {
                let coordinate = order.at(index).expect("coordinate");
                (coordinate.block_index, coordinate.coefficient_index)
            })
            .collect()
    }

    fn assert_bits_equal(expected: &[u8], actual: &[u8], bit_count: usize) {
        for index in 0..bit_count {
            assert_eq!(
                read_bit(expected, index),
                read_bit(actual, index),
                "bit {index}"
            );
        }
    }
}
