//! Deterministic luma mid-band differential QIM for robust-video profile 1.
//!
//! This module maps one admitted 16x16 luma cell to one soft coded-bit
//! decision. It does not schedule symbols across frames, parse video
//! containers, perform ECC, or authenticate recovered payloads.

use super::luma_candidates::{
    LumaCandidate, LumaCandidateError, LumaCandidateScan, LumaFrameDisposition,
    validate_luma_buffer,
};

const CELL_EDGE: usize = 16;
const CELL_PIXELS: usize = CELL_EDGE * CELL_EDGE;
const BLOCK_EDGE: usize = 8;
const BLOCKS_PER_CELL: usize = 4;
const PROJECTION_SCALE: i64 = 16_384;
const DIFFERENTIAL_ENERGY: i64 = 533_446_816;
const MAX_EMBED_PASSES: usize = 4;
const MIN_EMBED_LLR: i16 = 3_072;
const MAX_LLR: i32 = 4_096;

// Rounded 64*cos((2*n+1)*k*pi/16) for k=1 and k=2. Runtime floating point is
// deliberately avoided so every supported native target shares exact KATs.
const DCT_K1: [i32; BLOCK_EDGE] = [63, 53, 36, 12, -12, -36, -53, -63];
const DCT_K2: [i32; BLOCK_EDGE] = [59, 24, -24, -59, -59, -24, 24, 59];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LumaQimError {
    InvalidInput,
    GeometryMismatch,
    CandidateOutOfRange,
    DistortionBudget,
    SignalUnstable,
    ResourceLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LumaQimStrength {
    Low,
    Medium,
    High,
}

impl LumaQimStrength {
    pub const fn quantization_step(self) -> i32 {
        match self {
            Self::Low => 80,
            Self::Medium => 128,
            Self::High => 192,
        }
    }

    const fn max_pixel_delta(self) -> u8 {
        match self {
            Self::Low => 28,
            Self::Medium => 36,
            Self::High => 48,
        }
    }

    const fn max_squared_error(self) -> u32 {
        match self {
            Self::Low => 30_720,
            Self::Medium => 49_152,
            Self::High => 98_304,
        }
    }
}

#[derive(Debug)]
pub struct LumaPlaneMut<'a> {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub samples: &'a mut [u8],
}

impl<'a> LumaPlaneMut<'a> {
    pub fn new(width: u32, height: u32, stride: usize, samples: &'a mut [u8]) -> Self {
        Self {
            width,
            height,
            stride,
            samples,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaQimSoftDecision {
    pub llr: i16,
    pub block_llrs: [i16; BLOCKS_PER_CELL],
    pub differentials: [i32; BLOCKS_PER_CELL],
    pub strength: LumaQimStrength,
    pub quantization_step: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaQimDistortion {
    pub changed_pixels: u16,
    pub maximum_absolute_delta: u8,
    pub absolute_error_sum: u32,
    pub squared_error_sum: u32,
    pub signed_error_sum: i32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LumaQimEmbedStats {
    pub bit: u8,
    pub strength: LumaQimStrength,
    pub quantization_step: u8,
    pub before_differentials: [i32; BLOCKS_PER_CELL],
    pub after_differentials: [i32; BLOCKS_PER_CELL],
    pub resulting_llr: i16,
    pub distortion: LumaQimDistortion,
}

pub fn embed_luma_symbol(
    plane: LumaPlaneMut<'_>,
    scan: &LumaCandidateScan,
    candidate_index: usize,
    bit: u8,
) -> Result<LumaQimEmbedStats, LumaQimError> {
    if bit > 1 {
        return Err(LumaQimError::InvalidInput);
    }
    validate_plane(&plane)?;
    let candidate = validated_candidate(scan, plane.width, plane.height, candidate_index)?;
    let strength = strength_for(candidate);
    let mut original = [0_u8; CELL_PIXELS];
    copy_cell_from_plane(&plane, candidate, &mut original)?;
    let mut working = original;
    let before_differentials = cell_differentials(&working);

    for block_index in 0..BLOCKS_PER_CELL {
        embed_block(&mut working, block_index, bit, strength, &original)?;
    }

    let decision = extract_cell(&working, strength)?;
    if !decision_matches(decision.llr, bit) || decision.llr.unsigned_abs() < MIN_EMBED_LLR as u16 {
        return Err(LumaQimError::SignalUnstable);
    }
    let distortion = distortion(&original, &working)?;
    validate_distortion(distortion, strength)?;
    copy_cell_to_plane(plane, candidate, &working)?;
    Ok(LumaQimEmbedStats {
        bit,
        strength,
        quantization_step: strength.quantization_step() as u8,
        before_differentials,
        after_differentials: decision.differentials,
        resulting_llr: decision.llr,
        distortion,
    })
}

pub fn extract_luma_symbol(
    plane: &[u8],
    width: u32,
    height: u32,
    stride: usize,
    scan: &LumaCandidateScan,
    candidate_index: usize,
) -> Result<LumaQimSoftDecision, LumaQimError> {
    validate_luma_buffer(width, height, stride, plane.len()).map_err(map_candidate_error)?;
    let candidate = validated_candidate(scan, width, height, candidate_index)?;
    let mut cell = [0_u8; CELL_PIXELS];
    copy_cell(plane, stride, candidate, &mut cell)?;
    extract_cell(&cell, strength_for(candidate))
}

fn validate_plane(plane: &LumaPlaneMut<'_>) -> Result<(), LumaQimError> {
    validate_luma_buffer(plane.width, plane.height, plane.stride, plane.samples.len())
        .map_err(map_candidate_error)
}

fn validated_candidate(
    scan: &LumaCandidateScan,
    width: u32,
    height: u32,
    candidate_index: usize,
) -> Result<&LumaCandidate, LumaQimError> {
    if scan.width != width || scan.height != height {
        return Err(LumaQimError::GeometryMismatch);
    }
    if scan.disposition != LumaFrameDisposition::Scanned {
        return Err(LumaQimError::CandidateOutOfRange);
    }
    scan.candidates()
        .get(candidate_index)
        .ok_or(LumaQimError::CandidateOutOfRange)
}

fn strength_for(candidate: &LumaCandidate) -> LumaQimStrength {
    if (96..=159).contains(&candidate.mean_luma) {
        LumaQimStrength::High
    } else if (56..=199).contains(&candidate.mean_luma) {
        LumaQimStrength::Medium
    } else {
        LumaQimStrength::Low
    }
}

fn copy_cell_from_plane(
    plane: &LumaPlaneMut<'_>,
    candidate: &LumaCandidate,
    output: &mut [u8; CELL_PIXELS],
) -> Result<(), LumaQimError> {
    copy_cell(plane.samples, plane.stride, candidate, output)
}

fn copy_cell(
    plane: &[u8],
    stride: usize,
    candidate: &LumaCandidate,
    output: &mut [u8; CELL_PIXELS],
) -> Result<(), LumaQimError> {
    let origin_x = usize::try_from(candidate.x).map_err(|_| LumaQimError::ResourceLimit)?;
    let origin_y = usize::try_from(candidate.y).map_err(|_| LumaQimError::ResourceLimit)?;
    for local_y in 0..CELL_EDGE {
        let source_start = (origin_y + local_y)
            .checked_mul(stride)
            .and_then(|value| value.checked_add(origin_x))
            .ok_or(LumaQimError::ResourceLimit)?;
        let source = plane
            .get(source_start..source_start + CELL_EDGE)
            .ok_or(LumaQimError::CandidateOutOfRange)?;
        output[local_y * CELL_EDGE..(local_y + 1) * CELL_EDGE].copy_from_slice(source);
    }
    Ok(())
}

fn copy_cell_to_plane(
    plane: LumaPlaneMut<'_>,
    candidate: &LumaCandidate,
    input: &[u8; CELL_PIXELS],
) -> Result<(), LumaQimError> {
    let origin_x = usize::try_from(candidate.x).map_err(|_| LumaQimError::ResourceLimit)?;
    let origin_y = usize::try_from(candidate.y).map_err(|_| LumaQimError::ResourceLimit)?;
    for local_y in 0..CELL_EDGE {
        let target_start = (origin_y + local_y)
            .checked_mul(plane.stride)
            .and_then(|value| value.checked_add(origin_x))
            .ok_or(LumaQimError::ResourceLimit)?;
        let target = plane
            .samples
            .get_mut(target_start..target_start + CELL_EDGE)
            .ok_or(LumaQimError::CandidateOutOfRange)?;
        target.copy_from_slice(&input[local_y * CELL_EDGE..(local_y + 1) * CELL_EDGE]);
    }
    Ok(())
}

fn embed_block(
    cell: &mut [u8; CELL_PIXELS],
    block_index: usize,
    bit: u8,
    strength: LumaQimStrength,
    original: &[u8; CELL_PIXELS],
) -> Result<(), LumaQimError> {
    let step = strength.quantization_step();
    let target = nearest_lattice_center(block_differential(cell, block_index), bit, step);
    for _ in 0..MAX_EMBED_PASSES {
        let current = block_differential(cell, block_index);
        if current == target {
            break;
        }
        apply_projection_delta(cell, block_index, target - current, strength, original)?;
    }
    let llr = differential_llr(block_differential(cell, block_index), step)?;
    if !decision_matches(llr, bit) || llr.unsigned_abs() < MIN_EMBED_LLR as u16 {
        return Err(LumaQimError::SignalUnstable);
    }
    Ok(())
}

fn apply_projection_delta(
    cell: &mut [u8; CELL_PIXELS],
    block_index: usize,
    desired_delta: i32,
    strength: LumaQimStrength,
    original: &[u8; CELL_PIXELS],
) -> Result<(), LumaQimError> {
    let (origin_x, origin_y) = block_origin(block_index)?;
    for local_y in 0..BLOCK_EDGE {
        for local_x in 0..BLOCK_EDGE {
            let cell_index = (origin_y + local_y) * CELL_EDGE + origin_x + local_x;
            let numerator = i64::from(desired_delta)
                * PROJECTION_SCALE
                * i64::from(differential_basis(local_x, local_y));
            let delta = round_div(numerator, DIFFERENTIAL_ENERGY);
            let proposed = i64::from(cell[cell_index]) + delta;
            let bounded = proposed.clamp(0, 255) as u8;
            if bounded.abs_diff(original[cell_index]) > strength.max_pixel_delta() {
                return Err(LumaQimError::DistortionBudget);
            }
            cell[cell_index] = bounded;
        }
    }
    Ok(())
}

fn extract_cell(
    cell: &[u8; CELL_PIXELS],
    strength: LumaQimStrength,
) -> Result<LumaQimSoftDecision, LumaQimError> {
    let differentials = cell_differentials(cell);
    let mut block_llrs = [0_i16; BLOCKS_PER_CELL];
    let mut sum = 0_i32;
    for block_index in 0..BLOCKS_PER_CELL {
        let llr = differential_llr(differentials[block_index], strength.quantization_step())?;
        block_llrs[block_index] = llr;
        sum += i32::from(llr);
    }
    let llr =
        i16::try_from(sum / BLOCKS_PER_CELL as i32).map_err(|_| LumaQimError::ResourceLimit)?;
    Ok(LumaQimSoftDecision {
        llr,
        block_llrs,
        differentials,
        strength,
        quantization_step: strength.quantization_step() as u8,
    })
}

fn cell_differentials(cell: &[u8; CELL_PIXELS]) -> [i32; BLOCKS_PER_CELL] {
    let mut values = [0_i32; BLOCKS_PER_CELL];
    for (block_index, value) in values.iter_mut().enumerate() {
        *value = block_differential(cell, block_index);
    }
    values
}

fn block_differential(cell: &[u8; CELL_PIXELS], block_index: usize) -> i32 {
    let (origin_x, origin_y) = block_origin(block_index).expect("fixed block index");
    let mut projection = 0_i64;
    for local_y in 0..BLOCK_EDGE {
        for local_x in 0..BLOCK_EDGE {
            let sample = cell[(origin_y + local_y) * CELL_EDGE + origin_x + local_x];
            projection += i64::from(sample) * i64::from(differential_basis(local_x, local_y));
        }
    }
    round_div(projection, PROJECTION_SCALE) as i32
}

fn differential_basis(x: usize, y: usize) -> i32 {
    DCT_K1[x] * DCT_K2[y] - DCT_K2[x] * DCT_K1[y]
}

fn block_origin(block_index: usize) -> Result<(usize, usize), LumaQimError> {
    match block_index {
        0 => Ok((0, 0)),
        1 => Ok((BLOCK_EDGE, 0)),
        2 => Ok((0, BLOCK_EDGE)),
        3 => Ok((BLOCK_EDGE, BLOCK_EDGE)),
        _ => Err(LumaQimError::InvalidInput),
    }
}

fn nearest_lattice_center(value: i32, bit: u8, step: i32) -> i32 {
    let period = 2 * step;
    let offset = i32::from(bit) * step;
    let lower = (value - offset).div_euclid(period) * period + offset;
    let upper = lower + period;
    if value - lower <= upper - value {
        lower
    } else {
        upper
    }
}

fn differential_llr(value: i32, step: i32) -> Result<i16, LumaQimError> {
    if step <= 0 {
        return Err(LumaQimError::InvalidInput);
    }
    let zero = nearest_lattice_center(value, 0, step);
    let one = nearest_lattice_center(value, 1, step);
    let zero_distance = value.abs_diff(zero) as i32;
    let one_distance = value.abs_diff(one) as i32;
    let score = zero_distance - one_distance;
    let scaled = (score * MAX_LLR / step).clamp(-MAX_LLR, MAX_LLR);
    i16::try_from(scaled).map_err(|_| LumaQimError::ResourceLimit)
}

fn decision_matches(llr: i16, bit: u8) -> bool {
    if bit == 1 { llr > 0 } else { llr < 0 }
}

fn distortion(
    original: &[u8; CELL_PIXELS],
    modified: &[u8; CELL_PIXELS],
) -> Result<LumaQimDistortion, LumaQimError> {
    let mut changed_pixels = 0_u16;
    let mut maximum_absolute_delta = 0_u8;
    let mut absolute_error_sum = 0_u32;
    let mut squared_error_sum = 0_u32;
    let mut signed_error_sum = 0_i32;
    for index in 0..CELL_PIXELS {
        let signed = i32::from(modified[index]) - i32::from(original[index]);
        let absolute = signed.unsigned_abs();
        changed_pixels += u16::from(absolute != 0);
        maximum_absolute_delta = maximum_absolute_delta.max(absolute as u8);
        absolute_error_sum = absolute_error_sum
            .checked_add(absolute)
            .ok_or(LumaQimError::ResourceLimit)?;
        squared_error_sum = squared_error_sum
            .checked_add(absolute * absolute)
            .ok_or(LumaQimError::ResourceLimit)?;
        signed_error_sum += signed;
    }
    Ok(LumaQimDistortion {
        changed_pixels,
        maximum_absolute_delta,
        absolute_error_sum,
        squared_error_sum,
        signed_error_sum,
    })
}

fn validate_distortion(
    distortion: LumaQimDistortion,
    strength: LumaQimStrength,
) -> Result<(), LumaQimError> {
    if distortion.maximum_absolute_delta > strength.max_pixel_delta()
        || distortion.squared_error_sum > strength.max_squared_error()
        || distortion.signed_error_sum != 0
    {
        return Err(LumaQimError::DistortionBudget);
    }
    Ok(())
}

fn round_div(value: i64, divisor: i64) -> i64 {
    debug_assert!(divisor > 0);
    if value >= 0 {
        (value + divisor / 2) / divisor
    } else {
        -((-value + divisor / 2) / divisor)
    }
}

fn map_candidate_error(error: LumaCandidateError) -> LumaQimError {
    match error {
        LumaCandidateError::InvalidDimensions
        | LumaCandidateError::InvalidStride
        | LumaCandidateError::InvalidLength => LumaQimError::InvalidInput,
        LumaCandidateError::GeometryMismatch => LumaQimError::GeometryMismatch,
        LumaCandidateError::ResourceLimit | LumaCandidateError::CounterOverflow => {
            LumaQimError::ResourceLimit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video::luma_candidates::{LumaPlane, scan_luma_candidates};

    const WIDTH: u32 = 80;
    const HEIGHT: u32 = 64;
    const STRIDE: usize = 88;

    fn checker_frame(center: u8, amplitude: u8) -> Vec<u8> {
        let mut frame = vec![0xA5; STRIDE * HEIGHT as usize];
        for y in 0..HEIGHT as usize {
            for x in 0..WIDTH as usize {
                frame[y * STRIDE + x] = if (x + y) % 2 == 0 {
                    center - amplitude
                } else {
                    center + amplitude
                };
            }
        }
        frame
    }

    fn scan<'a>(current: &'a [u8], previous: &'a [u8]) -> LumaCandidateScan {
        scan_luma_candidates(
            LumaPlane::new(WIDTH, HEIGHT, STRIDE, current),
            Some(LumaPlane::new(WIDTH, HEIGHT, STRIDE, previous)),
        )
        .unwrap()
    }

    fn embed(
        frame: &mut [u8],
        scan: &LumaCandidateScan,
        candidate_index: usize,
        bit: u8,
    ) -> Result<LumaQimEmbedStats, LumaQimError> {
        embed_luma_symbol(
            LumaPlaneMut::new(WIDTH, HEIGHT, STRIDE, frame),
            scan,
            candidate_index,
            bit,
        )
    }

    fn decision(frame: &[u8], scan: &LumaCandidateScan, index: usize) -> LumaQimSoftDecision {
        extract_luma_symbol(frame, WIDTH, HEIGHT, STRIDE, scan, index).unwrap()
    }

    fn decision_for_signal(
        frame: &[u8],
        scan: &LumaCandidateScan,
        signal_index: usize,
    ) -> LumaQimSoftDecision {
        let candidate_index = scan
            .candidate_index_for_signal_index(signal_index)
            .expect("signal cell must remain admitted");
        decision(frame, scan, candidate_index)
    }

    #[test]
    fn integer_basis_and_lattice_math_have_stable_known_answers() {
        assert_eq!(differential_basis(7, 0), -7_434);
        assert_eq!(differential_basis(0, 7), 7_434);
        assert_eq!(nearest_lattice_center(23, 0, 32), 0);
        assert_eq!(nearest_lattice_center(23, 1, 32), 32);
        assert_eq!(nearest_lattice_center(-16, 0, 32), 0);
        assert_eq!(nearest_lattice_center(-16, 1, 32), -32);
        assert_eq!(differential_llr(0, 32), Ok(-4_096));
        assert_eq!(differential_llr(32, 32), Ok(4_096));
        assert_eq!(differential_llr(16, 32), Ok(0));
    }

    #[test]
    fn zero_and_one_round_trip_with_soft_polarity() {
        let previous = checker_frame(128, 32);
        let mut frame = previous.clone();
        let source_scan = scan(&frame, &previous);
        let signal_index = source_scan.signal_index_for_candidate(0).unwrap();
        let one = embed(&mut frame, &source_scan, 0, 1).unwrap();
        assert_eq!(one.strength, LumaQimStrength::High);
        assert!(one.resulting_llr >= MIN_EMBED_LLR);

        let embedded_scan = scan(&frame, &previous);
        let embedded_candidate = embedded_scan
            .candidate_index_for_signal_index(signal_index)
            .unwrap();
        assert!(decision(&frame, &embedded_scan, embedded_candidate).llr > 0);
        let zero = embed(&mut frame, &embedded_scan, embedded_candidate, 0).unwrap();
        assert!(zero.resulting_llr <= -MIN_EMBED_LLR);
        let final_scan = scan(&frame, &previous);
        assert!(decision_for_signal(&frame, &final_scan, signal_index).llr < 0);
    }

    #[test]
    fn texture_facts_select_three_bounded_strengths() {
        for (center, expected) in [
            (48, LumaQimStrength::Low),
            (64, LumaQimStrength::Medium),
            (128, LumaQimStrength::High),
        ] {
            let previous = checker_frame(center, 16);
            let mut frame = previous.clone();
            let source_scan = scan(&frame, &previous);
            let signal_index = source_scan.signal_index_for_candidate(0).unwrap();
            assert_eq!(
                embed(&mut frame, &source_scan, 0, 1).unwrap().strength,
                expected
            );
            let rescanned = scan(&frame, &previous);
            let rescanned_candidate = rescanned
                .candidate_index_for_signal_index(signal_index)
                .unwrap();
            assert_eq!(
                strength_for(&rescanned.candidates()[rescanned_candidate]),
                expected
            );
            let rescanned_decision = decision(&frame, &rescanned, rescanned_candidate);
            assert!(
                rescanned_decision.llr > 0,
                "center={center}, decision={rescanned_decision:?}"
            );
        }
    }

    #[test]
    fn repeated_same_bit_is_stable_and_opposite_bit_overwrites() {
        let previous = checker_frame(128, 32);
        let mut frame = previous.clone();
        let source_scan = scan(&frame, &previous);
        let signal_index = source_scan.signal_index_for_candidate(2).unwrap();
        embed(&mut frame, &source_scan, 2, 1).unwrap();
        let after_first = frame.clone();
        let second_scan = scan(&frame, &previous);
        let second_candidate = second_scan
            .candidate_index_for_signal_index(signal_index)
            .unwrap();
        let second = embed(&mut frame, &second_scan, second_candidate, 1).unwrap();
        assert_eq!(frame, after_first);
        assert_eq!(second.distortion.changed_pixels, 0);

        let third_scan = scan(&frame, &previous);
        let third_candidate = third_scan
            .candidate_index_for_signal_index(signal_index)
            .unwrap();
        embed(&mut frame, &third_scan, third_candidate, 0).unwrap();
        let reveal_scan = scan(&frame, &previous);
        assert!(decision_for_signal(&frame, &reveal_scan, signal_index).llr < 0);
    }

    #[test]
    fn mutation_is_confined_to_visible_target_cell_and_not_padding() {
        let previous = checker_frame(128, 64);
        let mut frame = previous.clone();
        let source_scan = scan(&frame, &previous);
        let candidate = source_scan.candidates()[1];
        embed(&mut frame, &source_scan, 1, 1).unwrap();
        for y in 0..HEIGHT as usize {
            for x in 0..STRIDE {
                let inside = x >= candidate.x as usize
                    && x < candidate.x as usize + CELL_EDGE
                    && y >= candidate.y as usize
                    && y < candidate.y as usize + CELL_EDGE;
                if !inside {
                    assert_eq!(frame[y * STRIDE + x], previous[y * STRIDE + x]);
                }
            }
        }
    }

    #[test]
    fn embed_reports_and_enforces_exact_distortion_budget() {
        let previous = checker_frame(128, 64);
        let mut frame = previous.clone();
        let source_scan = scan(&frame, &previous);
        let stats = embed(&mut frame, &source_scan, 0, 1).unwrap();
        let candidate = source_scan.candidates()[0];
        let row = candidate.y as usize * STRIDE + candidate.x as usize;
        assert_eq!(
            stats,
            LumaQimEmbedStats {
                bit: 1,
                strength: LumaQimStrength::High,
                quantization_step: 192,
                before_differentials: [0; 4],
                after_differentials: [-192; 4],
                resulting_llr: 4_096,
                distortion: LumaQimDistortion {
                    changed_pixels: 224,
                    maximum_absolute_delta: 44,
                    absolute_error_sum: 3_544,
                    squared_error_sum: 74_040,
                    signed_error_sum: 0,
                },
            }
        );
        assert_eq!(
            &frame[row..row + CELL_EDGE],
            &[
                64, 182, 43, 166, 46, 196, 91, 236, 64, 182, 43, 166, 46, 196, 91, 236
            ]
        );
        assert_eq!(
            stats.after_differentials,
            decision(&frame, &scan(&frame, &previous), 0).differentials
        );
    }

    #[test]
    fn malformed_input_and_candidate_mismatch_fail_without_mutation() {
        let previous = checker_frame(128, 64);
        let source_scan = scan(&previous, &previous);
        let mut short = previous[..previous.len() - 1].to_vec();
        let before = short.clone();
        assert_eq!(
            embed(&mut short, &source_scan, 0, 1),
            Err(LumaQimError::InvalidInput)
        );
        assert_eq!(short, before);

        let mut frame = previous.clone();
        let before = frame.clone();
        assert_eq!(
            embed(&mut frame, &source_scan, 99, 1),
            Err(LumaQimError::CandidateOutOfRange)
        );
        assert_eq!(
            embed(&mut frame, &source_scan, 0, 2),
            Err(LumaQimError::InvalidInput)
        );
        assert_eq!(frame, before);
    }

    #[test]
    fn scan_geometry_mismatch_fails_without_mutation() {
        let previous = checker_frame(128, 64);
        let source_scan = scan(&previous, &previous);
        let mut wider = vec![128; 82 * HEIGHT as usize];
        let before = wider.clone();
        assert_eq!(
            embed_luma_symbol(
                LumaPlaneMut::new(82, HEIGHT, 82, &mut wider),
                &source_scan,
                0,
                1,
            ),
            Err(LumaQimError::GeometryMismatch)
        );
        assert_eq!(wider, before);
    }

    #[test]
    fn clipped_candidate_failure_is_transactional() {
        let previous = checker_frame(128, 64);
        let source_scan = scan(&previous, &previous);
        let candidate = source_scan.candidates()[0];
        let mut frame = previous.clone();
        for y in candidate.y as usize..candidate.y as usize + CELL_EDGE {
            for x in candidate.x as usize..candidate.x as usize + CELL_EDGE {
                frame[y * STRIDE + x] = if (x + y) % 2 == 0 { 0 } else { 255 };
            }
        }
        let before = frame.clone();
        let result = embed(&mut frame, &source_scan, 0, 1);
        assert!(matches!(
            result,
            Err(LumaQimError::DistortionBudget | LumaQimError::SignalUnstable)
        ));
        assert_eq!(frame, before);
    }

    #[test]
    fn maximum_admitted_geometry_embeds_without_heap_sized_cell_work() {
        let width = 4_096_u32;
        let height = 2_160_u32;
        let stride = width as usize;
        let mut frame = vec![0_u8; stride * height as usize];
        for y in 0..height as usize {
            for x in 0..stride {
                frame[y * stride + x] = if (x + y) % 2 == 0 { 64 } else { 192 };
            }
        }
        let previous = frame.clone();
        let source_scan = scan_luma_candidates(
            LumaPlane::new(width, height, stride, &frame),
            Some(LumaPlane::new(width, height, stride, &previous)),
        )
        .unwrap();
        let last = source_scan.candidates().len() - 1;
        let stats = embed_luma_symbol(
            LumaPlaneMut::new(width, height, stride, &mut frame),
            &source_scan,
            last,
            1,
        )
        .unwrap();
        assert!(stats.resulting_llr > 0);
    }
}
