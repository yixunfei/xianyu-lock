//! Canonical temporal-slot scheduling for robust-video profile 1.
//!
//! Five public bootstrap lanes and two locator-keyed payload lanes are striped
//! across a 24 Hz timeline. Stable slot offsets turn missing frames into soft
//! erasures instead of shifting every subsequent coded symbol.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};

use crate::robust_video_wire::{BOOTSTRAP_REPETITIONS, PAYLOAD_REPETITIONS};

pub const TEMPORAL_SLOT_MICROS: u64 = 41_667;
pub const BOOTSTRAP_SYMBOLS_PER_SLOT: usize = 64;
pub const PAYLOAD_SYMBOLS_PER_SLOT: usize = 192;
pub const MAX_TEMPORAL_FRAMES: usize = 1_000_000;
pub const MAX_CANDIDATES_PER_FRAME: u32 = 33_782;
const CANDIDATE_DOMAIN: &[u8] = b"cipher-vault/steganography/robust-video/candidate-schedule/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemporalScheduleError {
    InvalidInput,
    ResourceLimit,
    InsufficientCandidates,
    InsufficientDuration,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalFrameLayout {
    pub source_frame_index: u32,
    pub pts_micros: u64,
    pub candidate_symbols: u32,
}

impl TemporalFrameLayout {
    pub const fn new(source_frame_index: u32, pts_micros: u64, candidate_symbols: u32) -> Self {
        Self {
            source_frame_index,
            pts_micros,
            candidate_symbols,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CandidatePermutation {
    candidate_count: u32,
    bootstrap_reserved: u16,
    public_start: u32,
    public_step: u32,
    payload_start: u32,
    payload_step: u32,
}

impl CandidatePermutation {
    pub fn bootstrap_candidate(&self, offset: usize) -> Option<u32> {
        if offset >= usize::from(self.bootstrap_reserved) {
            return None;
        }
        affine_at(
            self.public_start,
            self.public_step,
            self.candidate_count,
            u32::try_from(offset).ok()?,
        )
    }

    pub fn payload_candidate(&self, offset: usize) -> Option<u32> {
        let payload_domain = self
            .candidate_count
            .checked_sub(u32::from(self.bootstrap_reserved))?;
        if payload_domain == 0 || offset >= payload_domain as usize {
            return None;
        }
        let compact = affine_at(
            self.payload_start,
            self.payload_step,
            payload_domain,
            u32::try_from(offset).ok()?,
        )?;
        affine_at(
            self.public_start,
            self.public_step,
            self.candidate_count,
            compact.checked_add(u32::from(self.bootstrap_reserved))?,
        )
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemporalFramePlacement {
    pub source_frame_index: u32,
    pub pts_micros: u64,
    pub slot_index: u32,
    pub bootstrap_lane: u8,
    pub bootstrap_symbol_start: usize,
    pub bootstrap_symbol_count: u16,
    pub payload_lane: u8,
    pub payload_symbol_start: usize,
    pub payload_symbol_count: u16,
    pub candidates: CandidatePermutation,
}

#[derive(Debug, Eq, PartialEq)]
pub struct TemporalEmbedPlan {
    pub placements: Vec<TemporalFramePlacement>,
    pub input_frames: usize,
    pub duplicate_slot_frames: usize,
    pub bootstrap_symbols_per_lane: usize,
    pub payload_symbols_per_lane: usize,
}

pub fn plan_temporal_embedding(
    frames: &[TemporalFrameLayout],
    timeline_origin_micros: u64,
    bootstrap_symbols_per_lane: usize,
    payload_symbols_per_lane: usize,
    locator_key: &[u8; 32],
) -> Result<TemporalEmbedPlan, TemporalScheduleError> {
    validate_expected_symbols(bootstrap_symbols_per_lane, payload_symbols_per_lane)?;
    let canonical = canonical_frames(frames, timeline_origin_micros, 0)?;
    let duplicate_slot_frames = frames.len() - canonical.len();
    let mut placements = Vec::with_capacity(canonical.len());
    let mut bootstrap_coverage = [0_usize; BOOTSTRAP_REPETITIONS as usize];
    let mut payload_coverage = [0_usize; PAYLOAD_REPETITIONS as usize];
    for frame in canonical {
        let placement = placement_for_frame(
            frame,
            bootstrap_symbols_per_lane,
            payload_symbols_per_lane,
            locator_key,
        )?;
        if placement.bootstrap_symbol_count == 0 && placement.payload_symbol_count == 0 {
            continue;
        }
        bootstrap_coverage[usize::from(placement.bootstrap_lane)] +=
            usize::from(placement.bootstrap_symbol_count);
        payload_coverage[usize::from(placement.payload_lane)] +=
            usize::from(placement.payload_symbol_count);
        placements.push(placement);
    }
    if bootstrap_coverage
        .iter()
        .any(|value| *value != bootstrap_symbols_per_lane)
        || payload_coverage
            .iter()
            .any(|value| *value != payload_symbols_per_lane)
    {
        return Err(TemporalScheduleError::InsufficientDuration);
    }
    Ok(TemporalEmbedPlan {
        placements,
        input_frames: frames.len(),
        duplicate_slot_frames,
        bootstrap_symbols_per_lane,
        payload_symbols_per_lane,
    })
}

pub fn placement_for_slot(
    source_frame_index: u32,
    pts_micros: u64,
    slot_index: u32,
    candidate_symbols: u32,
    bootstrap_symbols_per_lane: usize,
    payload_symbols_per_lane: usize,
    locator_key: &[u8; 32],
) -> Result<TemporalFramePlacement, TemporalScheduleError> {
    placement_for_frame(
        CanonicalFrame {
            source_frame_index,
            pts_micros,
            candidate_symbols,
            slot_index,
            distance_from_center: 0,
        },
        bootstrap_symbols_per_lane,
        payload_symbols_per_lane,
        locator_key,
    )
}

pub fn temporal_slot(
    pts_micros: u64,
    timeline_origin_micros: u64,
    phase_offset_micros: i32,
) -> Result<(u32, u64), TemporalScheduleError> {
    let relative = i128::from(pts_micros) - i128::from(timeline_origin_micros);
    let adjusted = relative + i128::from(phase_offset_micros);
    let half_slot = i128::from(TEMPORAL_SLOT_MICROS / 2);
    if adjusted < -half_slot {
        return Err(TemporalScheduleError::InvalidInput);
    }
    let rounded = adjusted + half_slot;
    let slot = rounded.div_euclid(i128::from(TEMPORAL_SLOT_MICROS));
    let slot_index = u32::try_from(slot).map_err(|_| TemporalScheduleError::ResourceLimit)?;
    let center_relative = u64::from(slot_index)
        .checked_mul(TEMPORAL_SLOT_MICROS)
        .ok_or(TemporalScheduleError::ResourceLimit)?;
    let center = timeline_origin_micros
        .checked_add(center_relative)
        .ok_or(TemporalScheduleError::ResourceLimit)?;
    Ok((slot_index, pts_micros.abs_diff(center)))
}

#[derive(Clone, Copy)]
struct CanonicalFrame {
    source_frame_index: u32,
    pts_micros: u64,
    candidate_symbols: u32,
    slot_index: u32,
    distance_from_center: u64,
}

fn canonical_frames(
    frames: &[TemporalFrameLayout],
    timeline_origin_micros: u64,
    phase_offset_micros: i32,
) -> Result<Vec<CanonicalFrame>, TemporalScheduleError> {
    if frames.is_empty() || frames.len() > MAX_TEMPORAL_FRAMES {
        return Err(if frames.is_empty() {
            TemporalScheduleError::InvalidInput
        } else {
            TemporalScheduleError::ResourceLimit
        });
    }
    let mut canonical = Vec::with_capacity(frames.len());
    for frame in frames {
        if frame.candidate_symbols > MAX_CANDIDATES_PER_FRAME {
            return Err(TemporalScheduleError::ResourceLimit);
        }
        let (slot_index, distance_from_center) = temporal_slot(
            frame.pts_micros,
            timeline_origin_micros,
            phase_offset_micros,
        )?;
        canonical.push(CanonicalFrame {
            source_frame_index: frame.source_frame_index,
            pts_micros: frame.pts_micros,
            candidate_symbols: frame.candidate_symbols,
            slot_index,
            distance_from_center,
        });
    }
    canonical.sort_unstable_by_key(|frame| {
        (
            frame.slot_index,
            frame.distance_from_center,
            frame.source_frame_index,
        )
    });
    canonical.dedup_by_key(|frame| frame.slot_index);
    Ok(canonical)
}

fn placement_for_frame(
    frame: CanonicalFrame,
    bootstrap_symbols_per_lane: usize,
    payload_symbols_per_lane: usize,
    locator_key: &[u8; 32],
) -> Result<TemporalFramePlacement, TemporalScheduleError> {
    let bootstrap_lane = (frame.slot_index % u32::from(BOOTSTRAP_REPETITIONS)) as u8;
    let payload_lane = (frame.slot_index % u32::from(PAYLOAD_REPETITIONS)) as u8;
    let bootstrap_occurrence = frame.slot_index / u32::from(BOOTSTRAP_REPETITIONS);
    let payload_occurrence = frame.slot_index / u32::from(PAYLOAD_REPETITIONS);
    let bootstrap_start = checked_symbol_start(bootstrap_occurrence, BOOTSTRAP_SYMBOLS_PER_SLOT)?;
    let payload_start = checked_symbol_start(payload_occurrence, PAYLOAD_SYMBOLS_PER_SLOT)?;
    let bootstrap_count = remaining_count(
        bootstrap_start,
        bootstrap_symbols_per_lane,
        BOOTSTRAP_SYMBOLS_PER_SLOT,
    );
    let payload_count = remaining_count(
        payload_start,
        payload_symbols_per_lane,
        PAYLOAD_SYMBOLS_PER_SLOT,
    );
    let required = bootstrap_count
        .checked_add(payload_count)
        .ok_or(TemporalScheduleError::ResourceLimit)?;
    if required > frame.candidate_symbols as usize {
        return Err(TemporalScheduleError::InsufficientCandidates);
    }
    let candidates = candidate_permutation(
        frame.candidate_symbols,
        bootstrap_count,
        frame.slot_index,
        payload_lane,
        locator_key,
    )?;
    Ok(TemporalFramePlacement {
        source_frame_index: frame.source_frame_index,
        pts_micros: frame.pts_micros,
        slot_index: frame.slot_index,
        bootstrap_lane,
        bootstrap_symbol_start: bootstrap_start,
        bootstrap_symbol_count: bootstrap_count as u16,
        payload_lane,
        payload_symbol_start: payload_start,
        payload_symbol_count: payload_count as u16,
        candidates,
    })
}

fn candidate_permutation(
    candidate_count: u32,
    bootstrap_reserved: usize,
    slot_index: u32,
    payload_lane: u8,
    locator_key: &[u8; 32],
) -> Result<CandidatePermutation, TemporalScheduleError> {
    if candidate_count == 0 || bootstrap_reserved > candidate_count as usize {
        return Err(TemporalScheduleError::InsufficientCandidates);
    }
    let public_seed = public_candidate_seed(slot_index);
    let (public_start, public_step) = affine_parameters(&public_seed, candidate_count)?;
    let payload_domain = candidate_count - bootstrap_reserved as u32;
    let (payload_start, payload_step) = if payload_domain == 0 {
        (0, 0)
    } else {
        affine_parameters(
            &payload_candidate_seed(locator_key, slot_index, payload_lane),
            payload_domain,
        )?
    };
    Ok(CandidatePermutation {
        candidate_count,
        bootstrap_reserved: bootstrap_reserved as u16,
        public_start,
        public_step,
        payload_start,
        payload_step,
    })
}

fn public_candidate_seed(slot_index: u32) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(CANDIDATE_DOMAIN);
    hash.update([0]);
    hash.update(b"bootstrap-public/v1");
    hash.update(slot_index.to_be_bytes());
    hash.finalize().into()
}

fn payload_candidate_seed(locator_key: &[u8; 32], slot_index: u32, lane: u8) -> [u8; 32] {
    let mut mac = Hmac::<Sha256>::new_from_slice(locator_key).expect("fixed HMAC key");
    mac.update(CANDIDATE_DOMAIN);
    mac.update(&[0]);
    mac.update(b"payload-keyed/v1");
    mac.update(&slot_index.to_be_bytes());
    mac.update(&[lane]);
    mac.finalize().into_bytes().into()
}

fn affine_parameters(seed: &[u8; 32], modulus: u32) -> Result<(u32, u32), TemporalScheduleError> {
    if modulus == 0 {
        return Err(TemporalScheduleError::InvalidInput);
    }
    let start =
        (u64::from_be_bytes(seed[..8].try_into().expect("fixed seed")) % u64::from(modulus)) as u32;
    let mut step = (u64::from_be_bytes(seed[8..16].try_into().expect("fixed seed"))
        % u64::from(modulus)) as u32;
    if step == 0 {
        step = 1;
    }
    for _ in 0..modulus {
        if gcd(step, modulus) == 1 {
            return Ok((start, step));
        }
        step = if step + 1 == modulus { 1 } else { step + 1 };
    }
    Err(TemporalScheduleError::ResourceLimit)
}

fn affine_at(start: u32, step: u32, modulus: u32, index: u32) -> Option<u32> {
    if modulus == 0 || index >= modulus {
        return None;
    }
    Some(((u64::from(start) + u64::from(step) * u64::from(index)) % u64::from(modulus)) as u32)
}

fn gcd(mut left: u32, mut right: u32) -> u32 {
    while right != 0 {
        let remainder = left % right;
        left = right;
        right = remainder;
    }
    left
}

fn checked_symbol_start(
    occurrence: u32,
    symbols_per_slot: usize,
) -> Result<usize, TemporalScheduleError> {
    usize::try_from(occurrence)
        .map_err(|_| TemporalScheduleError::ResourceLimit)?
        .checked_mul(symbols_per_slot)
        .ok_or(TemporalScheduleError::ResourceLimit)
}

fn remaining_count(start: usize, expected: usize, per_slot: usize) -> usize {
    expected.saturating_sub(start).min(per_slot)
}

fn validate_expected_symbols(
    bootstrap: usize,
    payload: usize,
) -> Result<(), TemporalScheduleError> {
    if bootstrap == 0 || payload == 0 {
        return Err(TemporalScheduleError::InvalidInput);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [0x51; 32];

    fn timeline(frame_count: u32, candidates: u32) -> Vec<TemporalFrameLayout> {
        (0..frame_count)
            .map(|index| {
                TemporalFrameLayout::new(index, u64::from(index) * TEMPORAL_SLOT_MICROS, candidates)
            })
            .collect()
    }

    #[test]
    fn ten_second_timeline_stripes_complete_cross_window_lanes() {
        let frames = timeline(240, 1_064);
        let plan = plan_temporal_embedding(&frames, 0, 1_804, 19_724, &KEY).unwrap();
        assert_eq!(plan.input_frames, 240);
        assert_eq!(plan.duplicate_slot_frames, 0);
        let mut bootstrap_ranges = [Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new()];
        for placement in &plan.placements {
            if placement.bootstrap_symbol_count > 0 {
                bootstrap_ranges[usize::from(placement.bootstrap_lane)].push(placement.slot_index);
            }
        }
        for slots in bootstrap_ranges {
            assert!(slots.len() >= 29);
            assert!(slots.last().unwrap() - slots.first().unwrap() >= 140);
        }
        assert_eq!(plan.bootstrap_symbols_per_lane, 1_804);
        assert_eq!(plan.payload_symbols_per_lane, 19_724);
    }

    #[test]
    fn thirty_fps_duplicates_choose_the_frame_nearest_each_24hz_slot() {
        let frames: Vec<_> = (0..300_u32)
            .map(|index| TemporalFrameLayout::new(index, u64::from(index) * 33_333, 1_064))
            .collect();
        let plan = plan_temporal_embedding(&frames, 0, 1_804, 19_724, &KEY).unwrap();
        assert!(plan.duplicate_slot_frames >= 59);
        assert!(
            plan.placements
                .windows(2)
                .all(|pair| pair[0].slot_index < pair[1].slot_index)
        );
        assert_eq!(plan.placements[0].source_frame_index, 0);
    }

    #[test]
    fn public_and_keyed_candidate_domains_are_disjoint_bijections() {
        let placement = placement_for_slot(7, 0, 11, 1_064, 1_804, 19_724, &KEY).unwrap();
        let bootstrap: Vec<_> = (0..usize::from(placement.bootstrap_symbol_count))
            .map(|index| placement.candidates.bootstrap_candidate(index).unwrap())
            .collect();
        let payload: Vec<_> = (0..usize::from(placement.payload_symbol_count))
            .map(|index| placement.candidates.payload_candidate(index).unwrap())
            .collect();
        let mut all = bootstrap.clone();
        all.extend_from_slice(&payload);
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), bootstrap.len() + payload.len());
        assert_eq!(bootstrap[..8], [761, 836, 911, 986, 1061, 72, 147, 222]);
        assert_eq!(payload[..8], [183, 282, 381, 1024, 59, 158, 257, 356]);
    }

    #[test]
    fn payload_candidate_order_is_locator_key_separated() {
        let first = placement_for_slot(0, 0, 9, 1_064, 1_804, 19_724, &KEY).unwrap();
        let second = placement_for_slot(0, 0, 9, 1_064, 1_804, 19_724, &[0x52; 32]).unwrap();
        let first_candidates: Vec<_> = (0..32)
            .map(|index| first.candidates.payload_candidate(index).unwrap())
            .collect();
        let second_candidates: Vec<_> = (0..32)
            .map(|index| second.candidates.payload_candidate(index).unwrap())
            .collect();
        assert_ne!(first_candidates, second_candidates);
        assert_eq!(
            first.candidates.bootstrap_candidate(0),
            second.candidates.bootstrap_candidate(0)
        );
    }

    #[test]
    fn insufficient_candidate_or_duration_budgets_fail_closed() {
        assert_eq!(
            plan_temporal_embedding(&timeline(240, 255), 0, 1_804, 19_724, &KEY),
            Err(TemporalScheduleError::InsufficientCandidates)
        );
        assert_eq!(
            plan_temporal_embedding(&timeline(20, 1_064), 0, 1_804, 19_724, &KEY),
            Err(TemporalScheduleError::InsufficientDuration)
        );
        assert_eq!(
            plan_temporal_embedding(&[], 0, 1_804, 19_724, &KEY),
            Err(TemporalScheduleError::InvalidInput)
        );
    }

    #[test]
    fn timestamp_phase_and_resource_limits_are_bounded() {
        assert_eq!(temporal_slot(0, 0, 0), Ok((0, 0)));
        assert_eq!(temporal_slot(20_833, 0, 0), Ok((0, 20_833)));
        assert_eq!(temporal_slot(20_834, 0, 0), Ok((1, 20_833)));
        assert_eq!(
            temporal_slot(0, TEMPORAL_SLOT_MICROS, 0),
            Err(TemporalScheduleError::InvalidInput)
        );
        assert_eq!(
            plan_temporal_embedding(
                &[TemporalFrameLayout::new(0, 0, MAX_CANDIDATES_PER_FRAME + 1)],
                0,
                1,
                1,
                &KEY
            ),
            Err(TemporalScheduleError::ResourceLimit)
        );
    }
}
