//! Blind temporal phase search and bounded multi-frame soft-symbol merging.

use super::recovery_boundary::RobustVideoPublicError;
use super::temporal_schedule::{
    MAX_CANDIDATES_PER_FRAME, MAX_TEMPORAL_FRAMES, TEMPORAL_SLOT_MICROS, TemporalScheduleError,
    placement_for_slot, temporal_slot,
};
use super::{
    RobustVideoAuthenticatedPayload, RobustVideoEccError, RobustVideoRecoveredBootstrap,
    RobustVideoRecoveredPayload, TemporalSoftLane, decode_bootstrap_transport,
    decode_payload_transport,
};
use crate::robust_video_wire::{
    BOOTSTRAP_REPETITIONS, PAYLOAD_REPETITIONS, RobustVideoBootstrap,
    coded_symbols_per_lane_for_protected_bytes,
};

const PHASE_QUARTER_MICROS: i32 = (TEMPORAL_SLOT_MICROS / 4) as i32;
const PHASE_HALF_MICROS: i32 = (TEMPORAL_SLOT_MICROS / 2) as i32;
pub const TEMPORAL_PHASE_HYPOTHESES: [i32; 5] = [
    0,
    -PHASE_QUARTER_MICROS,
    PHASE_QUARTER_MICROS,
    -PHASE_HALF_MICROS,
    PHASE_HALF_MICROS,
];
const MIN_LLR: i16 = -4_096;
const MAX_LLR: i16 = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemporalMergeError {
    InvalidInput,
    ResourceLimit,
    BootstrapNotFound,
    Schedule(TemporalScheduleError),
    Ecc(RobustVideoEccError),
}

#[derive(Clone, Copy, Debug)]
pub struct TemporalFrameObservation<'a> {
    pub source_frame_index: u32,
    pub pts_micros: u64,
    pub quality_weight: u8,
    pub candidate_llrs: &'a [i16],
}

impl<'a> TemporalFrameObservation<'a> {
    pub const fn new(
        source_frame_index: u32,
        pts_micros: u64,
        quality_weight: u8,
        candidate_llrs: &'a [i16],
    ) -> Self {
        Self {
            source_frame_index,
            pts_micros,
            quality_weight,
            candidate_llrs,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct TemporalLaneBuffer {
    pub lane_index: u8,
    pub llrs: Vec<i16>,
    pub observed_symbols: usize,
    pub merged_contributions: usize,
}

impl TemporalLaneBuffer {
    fn as_soft_lane(&self) -> Option<TemporalSoftLane<'_>> {
        if self.observed_symbols == 0 {
            None
        } else {
            Some(TemporalSoftLane::new(self.lane_index, 1, &self.llrs))
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TemporalMergeStats {
    pub phase_offset_micros: i32,
    pub input_frames: usize,
    pub unique_slots: usize,
    pub duplicate_slot_frames: usize,
    pub insufficient_candidate_frames: usize,
    pub bootstrap_observed_symbols: usize,
    pub bootstrap_unknown_symbols: usize,
    pub payload_observed_symbols: usize,
    pub payload_unknown_symbols: usize,
    pub merged_contributions: usize,
}

#[derive(Debug, Eq, PartialEq)]
pub struct TemporalLaneAssembly {
    pub bootstrap_lanes: Vec<TemporalLaneBuffer>,
    pub payload_lanes: Vec<TemporalLaneBuffer>,
    pub stats: TemporalMergeStats,
}

#[derive(Debug, Eq, PartialEq)]
pub struct TemporalBootstrapRecovery {
    pub recovered: RobustVideoRecoveredBootstrap,
    pub phase_offset_micros: i32,
    pub merge_stats: TemporalMergeStats,
}

#[derive(Debug)]
pub struct TemporalPayloadRecovery {
    pub recovered: RobustVideoRecoveredPayload,
    pub merge_stats: TemporalMergeStats,
}

impl TemporalPayloadRecovery {
    pub fn authenticate<T, E, F>(
        self,
        verifier: F,
    ) -> Result<TemporalAuthenticatedPayload<T>, RobustVideoPublicError>
    where
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        let authenticated = self.recovered.authenticate(verifier)?;
        Ok(TemporalAuthenticatedPayload {
            authenticated,
            merge_stats: self.merge_stats,
        })
    }
}

#[derive(Debug, Eq, PartialEq)]
pub struct TemporalAuthenticatedPayload<T> {
    pub authenticated: RobustVideoAuthenticatedPayload<T>,
    pub merge_stats: TemporalMergeStats,
}

pub fn assemble_temporal_lanes(
    observations: &[TemporalFrameObservation<'_>],
    timeline_origin_micros: u64,
    phase_offset_micros: i32,
    bootstrap_symbols_per_lane: usize,
    payload_symbols_per_lane: usize,
    locator_key: &[u8; 32],
) -> Result<TemporalLaneAssembly, TemporalMergeError> {
    validate_observations(observations)?;
    let mut bootstrap = LaneAccumulators::new(BOOTSTRAP_REPETITIONS, bootstrap_symbols_per_lane)?;
    let mut payload = LaneAccumulators::new(PAYLOAD_REPETITIONS, payload_symbols_per_lane)?;
    let mut slots = Vec::with_capacity(observations.len());
    let mut insufficient_candidate_frames = 0_usize;
    for observation in observations {
        let (slot_index, _) = temporal_slot(
            observation.pts_micros,
            timeline_origin_micros,
            phase_offset_micros,
        )
        .map_err(TemporalMergeError::Schedule)?;
        slots.push(slot_index);
        let placement = placement_for_slot(
            observation.source_frame_index,
            observation.pts_micros,
            slot_index,
            observation.candidate_llrs.len() as u32,
            bootstrap_symbols_per_lane,
            payload_symbols_per_lane,
            locator_key,
        );
        let placement = match placement {
            Ok(value) => value,
            Err(TemporalScheduleError::InsufficientCandidates) => {
                insufficient_candidate_frames += 1;
                continue;
            }
            Err(error) => return Err(TemporalMergeError::Schedule(error)),
        };
        merge_bootstrap_observation(&mut bootstrap, observation, &placement)?;
        merge_payload_observation(&mut payload, observation, &placement)?;
    }
    slots.sort_unstable();
    slots.dedup();
    let bootstrap_lanes = bootstrap.finish()?;
    let payload_lanes = payload.finish()?;
    let bootstrap_observed = observed_symbols(&bootstrap_lanes);
    let payload_observed = observed_symbols(&payload_lanes);
    let merged_contributions = merged_contributions(&bootstrap_lanes)
        .checked_add(merged_contributions(&payload_lanes))
        .ok_or(TemporalMergeError::ResourceLimit)?;
    Ok(TemporalLaneAssembly {
        bootstrap_lanes,
        payload_lanes,
        stats: TemporalMergeStats {
            phase_offset_micros,
            input_frames: observations.len(),
            unique_slots: slots.len(),
            duplicate_slot_frames: observations.len() - slots.len(),
            insufficient_candidate_frames,
            bootstrap_observed_symbols: bootstrap_observed,
            bootstrap_unknown_symbols: checked_unknown(
                bootstrap_symbols_per_lane,
                BOOTSTRAP_REPETITIONS,
                bootstrap_observed,
            )?,
            payload_observed_symbols: payload_observed,
            payload_unknown_symbols: checked_unknown(
                payload_symbols_per_lane,
                PAYLOAD_REPETITIONS,
                payload_observed,
            )?,
            merged_contributions,
        },
    })
}

pub fn recover_bootstrap_from_temporal_observations(
    observations: &[TemporalFrameObservation<'_>],
    timeline_origin_micros: u64,
    bootstrap_symbols_per_lane: usize,
) -> Result<TemporalBootstrapRecovery, RobustVideoPublicError> {
    recover_bootstrap_detailed(
        observations,
        timeline_origin_micros,
        bootstrap_symbols_per_lane,
    )
    .map_err(Into::into)
}

fn recover_bootstrap_detailed(
    observations: &[TemporalFrameObservation<'_>],
    timeline_origin_micros: u64,
    bootstrap_symbols_per_lane: usize,
) -> Result<TemporalBootstrapRecovery, TemporalMergeError> {
    let mut best: Option<(i64, TemporalBootstrapRecovery)> = None;
    for phase in TEMPORAL_PHASE_HYPOTHESES {
        let assembly = match assemble_temporal_lanes(
            observations,
            timeline_origin_micros,
            phase,
            bootstrap_symbols_per_lane,
            1,
            &[0; 32],
        ) {
            Ok(value) => value,
            Err(_) => continue,
        };
        let lanes: Vec<_> = assembly
            .bootstrap_lanes
            .iter()
            .filter_map(TemporalLaneBuffer::as_soft_lane)
            .collect();
        let Ok(recovered) = decode_bootstrap_transport(&lanes) else {
            continue;
        };
        let score = lane_confidence_score(&assembly.bootstrap_lanes)?;
        let candidate = TemporalBootstrapRecovery {
            recovered,
            phase_offset_micros: phase,
            merge_stats: assembly.stats,
        };
        if best.as_ref().is_none_or(|current| score > current.0) {
            best = Some((score, candidate));
        }
    }
    best.map(|value| value.1)
        .ok_or(TemporalMergeError::BootstrapNotFound)
}

pub fn recover_payload_from_temporal_observations(
    observations: &[TemporalFrameObservation<'_>],
    timeline_origin_micros: u64,
    phase_offset_micros: i32,
    bootstrap_symbols_per_lane: usize,
    bootstrap: &RobustVideoBootstrap,
    locator_key: &[u8; 32],
) -> Result<TemporalPayloadRecovery, RobustVideoPublicError> {
    recover_payload_detailed(
        observations,
        timeline_origin_micros,
        phase_offset_micros,
        bootstrap_symbols_per_lane,
        bootstrap,
        locator_key,
    )
    .map_err(Into::into)
}

fn recover_payload_detailed(
    observations: &[TemporalFrameObservation<'_>],
    timeline_origin_micros: u64,
    phase_offset_micros: i32,
    bootstrap_symbols_per_lane: usize,
    bootstrap: &RobustVideoBootstrap,
    locator_key: &[u8; 32],
) -> Result<TemporalPayloadRecovery, TemporalMergeError> {
    let payload_symbols =
        coded_symbols_per_lane_for_protected_bytes(bootstrap.protected_frame_bytes as usize)
            .map_err(RobustVideoEccError::Wire)
            .map_err(TemporalMergeError::Ecc)?;
    let payload_symbols =
        usize::try_from(payload_symbols).map_err(|_| TemporalMergeError::ResourceLimit)?;
    let assembly = assemble_temporal_lanes(
        observations,
        timeline_origin_micros,
        phase_offset_micros,
        bootstrap_symbols_per_lane,
        payload_symbols,
        locator_key,
    )?;
    let lanes: Vec<_> = assembly
        .payload_lanes
        .iter()
        .filter_map(TemporalLaneBuffer::as_soft_lane)
        .collect();
    let recovered = decode_payload_transport(&lanes, bootstrap, locator_key)
        .map_err(TemporalMergeError::Ecc)?;
    Ok(TemporalPayloadRecovery {
        recovered,
        merge_stats: assembly.stats,
    })
}

struct LaneAccumulator {
    lane_index: u8,
    weighted_sums: Vec<i64>,
    weights: Vec<u32>,
    contributions: Vec<u16>,
}

impl LaneAccumulator {
    fn new(lane_index: u8, symbols: usize) -> Self {
        Self {
            lane_index,
            weighted_sums: vec![0; symbols],
            weights: vec![0; symbols],
            contributions: vec![0; symbols],
        }
    }

    fn merge(&mut self, index: usize, llr: i16, weight: u8) -> Result<(), TemporalMergeError> {
        let sum = self
            .weighted_sums
            .get_mut(index)
            .ok_or(TemporalMergeError::InvalidInput)?;
        *sum = sum
            .checked_add(i64::from(llr) * i64::from(weight))
            .ok_or(TemporalMergeError::ResourceLimit)?;
        let total_weight = self
            .weights
            .get_mut(index)
            .ok_or(TemporalMergeError::InvalidInput)?;
        *total_weight = total_weight
            .checked_add(u32::from(weight))
            .ok_or(TemporalMergeError::ResourceLimit)?;
        let contributions = self
            .contributions
            .get_mut(index)
            .ok_or(TemporalMergeError::InvalidInput)?;
        *contributions = contributions
            .checked_add(1)
            .ok_or(TemporalMergeError::ResourceLimit)?;
        Ok(())
    }

    fn finish(self) -> Result<TemporalLaneBuffer, TemporalMergeError> {
        let mut llrs = vec![0_i16; self.weighted_sums.len()];
        let mut observed_symbols = 0_usize;
        let mut merged_contributions = 0_usize;
        for (index, llr) in llrs.iter_mut().enumerate() {
            let weight = self.weights[index];
            if weight == 0 {
                continue;
            }
            let mean = self.weighted_sums[index] / i64::from(weight);
            *llr = i16::try_from(mean.clamp(i64::from(MIN_LLR), i64::from(MAX_LLR)))
                .map_err(|_| TemporalMergeError::ResourceLimit)?;
            observed_symbols += 1;
            merged_contributions = merged_contributions
                .checked_add(usize::from(self.contributions[index]))
                .ok_or(TemporalMergeError::ResourceLimit)?;
        }
        Ok(TemporalLaneBuffer {
            lane_index: self.lane_index,
            llrs,
            observed_symbols,
            merged_contributions,
        })
    }
}

struct LaneAccumulators(Vec<LaneAccumulator>);

impl LaneAccumulators {
    fn new(lanes: u8, symbols: usize) -> Result<Self, TemporalMergeError> {
        if lanes == 0 || symbols == 0 {
            return Err(TemporalMergeError::InvalidInput);
        }
        Ok(Self(
            (0..lanes)
                .map(|lane| LaneAccumulator::new(lane, symbols))
                .collect(),
        ))
    }

    fn lane_mut(&mut self, lane: u8) -> Result<&mut LaneAccumulator, TemporalMergeError> {
        self.0
            .get_mut(usize::from(lane))
            .ok_or(TemporalMergeError::InvalidInput)
    }

    fn finish(self) -> Result<Vec<TemporalLaneBuffer>, TemporalMergeError> {
        self.0.into_iter().map(LaneAccumulator::finish).collect()
    }
}

fn merge_bootstrap_observation(
    lanes: &mut LaneAccumulators,
    observation: &TemporalFrameObservation<'_>,
    placement: &super::temporal_schedule::TemporalFramePlacement,
) -> Result<(), TemporalMergeError> {
    let lane = lanes.lane_mut(placement.bootstrap_lane)?;
    for offset in 0..usize::from(placement.bootstrap_symbol_count) {
        let candidate = placement
            .candidates
            .bootstrap_candidate(offset)
            .ok_or(TemporalMergeError::InvalidInput)?;
        let llr = observation.candidate_llrs[candidate as usize];
        lane.merge(
            placement.bootstrap_symbol_start + offset,
            llr,
            observation.quality_weight,
        )?;
    }
    Ok(())
}

fn merge_payload_observation(
    lanes: &mut LaneAccumulators,
    observation: &TemporalFrameObservation<'_>,
    placement: &super::temporal_schedule::TemporalFramePlacement,
) -> Result<(), TemporalMergeError> {
    let lane = lanes.lane_mut(placement.payload_lane)?;
    for offset in 0..usize::from(placement.payload_symbol_count) {
        let candidate = placement
            .candidates
            .payload_candidate(offset)
            .ok_or(TemporalMergeError::InvalidInput)?;
        let llr = observation.candidate_llrs[candidate as usize];
        lane.merge(
            placement.payload_symbol_start + offset,
            llr,
            observation.quality_weight,
        )?;
    }
    Ok(())
}

fn validate_observations(
    observations: &[TemporalFrameObservation<'_>],
) -> Result<(), TemporalMergeError> {
    if observations.is_empty() || observations.len() > MAX_TEMPORAL_FRAMES {
        return Err(if observations.is_empty() {
            TemporalMergeError::InvalidInput
        } else {
            TemporalMergeError::ResourceLimit
        });
    }
    for observation in observations {
        if !(1..=16).contains(&observation.quality_weight)
            || observation.candidate_llrs.is_empty()
            || observation.candidate_llrs.len() > MAX_CANDIDATES_PER_FRAME as usize
            || observation
                .candidate_llrs
                .iter()
                .any(|llr| !(MIN_LLR..=MAX_LLR).contains(llr))
        {
            return Err(TemporalMergeError::InvalidInput);
        }
    }
    Ok(())
}

fn observed_symbols(lanes: &[TemporalLaneBuffer]) -> usize {
    lanes.iter().map(|lane| lane.observed_symbols).sum()
}

fn merged_contributions(lanes: &[TemporalLaneBuffer]) -> usize {
    lanes.iter().map(|lane| lane.merged_contributions).sum()
}

fn checked_unknown(
    symbols_per_lane: usize,
    lanes: u8,
    observed: usize,
) -> Result<usize, TemporalMergeError> {
    symbols_per_lane
        .checked_mul(usize::from(lanes))
        .and_then(|total| total.checked_sub(observed))
        .ok_or(TemporalMergeError::ResourceLimit)
}

fn lane_confidence_score(lanes: &[TemporalLaneBuffer]) -> Result<i64, TemporalMergeError> {
    let mut score = 0_i64;
    for lane in lanes {
        for llr in &lane.llrs {
            score = score
                .checked_add(i64::from(llr.unsigned_abs()))
                .ok_or(TemporalMergeError::ResourceLimit)?;
        }
    }
    Ok(score)
}

impl From<TemporalScheduleError> for TemporalMergeError {
    fn from(error: TemporalScheduleError) -> Self {
        Self::Schedule(error)
    }
}

impl From<RobustVideoEccError> for TemporalMergeError {
    fn from(error: RobustVideoEccError) -> Self {
        Self::Ecc(error)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video::temporal_schedule::{TemporalFrameLayout, plan_temporal_embedding};
    use crate::robust_video::{
        RobustVideoDecodeStats, encode_bootstrap_transport, encode_payload_transport,
    };
    use crate::robust_video_wire::{
        FORMAT_CHECKSUM_BYTES, LOCATOR_DESCRIPTOR_BYTES, PAYLOAD_BUCKET_BYTES,
        PAYLOAD_HEADER_BYTES, SESSION_ID_BYTES,
    };

    const SESSION: [u8; SESSION_ID_BYTES] = [0x31; SESSION_ID_BYTES];
    const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x42; LOCATOR_DESCRIPTOR_BYTES];
    const KEY: [u8; 32] = [0x53; 32];

    struct OwnedObservation {
        source_frame_index: u32,
        pts_micros: u64,
        quality_weight: u8,
        llrs: Vec<i16>,
    }

    impl OwnedObservation {
        fn borrowed(&self) -> TemporalFrameObservation<'_> {
            TemporalFrameObservation::new(
                self.source_frame_index,
                self.pts_micros,
                self.quality_weight,
                &self.llrs,
            )
        }
    }

    fn bootstrap() -> RobustVideoBootstrap {
        RobustVideoBootstrap {
            session_id: SESSION,
            locator_descriptor: LOCATOR,
            protected_frame_bytes: (PAYLOAD_HEADER_BYTES
                + PAYLOAD_BUCKET_BYTES
                + FORMAT_CHECKSUM_BYTES) as u32,
        }
    }

    fn encoded_observations() -> (Vec<OwnedObservation>, Vec<u8>) {
        let bootstrap_frame = encode_bootstrap_transport(&bootstrap()).unwrap();
        let transport_block = vec![0x64; 1_000];
        let payload_frame =
            encode_payload_transport(&SESSION, &LOCATOR, &KEY, &transport_block, &[0x75; 24])
                .unwrap();
        let layouts: Vec<_> = (0..240_u32)
            .map(|index| {
                TemporalFrameLayout::new(index, u64::from(index) * TEMPORAL_SLOT_MICROS, 1_064)
            })
            .collect();
        let plan = plan_temporal_embedding(
            &layouts,
            0,
            bootstrap_frame.symbols_per_lane(),
            payload_frame.symbols_per_lane(),
            &KEY,
        )
        .unwrap();
        let mut observations = Vec::with_capacity(plan.placements.len());
        for placement in plan.placements {
            let mut llrs = vec![0_i16; 1_064];
            write_bootstrap_symbols(&mut llrs, &placement, &bootstrap_frame);
            write_payload_symbols(&mut llrs, &placement, &payload_frame);
            observations.push(OwnedObservation {
                source_frame_index: placement.source_frame_index,
                pts_micros: placement.pts_micros,
                quality_weight: 4,
                llrs,
            });
        }
        (observations, transport_block)
    }

    fn write_bootstrap_symbols(
        llrs: &mut [i16],
        placement: &super::super::temporal_schedule::TemporalFramePlacement,
        frame: &super::super::RobustVideoCodedFrame,
    ) {
        let lane = frame.lane(placement.bootstrap_lane).unwrap();
        for offset in 0..usize::from(placement.bootstrap_symbol_count) {
            let bit = lane[placement.bootstrap_symbol_start + offset];
            let candidate = placement.candidates.bootstrap_candidate(offset).unwrap();
            llrs[candidate as usize] = if bit == 1 { 4_096 } else { -4_096 };
        }
    }

    fn write_payload_symbols(
        llrs: &mut [i16],
        placement: &super::super::temporal_schedule::TemporalFramePlacement,
        frame: &super::super::RobustVideoCodedFrame,
    ) {
        let lane = frame.lane(placement.payload_lane).unwrap();
        for offset in 0..usize::from(placement.payload_symbol_count) {
            let bit = lane[placement.payload_symbol_start + offset];
            let candidate = placement.candidates.payload_candidate(offset).unwrap();
            llrs[candidate as usize] = if bit == 1 { 4_096 } else { -4_096 };
        }
    }

    fn borrowed(observations: &[OwnedObservation]) -> Vec<TemporalFrameObservation<'_>> {
        observations
            .iter()
            .map(OwnedObservation::borrowed)
            .collect()
    }

    #[test]
    fn temporal_bootstrap_and_payload_round_trip_across_striped_lanes() {
        let (observations, transport_block) = encoded_observations();
        let observations = borrowed(&observations);
        let recovered =
            recover_bootstrap_from_temporal_observations(&observations, 0, 1_804).unwrap();
        assert_eq!(recovered.recovered.bootstrap, bootstrap());
        assert_eq!(recovered.phase_offset_micros, 0);
        assert_eq!(recovered.merge_stats.bootstrap_unknown_symbols, 0);
        let payload = recover_payload_from_temporal_observations(
            &observations,
            0,
            recovered.phase_offset_micros,
            1_804,
            &recovered.recovered.bootstrap,
            &KEY,
        )
        .unwrap();
        assert_eq!(payload.recovered.transport_bytes(), transport_block.len());
        assert_eq!(payload.merge_stats.payload_unknown_symbols, 0);
        let authenticated = payload
            .authenticate(|bytes| Ok::<_, ()>(bytes.to_vec()))
            .unwrap();
        assert_eq!(authenticated.authenticated.payload, transport_block);
    }

    #[test]
    fn blind_phase_search_recovers_a_half_slot_timestamp_shift() {
        let (mut observations, _) = encoded_observations();
        for observation in &mut observations {
            observation.pts_micros += TEMPORAL_SLOT_MICROS / 2 + 1;
        }
        let observations = borrowed(&observations);
        let recovered =
            recover_bootstrap_from_temporal_observations(&observations, 0, 1_804).unwrap();
        assert_eq!(recovered.recovered.bootstrap, bootstrap());
        assert_eq!(recovered.phase_offset_micros, -PHASE_QUARTER_MICROS);
    }

    #[test]
    fn weighted_duplicate_frames_merge_before_ecc() {
        let (observations, _) = encoded_observations();
        let mut duplicates = Vec::with_capacity(observations.len() * 2);
        for observation in observations {
            let wrong = OwnedObservation {
                source_frame_index: observation.source_frame_index + 10_000,
                pts_micros: observation.pts_micros + 1,
                quality_weight: 1,
                llrs: observation.llrs.iter().map(|llr| -*llr).collect(),
            };
            duplicates.push(observation);
            duplicates.push(wrong);
        }
        let borrowed = borrowed(&duplicates);
        let recovered = recover_bootstrap_from_temporal_observations(&borrowed, 0, 1_804).unwrap();
        assert_eq!(recovered.recovered.bootstrap, bootstrap());
        assert!(recovered.merge_stats.duplicate_slot_frames > 0);
        assert!(recovered.merge_stats.merged_contributions > 9_020);
    }

    #[test]
    fn sparse_dropped_frames_become_unknown_symbols_without_offset_shift() {
        let (mut observations, _) = encoded_observations();
        observations.retain(|value| value.source_frame_index % 37 != 0);
        let borrowed = borrowed(&observations);
        let assembly = assemble_temporal_lanes(&borrowed, 0, 0, 1_804, 19_724, &KEY).unwrap();
        assert!(assembly.stats.bootstrap_unknown_symbols > 0);
        assert!(assembly.stats.payload_unknown_symbols > 0);
        assert_eq!(assembly.bootstrap_lanes[0].llrs.len(), 1_804);
        assert_eq!(assembly.payload_lanes[0].llrs.len(), 19_724);
    }

    #[test]
    fn malformed_observations_and_wrong_key_fail_closed() {
        let invalid_llr = [4_097];
        let invalid = [TemporalFrameObservation::new(0, 0, 1, &invalid_llr)];
        assert_eq!(
            assemble_temporal_lanes(&invalid, 0, 0, 1, 1, &KEY),
            Err(TemporalMergeError::InvalidInput)
        );
        let (observations, _) = encoded_observations();
        let observations = borrowed(&observations);
        let bootstrap_recovery =
            recover_bootstrap_from_temporal_observations(&observations, 0, 1_804).unwrap();
        assert!(matches!(
            recover_payload_from_temporal_observations(
                &observations,
                0,
                0,
                1_804,
                &bootstrap_recovery.recovered.bootstrap,
                &[0x99; 32],
            ),
            Err(RobustVideoPublicError::PayloadUnavailable)
        ));
    }

    #[test]
    fn public_recovery_errors_do_not_distinguish_missing_signal_from_bad_key() {
        assert_eq!(
            recover_bootstrap_from_temporal_observations(&[], 0, 1_804),
            Err(RobustVideoPublicError::PayloadUnavailable)
        );
        let (observations, _) = encoded_observations();
        let observations = borrowed(&observations);
        let bootstrap_recovery =
            recover_bootstrap_from_temporal_observations(&observations, 0, 1_804).unwrap();
        assert!(matches!(
            recover_payload_from_temporal_observations(
                &observations,
                0,
                bootstrap_recovery.phase_offset_micros,
                1_804,
                &bootstrap_recovery.recovered.bootstrap,
                &[0x99; 32],
            ),
            Err(RobustVideoPublicError::PayloadUnavailable)
        ));
    }

    #[test]
    fn decode_stats_remain_separate_from_temporal_merge_stats() {
        let (observations, _) = encoded_observations();
        let observations = borrowed(&observations);
        let recovered =
            recover_bootstrap_from_temporal_observations(&observations, 0, 1_804).unwrap();
        let RobustVideoDecodeStats {
            public_checksum_verified,
            ..
        } = recovered.recovered.stats;
        assert!(public_checksum_verified);
        assert_eq!(recovered.merge_stats.phase_offset_micros, 0);
        assert_eq!(recovered.merge_stats.insufficient_candidate_frames, 0);
    }
}
