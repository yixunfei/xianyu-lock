//! Streaming platform-frame embed session for robust-video profile 1.

use super::luma_candidates::{LumaCandidateError, LumaPlane, scan_luma_candidates};
use super::luma_qim::{LumaPlaneMut, LumaQimError, embed_luma_symbol};
use super::temporal_schedule::{TemporalScheduleError, placement_for_slot, temporal_slot};
use super::{
    RobustVideoCodedFrame, RobustVideoEccError, encode_bootstrap_transport,
    encode_payload_transport,
};
use crate::robust_video_wire::{
    LOCATOR_DESCRIPTOR_BYTES, PAYLOAD_BUCKET_BYTES, RobustVideoBootstrap, SESSION_ID_BYTES,
};
use zeroize::Zeroize;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PlatformEmbedError {
    InvalidInput,
    ResourceLimit,
    InsufficientCandidates,
    InsufficientDuration,
    SignalFailure,
    DependencyFailure,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlatformEmbedStats {
    pub input_frames: u32,
    pub embedded_frames: u32,
    pub duplicate_slot_frames: u32,
    pub candidate_symbols: u64,
    pub embedded_bootstrap_symbols: u64,
    pub embedded_payload_symbols: u64,
    pub changed_pixels: u64,
}

pub struct PlatformFrameEmbedSession {
    width: u32,
    height: u32,
    stride: usize,
    locator_key: [u8; 32],
    bootstrap: RobustVideoCodedFrame,
    payload: RobustVideoCodedFrame,
    previous_luma: Option<Vec<u8>>,
    timeline_origin_micros: Option<u64>,
    last_slot: Option<u32>,
    bootstrap_coverage: [usize; 5],
    payload_coverage: [usize; 2],
    stats: PlatformEmbedStats,
}

pub struct PlatformEmbedInput<'a> {
    pub width: u32,
    pub height: u32,
    pub stride: usize,
    pub session_id: &'a [u8; SESSION_ID_BYTES],
    pub locator_descriptor: &'a [u8; LOCATOR_DESCRIPTOR_BYTES],
    pub locator_key: &'a [u8; 32],
    pub transport_block: &'a [u8],
    pub padding: &'a [u8],
}

#[derive(Clone, Copy)]
struct LumaGeometry {
    width: u32,
    height: u32,
    stride: usize,
}

impl PlatformFrameEmbedSession {
    pub fn new(input: PlatformEmbedInput<'_>) -> Result<Self, PlatformEmbedError> {
        validate_geometry(input.width, input.height, input.stride)?;
        let payload = encode_payload_transport(
            input.session_id,
            input.locator_descriptor,
            input.locator_key,
            input.transport_block,
            input.padding,
        )?;
        let protected_frame_bytes = input
            .transport_block
            .len()
            .checked_add(input.padding.len())
            .and_then(|value| value.checked_add(48))
            .and_then(|value| u32::try_from(value).ok())
            .ok_or(PlatformEmbedError::ResourceLimit)?;
        let bootstrap = encode_bootstrap_transport(&RobustVideoBootstrap {
            session_id: *input.session_id,
            locator_descriptor: *input.locator_descriptor,
            protected_frame_bytes,
        })?;
        Ok(Self {
            width: input.width,
            height: input.height,
            stride: input.stride,
            locator_key: *input.locator_key,
            bootstrap,
            payload,
            previous_luma: None,
            timeline_origin_micros: None,
            last_slot: None,
            bootstrap_coverage: [0; 5],
            payload_coverage: [0; 2],
            stats: PlatformEmbedStats::default(),
        })
    }

    pub fn process_frame(
        &mut self,
        pts_micros: u64,
        luma: &mut [u8],
    ) -> Result<PlatformEmbedStats, PlatformEmbedError> {
        validate_luma_length(self.height, self.stride, luma.len())?;
        let default_origin = pts_micros
            .checked_add(super::temporal_schedule::TEMPORAL_SLOT_MICROS)
            .ok_or(PlatformEmbedError::ResourceLimit)?;
        let origin = *self.timeline_origin_micros.get_or_insert(default_origin);
        let source_luma = luma.to_vec();
        let scan = scan_luma_candidates(
            LumaPlane::new(self.width, self.height, self.stride, &source_luma),
            self.previous_luma
                .as_deref()
                .map(|previous| LumaPlane::new(self.width, self.height, self.stride, previous)),
        )?;
        self.previous_luma = Some(source_luma);
        self.stats.input_frames = self
            .stats
            .input_frames
            .checked_add(1)
            .ok_or(PlatformEmbedError::ResourceLimit)?;
        self.stats.candidate_symbols = self
            .stats
            .candidate_symbols
            .checked_add(scan.candidate_symbol_count())
            .ok_or(PlatformEmbedError::ResourceLimit)?;
        if scan.candidates().is_empty() {
            return Ok(self.stats);
        }
        let (slot, _) = temporal_slot(pts_micros, origin, 0)?;
        let duplicate_slot = self.last_slot == Some(slot);
        if duplicate_slot {
            self.stats.duplicate_slot_frames = self
                .stats
                .duplicate_slot_frames
                .checked_add(1)
                .ok_or(PlatformEmbedError::ResourceLimit)?;
        } else {
            self.last_slot = Some(slot);
        }
        let placement = placement_for_slot(
            self.stats.input_frames,
            pts_micros,
            slot,
            scan.signal_domain_count(),
            self.bootstrap.symbols_per_lane(),
            self.payload.symbols_per_lane(),
            &self.locator_key,
        )?;
        let embedded = embed_placement(
            luma,
            LumaGeometry {
                width: self.width,
                height: self.height,
                stride: self.stride,
            },
            &scan,
            &placement,
            &self.bootstrap,
            &self.payload,
        )?;
        if !duplicate_slot {
            record_coverage(
                &mut self.bootstrap_coverage,
                placement.bootstrap_lane,
                placement.bootstrap_symbol_start,
                placement.bootstrap_symbol_count,
            )?;
            record_coverage(
                &mut self.payload_coverage,
                placement.payload_lane,
                placement.payload_symbol_start,
                placement.payload_symbol_count,
            )?;
        }
        if embedded.bootstrap_symbols != 0 || embedded.payload_symbols != 0 {
            self.stats.embedded_frames = checked_add_u32(self.stats.embedded_frames, 1)?;
        }
        self.stats.embedded_bootstrap_symbols = checked_add_u64(
            self.stats.embedded_bootstrap_symbols,
            embedded.bootstrap_symbols,
        )?;
        self.stats.embedded_payload_symbols = checked_add_u64(
            self.stats.embedded_payload_symbols,
            embedded.payload_symbols,
        )?;
        self.stats.changed_pixels =
            checked_add_u64(self.stats.changed_pixels, embedded.changed_pixels)?;
        Ok(self.stats)
    }

    pub fn finish(&self) -> Result<PlatformEmbedStats, PlatformEmbedError> {
        if self
            .bootstrap_coverage
            .iter()
            .any(|value| *value != self.bootstrap.symbols_per_lane())
            || self
                .payload_coverage
                .iter()
                .any(|value| *value != self.payload.symbols_per_lane())
        {
            return Err(PlatformEmbedError::InsufficientDuration);
        }
        Ok(self.stats)
    }

    pub fn required_padding_bytes(transport_bytes: usize) -> Result<usize, PlatformEmbedError> {
        if transport_bytes == 0 || transport_bytes > 64 * PAYLOAD_BUCKET_BYTES {
            return Err(PlatformEmbedError::ResourceLimit);
        }
        let padded = transport_bytes
            .div_ceil(PAYLOAD_BUCKET_BYTES)
            .checked_mul(PAYLOAD_BUCKET_BYTES)
            .ok_or(PlatformEmbedError::ResourceLimit)?;
        Ok(padded - transport_bytes)
    }
}

impl Drop for PlatformFrameEmbedSession {
    fn drop(&mut self) {
        self.locator_key.zeroize();
        if let Some(previous) = self.previous_luma.as_mut() {
            previous.zeroize();
        }
    }
}

fn embed_placement(
    luma: &mut [u8],
    geometry: LumaGeometry,
    scan: &super::luma_candidates::LumaCandidateScan,
    placement: &super::temporal_schedule::TemporalFramePlacement,
    bootstrap: &RobustVideoCodedFrame,
    payload: &RobustVideoCodedFrame,
) -> Result<PlacementEmbedStats, PlatformEmbedError> {
    let bootstrap = embed_stream(luma, geometry, scan, placement, bootstrap, true)?;
    let payload = embed_stream(luma, geometry, scan, placement, payload, false)?;
    Ok(PlacementEmbedStats {
        changed_pixels: checked_add_u64(bootstrap.changed_pixels, payload.changed_pixels)?,
        bootstrap_symbols: bootstrap.embedded_symbols,
        payload_symbols: payload.embedded_symbols,
    })
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct PlacementEmbedStats {
    changed_pixels: u64,
    bootstrap_symbols: u64,
    payload_symbols: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct StreamEmbedStats {
    changed_pixels: u64,
    embedded_symbols: u64,
}

fn embed_stream(
    luma: &mut [u8],
    geometry: LumaGeometry,
    scan: &super::luma_candidates::LumaCandidateScan,
    placement: &super::temporal_schedule::TemporalFramePlacement,
    coded: &RobustVideoCodedFrame,
    bootstrap_stream: bool,
) -> Result<StreamEmbedStats, PlatformEmbedError> {
    let (lane_index, start, count) = if bootstrap_stream {
        (
            placement.bootstrap_lane,
            placement.bootstrap_symbol_start,
            usize::from(placement.bootstrap_symbol_count),
        )
    } else {
        (
            placement.payload_lane,
            placement.payload_symbol_start,
            usize::from(placement.payload_symbol_count),
        )
    };
    let lane = coded
        .lane(lane_index)
        .ok_or(PlatformEmbedError::InvalidInput)?;
    let mut stats = StreamEmbedStats::default();
    for offset in 0..count {
        let signal_index = if bootstrap_stream {
            placement.candidates.bootstrap_candidate(offset)
        } else {
            placement.candidates.payload_candidate(offset)
        }
        .ok_or(PlatformEmbedError::InsufficientCandidates)?;
        let Some(candidate_index) = scan.candidate_index_for_signal_index(signal_index as usize)
        else {
            continue;
        };
        let result = embed_luma_symbol(
            LumaPlaneMut::new(geometry.width, geometry.height, geometry.stride, luma),
            scan,
            candidate_index,
            lane[start + offset],
        )?;
        stats.changed_pixels = checked_add_u64(
            stats.changed_pixels,
            result.distortion.changed_pixels.into(),
        )?;
        stats.embedded_symbols = checked_add_u64(stats.embedded_symbols, 1)?;
    }
    Ok(stats)
}

fn record_coverage<const N: usize>(
    coverage: &mut [usize; N],
    lane: u8,
    start: usize,
    count: u16,
) -> Result<(), PlatformEmbedError> {
    if count == 0 {
        return Ok(());
    }
    let entry = coverage
        .get_mut(usize::from(lane))
        .ok_or(PlatformEmbedError::InvalidInput)?;
    if start != *entry {
        return Err(PlatformEmbedError::InvalidInput);
    }
    *entry = entry
        .checked_add(usize::from(count))
        .ok_or(PlatformEmbedError::ResourceLimit)?;
    Ok(())
}

fn validate_geometry(width: u32, height: u32, stride: usize) -> Result<(), PlatformEmbedError> {
    if width == 0 || height == 0 || stride < width as usize {
        return Err(PlatformEmbedError::InvalidInput);
    }
    let minimum = (height as usize)
        .checked_mul(stride)
        .ok_or(PlatformEmbedError::ResourceLimit)?;
    validate_luma_length(height, stride, minimum)
}

fn validate_luma_length(
    height: u32,
    stride: usize,
    length: usize,
) -> Result<(), PlatformEmbedError> {
    let required = (height as usize)
        .checked_mul(stride)
        .ok_or(PlatformEmbedError::ResourceLimit)?;
    if length != required {
        return Err(PlatformEmbedError::InvalidInput);
    }
    Ok(())
}

fn checked_add_u32(left: u32, right: u32) -> Result<u32, PlatformEmbedError> {
    left.checked_add(right)
        .ok_or(PlatformEmbedError::ResourceLimit)
}

fn checked_add_u64(left: u64, right: u64) -> Result<u64, PlatformEmbedError> {
    left.checked_add(right)
        .ok_or(PlatformEmbedError::ResourceLimit)
}

impl From<LumaCandidateError> for PlatformEmbedError {
    fn from(error: LumaCandidateError) -> Self {
        match error {
            LumaCandidateError::ResourceLimit | LumaCandidateError::CounterOverflow => {
                Self::ResourceLimit
            }
            _ => Self::InvalidInput,
        }
    }
}

impl From<LumaQimError> for PlatformEmbedError {
    fn from(error: LumaQimError) -> Self {
        match error {
            LumaQimError::ResourceLimit => Self::ResourceLimit,
            LumaQimError::CandidateOutOfRange => Self::InsufficientCandidates,
            LumaQimError::SignalUnstable | LumaQimError::DistortionBudget => Self::SignalFailure,
            _ => Self::InvalidInput,
        }
    }
}

impl From<TemporalScheduleError> for PlatformEmbedError {
    fn from(error: TemporalScheduleError) -> Self {
        match error {
            TemporalScheduleError::ResourceLimit => Self::ResourceLimit,
            TemporalScheduleError::InsufficientCandidates => Self::InsufficientCandidates,
            TemporalScheduleError::InsufficientDuration => Self::InsufficientDuration,
            TemporalScheduleError::InvalidInput => Self::InvalidInput,
        }
    }
}

impl From<RobustVideoEccError> for PlatformEmbedError {
    fn from(error: RobustVideoEccError) -> Self {
        match error {
            RobustVideoEccError::ResourceLimit => Self::ResourceLimit,
            RobustVideoEccError::DependencyFailure => Self::DependencyFailure,
            _ => Self::InvalidInput,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video::luma_qim::extract_luma_symbol;
    use crate::robust_video::temporal_merge::{
        TemporalFrameObservation, recover_bootstrap_from_temporal_observations,
        recover_payload_from_temporal_observations,
    };
    use crate::robust_video::temporal_schedule::TEMPORAL_SLOT_MICROS;

    const WIDTH: u32 = 640;
    const HEIGHT: u32 = 480;
    const STRIDE: usize = WIDTH as usize;
    const FRAME_COUNT: u32 = 240;
    const ORIGIN: u64 = TEMPORAL_SLOT_MICROS;
    const SESSION_ID: [u8; SESSION_ID_BYTES] = [0x31; SESSION_ID_BYTES];
    const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x42; LOCATOR_DESCRIPTOR_BYTES];
    const LOCATOR_KEY: [u8; 32] = [0x53; 32];

    struct OwnedObservation {
        frame_index: u32,
        pts_micros: u64,
        llrs: Vec<i16>,
    }

    impl OwnedObservation {
        fn borrowed(&self) -> TemporalFrameObservation<'_> {
            TemporalFrameObservation::new(self.frame_index, self.pts_micros, 4, &self.llrs)
        }
    }

    #[test]
    fn streaming_platform_frames_round_trip_through_signal_and_ecc() {
        let transport = vec![0xa7; 32];
        let padding = vec![0xb8; PlatformFrameEmbedSession::required_padding_bytes(32).unwrap()];
        let mut session = PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width: WIDTH,
            height: HEIGHT,
            stride: STRIDE,
            session_id: &SESSION_ID,
            locator_descriptor: &LOCATOR,
            locator_key: &LOCATOR_KEY,
            transport_block: &transport,
            padding: &padding,
        })
        .unwrap();
        let reference = textured_frame();
        let mut previous_output: Option<Vec<u8>> = None;
        let mut owned = Vec::new();
        for frame_index in 0..FRAME_COUNT {
            let pts = ORIGIN + u64::from(frame_index) * TEMPORAL_SLOT_MICROS;
            let mut frame = reference.clone();
            session.process_frame(pts, &mut frame).unwrap();
            let scan = scan_luma_candidates(
                LumaPlane::new(WIDTH, HEIGHT, STRIDE, &frame),
                previous_output
                    .as_deref()
                    .map(|previous| LumaPlane::new(WIDTH, HEIGHT, STRIDE, previous)),
            )
            .unwrap();
            previous_output = Some(frame.clone());
            if scan.candidates().is_empty() {
                continue;
            }
            let llrs = (0..scan.candidates().len())
                .map(|index| {
                    extract_luma_symbol(&frame, WIDTH, HEIGHT, STRIDE, &scan, index)
                        .unwrap()
                        .llr
                })
                .collect();
            owned.push(OwnedObservation {
                frame_index: frame_index + 1,
                pts_micros: pts,
                llrs,
            });
        }
        let stats = session.finish().unwrap();
        assert_eq!(stats.input_frames, FRAME_COUNT);
        assert!(stats.embedded_frames > 0);
        assert!(stats.changed_pixels > 0);
        let observations: Vec<_> = owned.iter().map(OwnedObservation::borrowed).collect();
        let bootstrap_symbols = session.bootstrap.symbols_per_lane();
        let signal_origin = ORIGIN + TEMPORAL_SLOT_MICROS;
        let recovered_bootstrap = recover_bootstrap_from_temporal_observations(
            &observations,
            signal_origin,
            bootstrap_symbols,
        )
        .unwrap();
        let recovered_payload = recover_payload_from_temporal_observations(
            &observations,
            signal_origin,
            recovered_bootstrap.phase_offset_micros,
            bootstrap_symbols,
            &recovered_bootstrap.recovered.bootstrap,
            &LOCATOR_KEY,
        )
        .unwrap();
        let authenticated = recovered_payload
            .authenticate(|bytes| {
                if bytes == transport {
                    Ok(bytes.to_vec())
                } else {
                    Err(())
                }
            })
            .unwrap();
        assert_eq!(authenticated.authenticated.payload, transport);
    }

    #[test]
    fn duplicate_canonical_slots_embed_without_advancing_coverage_twice() {
        let mut session = PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width: WIDTH,
            height: HEIGHT,
            stride: STRIDE,
            session_id: &SESSION_ID,
            locator_descriptor: &LOCATOR,
            locator_key: &LOCATOR_KEY,
            transport_block: &[0xa7; 32],
            padding: &[0xb8; PAYLOAD_BUCKET_BYTES - 32],
        })
        .unwrap();
        let reference = textured_frame();
        let mut last_frame = Vec::new();
        let mut stats = PlatformEmbedStats::default();
        for pts in [0, 33_333, 66_666, 99_999, 133_332] {
            last_frame = reference.clone();
            stats = session.process_frame(pts, &mut last_frame).unwrap();
        }
        assert_eq!(stats.input_frames, 5);
        assert_eq!(stats.embedded_frames, 4);
        assert_eq!(stats.duplicate_slot_frames, 1);
        assert_ne!(last_frame, reference);
        assert_eq!(
            session.finish(),
            Err(PlatformEmbedError::InsufficientDuration)
        );
    }

    #[test]
    fn frame_length_and_duration_fail_closed() {
        let mut session = PlatformFrameEmbedSession::new(PlatformEmbedInput {
            width: WIDTH,
            height: HEIGHT,
            stride: STRIDE,
            session_id: &SESSION_ID,
            locator_descriptor: &LOCATOR,
            locator_key: &LOCATOR_KEY,
            transport_block: &[0xa7; 32],
            padding: &[0xb8; PAYLOAD_BUCKET_BYTES - 32],
        })
        .unwrap();
        assert_eq!(
            session.process_frame(ORIGIN, &mut [0_u8; 16]),
            Err(PlatformEmbedError::InvalidInput)
        );
        assert_eq!(
            session.finish(),
            Err(PlatformEmbedError::InsufficientDuration)
        );
    }

    fn textured_frame() -> Vec<u8> {
        let mut frame = vec![0_u8; STRIDE * HEIGHT as usize];
        for y in 0..HEIGHT as usize {
            for x in 0..WIDTH as usize {
                let tile = ((x / 4) + (y / 4)) & 1;
                frame[y * STRIDE + x] = if tile == 0 { 80 } else { 176 };
            }
        }
        frame
    }
}
