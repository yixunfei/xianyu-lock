//! Streaming platform-frame reveal session for robust-video profile 1.

use super::luma_candidates::{LumaFrameDisposition, LumaPlane, scan_luma_candidates};
use super::luma_qim::extract_luma_symbol;
use super::temporal_merge::{
    TemporalAuthenticatedPayload, TemporalFrameObservation, TemporalPayloadRecovery,
    recover_bootstrap_from_temporal_observations, recover_payload_from_temporal_observations,
};
use super::{RobustVideoEccError, RobustVideoPublicError, bootstrap_symbols_per_lane};
use zeroize::Zeroize;

const MAX_OBSERVATION_FRAMES: usize = 4_096;
const MAX_OBSERVATION_LLRS: usize = 64 * 1024 * 1024;
const DEFAULT_QUALITY_WEIGHT: u8 = 4;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PlatformRevealStats {
    pub input_frames: u32,
    pub observed_frames: u32,
    pub candidate_symbols: u64,
}

struct OwnedObservation {
    source_frame_index: u32,
    pts_micros: u64,
    llrs: Vec<i16>,
}

impl OwnedObservation {
    fn borrowed(&self) -> TemporalFrameObservation<'_> {
        TemporalFrameObservation::new(
            self.source_frame_index,
            self.pts_micros,
            DEFAULT_QUALITY_WEIGHT,
            &self.llrs,
        )
    }
}

impl Drop for OwnedObservation {
    fn drop(&mut self) {
        self.llrs.zeroize();
    }
}

pub struct PlatformFrameRevealSession {
    width: u32,
    height: u32,
    stride: usize,
    locator_key: [u8; 32],
    previous_luma: Option<Vec<u8>>,
    timeline_origin_micros: Option<u64>,
    observations: Vec<OwnedObservation>,
    observation_llrs: usize,
    stats: PlatformRevealStats,
}

pub(crate) struct DeferredPlatformReveal {
    recovery: TemporalPayloadRecovery,
    pub stats: PlatformRevealStats,
}

impl DeferredPlatformReveal {
    pub fn authenticate<T, E, F>(
        self,
        verifier: F,
    ) -> Result<TemporalAuthenticatedPayload<T>, RobustVideoPublicError>
    where
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        self.recovery.authenticate(verifier)
    }
}

impl PlatformFrameRevealSession {
    pub fn new(
        width: u32,
        height: u32,
        stride: usize,
        locator_key: &[u8; 32],
    ) -> Result<Self, RobustVideoPublicError> {
        validate_geometry(width, height, stride)?;
        Ok(Self {
            width,
            height,
            stride,
            locator_key: *locator_key,
            previous_luma: None,
            timeline_origin_micros: None,
            observations: Vec::new(),
            observation_llrs: 0,
            stats: PlatformRevealStats::default(),
        })
    }

    pub fn process_frame(
        &mut self,
        pts_micros: u64,
        luma: &[u8],
    ) -> Result<PlatformRevealStats, RobustVideoPublicError> {
        validate_luma_length(self.height, self.stride, luma.len())?;
        let default_origin = pts_micros
            .checked_add(super::temporal_schedule::TEMPORAL_SLOT_MICROS)
            .ok_or(RobustVideoPublicError::ResourceLimit)?;
        self.timeline_origin_micros.get_or_insert(default_origin);
        self.stats.input_frames = self
            .stats
            .input_frames
            .checked_add(1)
            .ok_or(RobustVideoPublicError::ResourceLimit)?;
        let scan = scan_luma_candidates(
            LumaPlane::new(self.width, self.height, self.stride, luma),
            self.previous_luma
                .as_deref()
                .map(|previous| LumaPlane::new(self.width, self.height, self.stride, previous)),
        )?;
        self.previous_luma = Some(luma.to_vec());
        if scan.disposition != LumaFrameDisposition::Scanned {
            return Ok(self.stats);
        }
        let signal_domain = usize::try_from(scan.signal_domain_count())
            .map_err(|_| RobustVideoPublicError::ResourceLimit)?;
        self.reserve_observation(signal_domain)?;
        let mut llrs = vec![0_i16; signal_domain];
        for candidate_index in 0..scan.candidates().len() {
            let signal_index = scan
                .signal_index_for_candidate(candidate_index)
                .ok_or(RobustVideoPublicError::InvalidCarrier)?;
            llrs[signal_index] = extract_luma_symbol(
                luma,
                self.width,
                self.height,
                self.stride,
                &scan,
                candidate_index,
            )
            .map_err(RobustVideoPublicError::from)?
            .llr;
        }
        self.observations.push(OwnedObservation {
            source_frame_index: self.stats.input_frames,
            pts_micros,
            llrs,
        });
        self.stats.observed_frames = self
            .stats
            .observed_frames
            .checked_add(1)
            .ok_or(RobustVideoPublicError::ResourceLimit)?;
        self.stats.candidate_symbols = self
            .stats
            .candidate_symbols
            .checked_add(scan.candidate_symbol_count())
            .ok_or(RobustVideoPublicError::ResourceLimit)?;
        Ok(self.stats)
    }

    pub fn finish<T, E, F>(
        self,
        verifier: F,
    ) -> Result<TemporalAuthenticatedPayload<T>, RobustVideoPublicError>
    where
        F: FnOnce(&[u8]) -> Result<T, E>,
    {
        self.recover()?.authenticate(verifier)
    }

    pub(crate) fn recover(self) -> Result<DeferredPlatformReveal, RobustVideoPublicError> {
        let origin = self
            .timeline_origin_micros
            .ok_or(RobustVideoPublicError::PayloadUnavailable)?;
        let observations: Vec<_> = self
            .observations
            .iter()
            .map(OwnedObservation::borrowed)
            .collect();
        let bootstrap_symbols = bootstrap_symbols_per_lane().map_err(map_ecc_error)?;
        let bootstrap =
            recover_bootstrap_from_temporal_observations(&observations, origin, bootstrap_symbols)?;
        let recovery = recover_payload_from_temporal_observations(
            &observations,
            origin,
            bootstrap.phase_offset_micros,
            bootstrap_symbols,
            &bootstrap.recovered.bootstrap,
            &self.locator_key,
        )?;
        Ok(DeferredPlatformReveal {
            recovery,
            stats: self.stats,
        })
    }

    fn reserve_observation(
        &mut self,
        candidate_count: usize,
    ) -> Result<(), RobustVideoPublicError> {
        if self.observations.len() >= MAX_OBSERVATION_FRAMES {
            return Err(RobustVideoPublicError::ResourceLimit);
        }
        self.observation_llrs = self
            .observation_llrs
            .checked_add(candidate_count)
            .filter(|count| *count <= MAX_OBSERVATION_LLRS)
            .ok_or(RobustVideoPublicError::ResourceLimit)?;
        Ok(())
    }
}

impl Drop for PlatformFrameRevealSession {
    fn drop(&mut self) {
        self.locator_key.zeroize();
        if let Some(previous) = self.previous_luma.as_mut() {
            previous.zeroize();
        }
    }
}

fn validate_geometry(width: u32, height: u32, stride: usize) -> Result<(), RobustVideoPublicError> {
    if width == 0 || height == 0 || stride < width as usize {
        return Err(RobustVideoPublicError::InvalidCarrier);
    }
    let length = (height as usize)
        .checked_mul(stride)
        .ok_or(RobustVideoPublicError::ResourceLimit)?;
    validate_luma_length(height, stride, length)
}

fn validate_luma_length(
    height: u32,
    stride: usize,
    length: usize,
) -> Result<(), RobustVideoPublicError> {
    let required = (height as usize)
        .checked_mul(stride)
        .ok_or(RobustVideoPublicError::ResourceLimit)?;
    if length != required {
        return Err(RobustVideoPublicError::InvalidCarrier);
    }
    Ok(())
}

fn map_ecc_error(error: RobustVideoEccError) -> RobustVideoPublicError {
    match error {
        RobustVideoEccError::ResourceLimit => RobustVideoPublicError::ResourceLimit,
        _ => RobustVideoPublicError::PayloadUnavailable,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::robust_video::platform_embed::{PlatformEmbedInput, PlatformFrameEmbedSession};
    use crate::robust_video::temporal_schedule::TEMPORAL_SLOT_MICROS;
    use crate::robust_video_wire::{LOCATOR_DESCRIPTOR_BYTES, SESSION_ID_BYTES};

    const WIDTH: u32 = 640;
    const HEIGHT: u32 = 480;
    const STRIDE: usize = WIDTH as usize;
    const FRAME_COUNT: u32 = 240;
    const SESSION_ID: [u8; SESSION_ID_BYTES] = [0x31; SESSION_ID_BYTES];
    const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x42; LOCATOR_DESCRIPTOR_BYTES];
    const LOCATOR_KEY: [u8; 32] = [0x53; 32];

    #[test]
    fn streaming_pixels_reveal_only_after_verifier_accepts() {
        let transport = vec![0xa7; 32];
        let padding =
            vec![0xb8; PlatformFrameEmbedSession::required_padding_bytes(transport.len()).unwrap()];
        let mut embed = PlatformFrameEmbedSession::new(PlatformEmbedInput {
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
        let mut reveal =
            PlatformFrameRevealSession::new(WIDTH, HEIGHT, STRIDE, &LOCATOR_KEY).unwrap();
        for frame_index in 0..FRAME_COUNT {
            let pts = u64::from(frame_index + 1) * TEMPORAL_SLOT_MICROS;
            let mut frame = textured_frame();
            embed.process_frame(pts, &mut frame).unwrap();
            reveal.process_frame(pts, &frame).unwrap();
        }
        embed.finish().unwrap();
        let recovered = reveal
            .finish(|bytes| {
                if bytes == transport {
                    Ok(bytes.to_vec())
                } else {
                    Err(())
                }
            })
            .unwrap();
        assert_eq!(recovered.authenticated.payload, transport);
    }

    #[test]
    fn invalid_frames_and_wrong_key_fail_closed() {
        assert_eq!(
            PlatformFrameRevealSession::new(0, HEIGHT, STRIDE, &LOCATOR_KEY).err(),
            Some(RobustVideoPublicError::InvalidCarrier)
        );
        let mut reveal =
            PlatformFrameRevealSession::new(WIDTH, HEIGHT, STRIDE, &[0x99; 32]).unwrap();
        assert_eq!(
            reveal.process_frame(1, &[0_u8; 16]),
            Err(RobustVideoPublicError::InvalidCarrier)
        );
        assert_eq!(
            reveal.finish::<Vec<u8>, (), _>(|bytes| Ok(bytes.to_vec())),
            Err(RobustVideoPublicError::PayloadUnavailable)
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
