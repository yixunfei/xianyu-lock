//! Deterministic raw-luma damage matrix for robust-video profile 1.
//!
//! These QA fixtures exercise the signal core without claiming to emulate a
//! particular codec, platform pixel buffer, or independent transcode tool.

use super::luma_candidates::{LumaCandidateScan, LumaPlane, scan_luma_candidates};
use super::luma_qim::{LumaPlaneMut, embed_luma_symbol, extract_luma_symbol};
use super::temporal_merge::{
    TemporalFrameObservation, assemble_temporal_lanes,
    recover_bootstrap_from_temporal_observations, recover_payload_from_temporal_observations,
};
use super::temporal_schedule::{
    TEMPORAL_SLOT_MICROS, TemporalFrameLayout, TemporalFramePlacement, plan_temporal_embedding,
};
use super::{
    RobustVideoCodedFrame, RobustVideoSignalErrorStats, compare_signal_symbols,
    encode_bootstrap_transport, encode_payload_transport,
};
use crate::robust_video_wire::{
    LOCATOR_DESCRIPTOR_BYTES, PAYLOAD_BUCKET_BYTES, PAYLOAD_HEADER_BYTES, RobustVideoBootstrap,
    SESSION_ID_BYTES, coded_symbols_per_lane_for_protected_bytes,
};

const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;
const STRIDE: usize = WIDTH as usize;
const FRAME_BYTES: usize = STRIDE * HEIGHT as usize;
const FRAME_COUNT: u32 = 240;
const CANDIDATES_PER_FRAME: u32 = 1_064;
const SIGNALS_PER_RAW_CASE: usize = 256;
const TIMELINE_ORIGIN_MICROS: u64 = TEMPORAL_SLOT_MICROS;
const SESSION_ID: [u8; SESSION_ID_BYTES] = [0x31; SESSION_ID_BYTES];
const LOCATOR: [u8; LOCATOR_DESCRIPTOR_BYTES] = [0x42; LOCATOR_DESCRIPTOR_BYTES];
const LOCATOR_KEY: [u8; 32] = [0x53; 32];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RawFrameDamage {
    None,
    Quantize4,
    Resize75,
    CodecLike,
    Combined,
}

impl RawFrameDamage {
    fn apply(self, frame: &[u8]) -> Vec<u8> {
        match self {
            Self::None => frame.to_vec(),
            Self::Quantize4 => quantize_luma(frame, 4),
            Self::Resize75 => resize_75_percent_round_trip(frame),
            Self::CodecLike => codec_like_damage(frame),
            Self::Combined => {
                let resized = resize_75_percent_round_trip(frame);
                let attenuated = codec_like_damage(&resized);
                quantize_luma(&attenuated, 2)
            }
        }
    }
}

#[derive(Debug)]
struct OwnedObservation {
    source_frame_index: u32,
    pts_micros: u64,
    llrs: Vec<i16>,
}

impl OwnedObservation {
    fn borrowed(&self) -> TemporalFrameObservation<'_> {
        TemporalFrameObservation::new(self.source_frame_index, self.pts_micros, 4, &self.llrs)
    }
}

#[derive(Debug)]
struct EndToEndReport {
    signal_stats: RobustVideoSignalErrorStats,
    observed_frames: usize,
    dropped_frames: usize,
    authenticated_payload: Vec<u8>,
}

fn textured_frame() -> Vec<u8> {
    let mut frame = vec![0_u8; FRAME_BYTES];
    for y in 0..HEIGHT as usize {
        for x in 0..WIDTH as usize {
            let tile = ((x / 4) + (y / 4)) & 1;
            frame[y * STRIDE + x] = if tile == 0 { 80 } else { 176 };
        }
    }
    frame
}

fn scan(current: &[u8], previous: &[u8]) -> LumaCandidateScan {
    scan_luma_candidates(
        LumaPlane::new(WIDTH, HEIGHT, STRIDE, current),
        Some(LumaPlane::new(WIDTH, HEIGHT, STRIDE, previous)),
    )
    .expect("deterministic fixture geometry must scan")
}

fn raw_damage_stats(damage: RawFrameDamage) -> (RobustVideoSignalErrorStats, u16) {
    let reference = textured_frame();
    let source_scan = scan(&reference, &reference);
    assert_eq!(
        source_scan.candidates().len(),
        CANDIDATES_PER_FRAME as usize
    );
    let expected: Vec<u8> = (0..SIGNALS_PER_RAW_CASE)
        .map(|index| ((index * 37 + 11) & 1) as u8)
        .collect();
    let mut embedded = reference.clone();
    for (index, &bit) in expected.iter().enumerate() {
        embed_luma_symbol(
            LumaPlaneMut::new(WIDTH, HEIGHT, STRIDE, &mut embedded),
            &source_scan,
            index,
            bit,
        )
        .expect("fixture signal must embed");
    }
    let damaged_reference = damage.apply(&reference);
    let damaged = damage.apply(&embedded);
    let reveal_scan = scan(&damaged, &damaged_reference);
    assert_eq!(
        reveal_scan.candidates().len(),
        CANDIDATES_PER_FRAME as usize
    );
    let observed: Vec<i16> = (0..SIGNALS_PER_RAW_CASE)
        .map(|index| {
            extract_luma_symbol(&damaged, WIDTH, HEIGHT, STRIDE, &reveal_scan, index)
                .expect("damaged fixture signal must extract")
                .llr
        })
        .collect();
    let minimum_absolute_llr = observed
        .iter()
        .map(|value| value.unsigned_abs())
        .min()
        .unwrap();
    (
        compare_signal_symbols(&expected, &observed).expect("bounded fixture stats"),
        minimum_absolute_llr,
    )
}

fn quantize_luma(frame: &[u8], step: u16) -> Vec<u8> {
    frame
        .iter()
        .map(|&sample| {
            let rounded = (u16::from(sample) + step / 2) / step * step;
            rounded.min(u16::from(u8::MAX)) as u8
        })
        .collect()
}

fn codec_like_damage(frame: &[u8]) -> Vec<u8> {
    let mut output = frame.to_vec();
    for block_y in (0..HEIGHT as usize).step_by(8) {
        for block_x in (0..WIDTH as usize).step_by(8) {
            attenuate_block(frame, &mut output, block_x, block_y);
        }
    }
    output
}

fn attenuate_block(input: &[u8], output: &mut [u8], origin_x: usize, origin_y: usize) {
    let mut sum = 0_u32;
    for y in 0..8 {
        for x in 0..8 {
            sum += u32::from(input[(origin_y + y) * STRIDE + origin_x + x]);
        }
    }
    let mean = ((sum + 32) / 64) as i32;
    for y in 0..8 {
        for x in 0..8 {
            let index = (origin_y + y) * STRIDE + origin_x + x;
            let residual = i32::from(input[index]) - mean;
            let attenuated = mean + round_ratio(residual * 15, 16);
            let noise = if ((origin_x + x) * 17 + (origin_y + y) * 31) & 1 == 0 {
                -1
            } else {
                1
            };
            output[index] = (attenuated + noise).clamp(0, 255) as u8;
        }
    }
}

fn resize_75_percent_round_trip(frame: &[u8]) -> Vec<u8> {
    const SCALED_WIDTH: usize = WIDTH as usize * 3 / 4;
    const SCALED_HEIGHT: usize = HEIGHT as usize * 3 / 4;
    let down = resize_bilinear(
        frame,
        WIDTH as usize,
        HEIGHT as usize,
        SCALED_WIDTH,
        SCALED_HEIGHT,
    );
    resize_bilinear(
        &down,
        SCALED_WIDTH,
        SCALED_HEIGHT,
        WIDTH as usize,
        HEIGHT as usize,
    )
}

fn resize_bilinear(
    input: &[u8],
    source_width: usize,
    source_height: usize,
    target_width: usize,
    target_height: usize,
) -> Vec<u8> {
    let mut output = vec![0_u8; target_width * target_height];
    for target_y in 0..target_height {
        let (y0, y1, wy) = interpolation_axis(target_y, source_height, target_height);
        for target_x in 0..target_width {
            let (x0, x1, wx) = interpolation_axis(target_x, source_width, target_width);
            let top = lerp_u8(
                input[y0 * source_width + x0],
                input[y0 * source_width + x1],
                wx,
            );
            let bottom = lerp_u8(
                input[y1 * source_width + x0],
                input[y1 * source_width + x1],
                wx,
            );
            output[target_y * target_width + target_x] = lerp_u8(top, bottom, wy);
        }
    }
    output
}

fn interpolation_axis(target: usize, source_len: usize, target_len: usize) -> (usize, usize, u16) {
    let scaled_center = (2 * target + 1) * source_len;
    let denominator = 2 * target_len;
    if scaled_center <= target_len {
        return (0, 0, 0);
    }
    let numerator = scaled_center - target_len;
    let lower = numerator / denominator;
    let remainder = numerator % denominator;
    let upper = (lower + 1).min(source_len - 1);
    let weight = ((remainder * 256 + denominator / 2) / denominator) as u16;
    (lower.min(source_len - 1), upper, weight)
}

fn lerp_u8(left: u8, right: u8, weight: u16) -> u8 {
    let inverse = 256_u32 - u32::from(weight);
    let value = u32::from(left) * inverse + u32::from(right) * u32::from(weight);
    ((value + 128) / 256) as u8
}

fn round_ratio(numerator: i32, denominator: i32) -> i32 {
    if numerator >= 0 {
        (numerator + denominator / 2) / denominator
    } else {
        (numerator - denominator / 2) / denominator
    }
}

fn bootstrap() -> RobustVideoBootstrap {
    RobustVideoBootstrap {
        session_id: SESSION_ID,
        locator_descriptor: LOCATOR,
        protected_frame_bytes: (PAYLOAD_HEADER_BYTES + PAYLOAD_BUCKET_BYTES + 16) as u32,
    }
}

fn frame_layouts() -> Vec<TemporalFrameLayout> {
    (0..FRAME_COUNT)
        .map(|slot| {
            TemporalFrameLayout::new(
                slot + 1,
                TIMELINE_ORIGIN_MICROS + u64::from(slot) * TEMPORAL_SLOT_MICROS,
                CANDIDATES_PER_FRAME,
            )
        })
        .collect()
}

fn embed_placement(
    frame: &mut [u8],
    scan: &LumaCandidateScan,
    placement: &TemporalFramePlacement,
    bootstrap_frame: &RobustVideoCodedFrame,
    payload_frame: &RobustVideoCodedFrame,
) {
    embed_stream(frame, scan, placement, bootstrap_frame, true);
    embed_stream(frame, scan, placement, payload_frame, false);
}

fn embed_stream(
    frame: &mut [u8],
    scan: &LumaCandidateScan,
    placement: &TemporalFramePlacement,
    coded: &RobustVideoCodedFrame,
    bootstrap_stream: bool,
) {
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
    let lane = coded.lane(lane_index).expect("scheduled lane exists");
    for offset in 0..count {
        let candidate = if bootstrap_stream {
            placement.candidates.bootstrap_candidate(offset)
        } else {
            placement.candidates.payload_candidate(offset)
        }
        .expect("scheduled candidate exists") as usize;
        embed_luma_symbol(
            LumaPlaneMut::new(WIDTH, HEIGHT, STRIDE, frame),
            scan,
            candidate,
            lane[start + offset],
        )
        .expect("scheduled signal must embed");
    }
}

fn extract_llrs(frame: &[u8], previous: &[u8]) -> Vec<i16> {
    let reveal_scan = scan(frame, previous);
    assert_eq!(
        reveal_scan.candidates().len(),
        CANDIDATES_PER_FRAME as usize
    );
    (0..CANDIDATES_PER_FRAME as usize)
        .map(|index| {
            extract_luma_symbol(frame, WIDTH, HEIGHT, STRIDE, &reveal_scan, index)
                .expect("scheduled signal must extract")
                .llr
        })
        .collect()
}

fn make_observations(
    damage: RawFrameDamage,
    bootstrap_frame: &RobustVideoCodedFrame,
    payload_frame: &RobustVideoCodedFrame,
) -> (Vec<OwnedObservation>, usize) {
    let reference = textured_frame();
    let source_scan = scan(&reference, &reference);
    let plan = plan_temporal_embedding(
        &frame_layouts(),
        TIMELINE_ORIGIN_MICROS,
        bootstrap_frame.symbols_per_lane(),
        payload_frame.symbols_per_lane(),
        &LOCATOR_KEY,
    )
    .expect("ten-second fixture must cover every coded lane");
    let mut previous = damage.apply(&reference);
    let mut observations = Vec::with_capacity(plan.placements.len());
    let mut dropped = 0_usize;
    for placement in plan.placements {
        let mut frame = reference.clone();
        embed_placement(
            &mut frame,
            &source_scan,
            &placement,
            bootstrap_frame,
            payload_frame,
        );
        let damaged = damage.apply(&frame);
        if placement.slot_index % 5 == 0 {
            dropped += 1;
            continue;
        }
        let llrs = extract_llrs(&damaged, &previous);
        previous = damaged;
        observations.push(OwnedObservation {
            source_frame_index: placement.source_frame_index,
            pts_micros: placement.pts_micros,
            llrs,
        });
    }
    (observations, dropped)
}

fn expected_and_observed_symbols(
    bootstrap_frame: &RobustVideoCodedFrame,
    payload_frame: &RobustVideoCodedFrame,
    observations: &[TemporalFrameObservation<'_>],
) -> (Vec<u8>, Vec<i16>) {
    let assembly = assemble_temporal_lanes(
        observations,
        TIMELINE_ORIGIN_MICROS,
        0,
        bootstrap_frame.symbols_per_lane(),
        payload_frame.symbols_per_lane(),
        &LOCATOR_KEY,
    )
    .expect("damaged observations must assemble");
    let mut expected = Vec::new();
    let mut observed = Vec::new();
    for (lane_index, lane) in assembly.bootstrap_lanes.iter().enumerate() {
        expected.extend_from_slice(bootstrap_frame.lane(lane_index as u8).unwrap());
        observed.extend_from_slice(&lane.llrs);
    }
    for (lane_index, lane) in assembly.payload_lanes.iter().enumerate() {
        expected.extend_from_slice(payload_frame.lane(lane_index as u8).unwrap());
        observed.extend_from_slice(&lane.llrs);
    }
    (expected, observed)
}

fn run_end_to_end_combined() -> EndToEndReport {
    let expected_payload = vec![0xa7; 32];
    let bootstrap_frame = encode_bootstrap_transport(&bootstrap()).unwrap();
    let payload_frame = encode_payload_transport(
        &SESSION_ID,
        &LOCATOR,
        &LOCATOR_KEY,
        &expected_payload,
        &[0xb8; PAYLOAD_BUCKET_BYTES - 32],
    )
    .unwrap();
    assert_eq!(
        payload_frame.symbols_per_lane(),
        coded_symbols_per_lane_for_protected_bytes(bootstrap().protected_frame_bytes as usize)
            .unwrap() as usize
    );
    let (owned, dropped_frames) =
        make_observations(RawFrameDamage::Combined, &bootstrap_frame, &payload_frame);
    let observations: Vec<_> = owned.iter().map(OwnedObservation::borrowed).collect();
    let (expected, observed) =
        expected_and_observed_symbols(&bootstrap_frame, &payload_frame, &observations);
    let signal_stats = compare_signal_symbols(&expected, &observed).unwrap();
    let recovered_bootstrap = recover_bootstrap_from_temporal_observations(
        &observations,
        TIMELINE_ORIGIN_MICROS,
        bootstrap_frame.symbols_per_lane(),
    )
    .expect("combined damage must retain bootstrap");
    let recovered_payload = recover_payload_from_temporal_observations(
        &observations,
        TIMELINE_ORIGIN_MICROS,
        recovered_bootstrap.phase_offset_micros,
        bootstrap_frame.symbols_per_lane(),
        &recovered_bootstrap.recovered.bootstrap,
        &LOCATOR_KEY,
    )
    .expect("combined damage must retain protected payload");
    let authenticated = recovered_payload
        .authenticate(|bytes| {
            if bytes == expected_payload {
                Ok(bytes.to_vec())
            } else {
                Err(())
            }
        })
        .expect("only the matching transport may cross the authentication boundary");
    EndToEndReport {
        signal_stats,
        observed_frames: observations.len(),
        dropped_frames,
        authenticated_payload: authenticated.authenticated.payload,
    }
}

#[test]
fn deterministic_raw_frame_damage_matrix_has_stable_signal_statistics() {
    let actual = [
        RawFrameDamage::None,
        RawFrameDamage::Quantize4,
        RawFrameDamage::Resize75,
        RawFrameDamage::CodecLike,
        RawFrameDamage::Combined,
    ]
    .map(|damage| {
        let (stats, minimum_llr) = raw_damage_stats(damage);
        assert_eq!(
            (
                stats.total_symbols,
                stats.observed_symbols,
                stats.unknown_symbols,
                stats.hard_errors,
                stats.hard_ber_ppm,
                stats.erasure_rate_ppm,
            ),
            (SIGNALS_PER_RAW_CASE, SIGNALS_PER_RAW_CASE, 0, 0, Some(0), 0),
            "{damage:?}"
        );
        (damage, stats.mean_absolute_llr, minimum_llr)
    });
    assert_eq!(
        actual,
        [
            (RawFrameDamage::None, 4_096, 4_096),
            (RawFrameDamage::Quantize4, 4_096, 4_096),
            (RawFrameDamage::Resize75, 3_011, 1_962),
            (RawFrameDamage::CodecLike, 3_818, 3_541),
            (RawFrameDamage::Combined, 2_818, 1_578),
        ]
    );
}

#[test]
fn combined_damage_and_fixed_frame_drops_recover_only_after_authentication() {
    let report = run_end_to_end_combined();
    assert_eq!(report.observed_frames, 164);
    assert_eq!(report.dropped_frames, 42);
    assert_eq!(report.authenticated_payload, vec![0xa7; 32]);
    assert_eq!(
        report.signal_stats,
        RobustVideoSignalErrorStats {
            total_symbols: 48_468,
            observed_symbols: 38_652,
            unknown_symbols: 9_816,
            hard_errors: 0,
            hard_ber_ppm: Some(0),
            erasure_rate_ppm: 202_525,
            mean_absolute_llr: 3_088,
        }
    );
}
