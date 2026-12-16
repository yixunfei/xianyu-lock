use std::env;
use std::fs::File;
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

use cipher_vault_crypto_core::robust_video::luma_candidates::{
    LumaCandidateScan, LumaPlane, scan_luma_candidates,
};
use cipher_vault_crypto_core::robust_video::luma_qim::extract_luma_symbol;
use cipher_vault_crypto_core::robust_video::platform_embed::{
    PlatformEmbedInput, PlatformFrameEmbedSession,
};
use cipher_vault_crypto_core::robust_video::platform_reveal::PlatformFrameRevealSession;
use cipher_vault_crypto_core::robust_video::temporal_merge::TEMPORAL_PHASE_HYPOTHESES;
use cipher_vault_crypto_core::robust_video::temporal_schedule::{
    TEMPORAL_SLOT_MICROS, TemporalFramePlacement, placement_for_slot, temporal_slot,
};
use cipher_vault_crypto_core::robust_video::{
    bootstrap_symbols_per_lane, encode_bootstrap_transport, encode_payload_transport,
};
use cipher_vault_crypto_core::robust_video_wire::RobustVideoBootstrap;

const WIDTH: u32 = 640;
const HEIGHT: u32 = 480;
const STRIDE: usize = WIDTH as usize;
const LUMA_BYTES: usize = STRIDE * HEIGHT as usize;
const CHROMA_BYTES: usize = LUMA_BYTES / 4;
const FRAME_BYTES: usize = LUMA_BYTES + 2 * CHROMA_BYTES;
const SESSION_ID: [u8; 16] = [0x31; 16];
const LOCATOR: [u8; 23] = [0x42; 23];
const LOCATOR_KEY: [u8; 32] = [0x53; 32];
const TRANSPORT: [u8; 32] = [0xa7; 32];

fn main() {
    if let Err(error) = run(env::args().skip(1).collect()) {
        eprintln!("{error}");
        std::process::exit(1);
    }
}

fn run(arguments: Vec<String>) -> Result<(), String> {
    match arguments.as_slice() {
        [command, output, reference, fps] if command == "embed" => {
            embed(Path::new(output), Path::new(reference), parse_fps(fps)?)
        }
        [command, input, fps] if command == "reveal" => {
            reveal(Path::new(input), parse_fps(fps)?)
        }
        [command, input, fps] if command == "score" => score(Path::new(input), parse_fps(fps)?),
        [command, reference, attacked, fps] if command == "compare" => compare(
            Path::new(reference),
            Path::new(attacked),
            parse_fps(fps)?,
        ),
        _ => Err(
            "usage: steganography_robust_video_fixture embed <output.yuv> <reference.yuv> <fps> | reveal <input.yuv> <fps>"
                .to_owned(),
        ),
    }
}

fn score(input: &Path, fps: u32) -> Result<(), String> {
    let padding = vec![
        0xb8;
        PlatformFrameEmbedSession::required_padding_bytes(TRANSPORT.len())
            .map_err(debug_error)?
    ];
    let payload =
        encode_payload_transport(&SESSION_ID, &LOCATOR, &LOCATOR_KEY, &TRANSPORT, &padding)
            .map_err(debug_error)?;
    let protected_frame_bytes = u32::try_from(TRANSPORT.len() + padding.len() + 48)
        .map_err(|_| "protected frame length exceeds fixture limits".to_owned())?;
    let bootstrap = encode_bootstrap_transport(&RobustVideoBootstrap {
        session_id: SESSION_ID,
        locator_descriptor: LOCATOR,
        protected_frame_bytes,
    })
    .map_err(debug_error)?;
    for phase in TEMPORAL_PHASE_HYPOTHESES {
        match score_phase(input, fps, phase, &bootstrap, &payload) {
            Ok((symbols, errors, erasures)) => println!(
                "{{\"operation\":\"score\",\"phaseMicros\":{phase},\"symbols\":{symbols},\"errors\":{errors},\"erasures\":{erasures},\"berPpm\":{}}}",
                errors * 1_000_000 / symbols.max(1)
            ),
            Err(error) => println!(
                "{{\"operation\":\"score\",\"phaseMicros\":{phase},\"unavailable\":\"{error}\"}}"
            ),
        }
    }
    Ok(())
}

fn score_phase(
    input: &Path,
    fps: u32,
    phase: i32,
    bootstrap: &cipher_vault_crypto_core::robust_video::RobustVideoCodedFrame,
    payload: &cipher_vault_crypto_core::robust_video::RobustVideoCodedFrame,
) -> Result<(u64, u64, u64), String> {
    let mut reader = open_yuv(input)?;
    let mut frame = vec![0_u8; FRAME_BYTES];
    let mut previous: Option<Vec<u8>> = None;
    let mut origin = None;
    let mut totals = (0_u64, 0_u64, 0_u64);
    for index in 0..frame_count(input)? {
        reader.read_exact(&mut frame).map_err(io_error)?;
        let pts = frame_pts_micros(index, fps)?;
        let signal_origin = *origin.get_or_insert(
            pts.checked_add(TEMPORAL_SLOT_MICROS)
                .ok_or_else(|| "timeline origin overflow".to_owned())?,
        );
        let scan = scan_frame(&frame, previous.as_deref())?;
        previous = Some(frame[..LUMA_BYTES].to_vec());
        if scan.candidates().is_empty() {
            continue;
        }
        let (slot, _) = temporal_slot(pts, signal_origin, phase)
            .map_err(|error| format!("slot frame {index}: {error:?}"))?;
        let placement = placement_for_slot(
            index + 1,
            pts,
            slot,
            scan.signal_domain_count(),
            bootstrap.symbols_per_lane(),
            payload.symbols_per_lane(),
            &LOCATOR_KEY,
        )
        .map_err(|error| format!("placement frame {index} slot {slot}: {error:?}"))?;
        score_stream(
            &frame[..LUMA_BYTES],
            &scan,
            &placement,
            bootstrap,
            true,
            &mut totals,
        )
        .map_err(|error| format!("bootstrap frame {index} slot {slot}: {error}"))?;
        score_stream(
            &frame[..LUMA_BYTES],
            &scan,
            &placement,
            payload,
            false,
            &mut totals,
        )
        .map_err(|error| format!("payload frame {index} slot {slot}: {error}"))?;
    }
    Ok(totals)
}

fn score_stream(
    frame: &[u8],
    scan: &LumaCandidateScan,
    placement: &TemporalFramePlacement,
    coded: &cipher_vault_crypto_core::robust_video::RobustVideoCodedFrame,
    bootstrap: bool,
    totals: &mut (u64, u64, u64),
) -> Result<(), String> {
    let (lane, start, count) = if bootstrap {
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
    let expected = coded
        .lane(lane)
        .ok_or_else(|| "missing fixture lane".to_owned())?;
    for offset in 0..count {
        let signal_index = if bootstrap {
            placement.candidates.bootstrap_candidate(offset)
        } else {
            placement.candidates.payload_candidate(offset)
        }
        .ok_or_else(|| "missing fixture candidate".to_owned())? as usize;
        let observed = match scan.candidate_index_for_signal_index(signal_index) {
            Some(candidate_index) => {
                extract_luma_symbol(frame, WIDTH, HEIGHT, STRIDE, scan, candidate_index)
                    .map_err(debug_error)?
                    .llr
            }
            None => 0,
        };
        totals.0 += 1;
        totals.1 += u64::from(observed != 0 && (observed > 0) != (expected[start + offset] > 0));
        totals.2 += u64::from(observed == 0);
    }
    Ok(())
}

fn compare(reference: &Path, attacked: &Path, fps: u32) -> Result<(), String> {
    let mut reference_reader = open_yuv(reference)?;
    let mut attacked_reader = open_yuv(attacked)?;
    let frames = frame_count(reference)?;
    if frame_count(attacked)? != frames {
        return Err("comparison frame counts differ".to_owned());
    }
    let padding = vec![
        0xb8;
        PlatformFrameEmbedSession::required_padding_bytes(TRANSPORT.len())
            .map_err(debug_error)?
    ];
    let payload =
        encode_payload_transport(&SESSION_ID, &LOCATOR, &LOCATOR_KEY, &TRANSPORT, &padding)
            .map_err(debug_error)?;
    let bootstrap_symbols = bootstrap_symbols_per_lane().map_err(debug_error)?;
    let mut reference_frame = vec![0_u8; FRAME_BYTES];
    let mut attacked_frame = vec![0_u8; FRAME_BYTES];
    let mut previous_reference: Option<Vec<u8>> = None;
    let mut previous_attacked: Option<Vec<u8>> = None;
    let mut origin = None;
    let mut errors = 0_u64;
    let mut erasures = 0_u64;
    let mut symbols = 0_u64;
    let mut absolute_llr = 0_u64;
    let mut skipped_frames = 0_u32;
    let mut candidate_domain_mismatches = 0_u32;
    let mut block_errors = [0_u64; 4];
    let mut unanimous_block_flips = 0_u64;
    let mut errors_by_expected_bit = [0_u64; 2];
    let mut erroneous_differential_signs = [0_u64; 3];
    for index in 0..frames {
        reference_reader
            .read_exact(&mut reference_frame)
            .map_err(io_error)?;
        attacked_reader
            .read_exact(&mut attacked_frame)
            .map_err(io_error)?;
        let reference_scan = scan_frame(&reference_frame, previous_reference.as_deref())?;
        let attacked_scan = scan_frame(&attacked_frame, previous_attacked.as_deref())?;
        previous_reference = Some(reference_frame[..LUMA_BYTES].to_vec());
        previous_attacked = Some(attacked_frame[..LUMA_BYTES].to_vec());
        let pts = frame_pts_micros(index, fps)?;
        let signal_origin = *origin.get_or_insert(
            pts.checked_add(TEMPORAL_SLOT_MICROS)
                .ok_or_else(|| "timeline origin overflow".to_owned())?,
        );
        if reference_scan.candidates().is_empty()
            || attacked_scan.candidates().len() != reference_scan.candidates().len()
        {
            skipped_frames += 1;
            continue;
        }
        if reference_scan
            .candidates()
            .iter()
            .zip(attacked_scan.candidates())
            .any(|(reference, attacked)| reference.grid_ordinal != attacked.grid_ordinal)
        {
            candidate_domain_mismatches += 1;
        }
        let (slot, _) = temporal_slot(pts, signal_origin, 0).map_err(debug_error)?;
        let placement = placement_for_slot(
            index + 1,
            pts,
            slot,
            reference_scan.signal_domain_count(),
            bootstrap_symbols,
            payload.symbols_per_lane(),
            &LOCATOR_KEY,
        )
        .map_err(debug_error)?;
        for candidate in selected_candidates(&placement) {
            let expected_decision = extract_luma_symbol(
                &reference_frame[..LUMA_BYTES],
                WIDTH,
                HEIGHT,
                STRIDE,
                &reference_scan,
                candidate,
            )
            .map_err(debug_error)?;
            let observed_decision = extract_luma_symbol(
                &attacked_frame[..LUMA_BYTES],
                WIDTH,
                HEIGHT,
                STRIDE,
                &attacked_scan,
                candidate,
            )
            .map_err(debug_error)?;
            let expected = expected_decision.llr;
            let observed = observed_decision.llr;
            symbols += 1;
            erasures += u64::from(observed == 0);
            errors += u64::from(observed != 0 && (observed > 0) != (expected > 0));
            if observed != 0 && (observed > 0) != (expected > 0) {
                errors_by_expected_bit[usize::from(expected > 0)] += 1;
            }
            absolute_llr += u64::from(observed.unsigned_abs());
            let mut flipped_blocks = 0_u8;
            for (index, (&expected_block, &observed_block)) in expected_decision
                .block_llrs
                .iter()
                .zip(observed_decision.block_llrs.iter())
                .enumerate()
            {
                let flipped = observed_block != 0 && (observed_block > 0) != (expected_block > 0);
                block_errors[index] += u64::from(flipped);
                flipped_blocks += u8::from(flipped);
                if flipped {
                    let sign_index = match observed_decision.differentials[index].cmp(&0) {
                        std::cmp::Ordering::Less => 0,
                        std::cmp::Ordering::Equal => 1,
                        std::cmp::Ordering::Greater => 2,
                    };
                    erroneous_differential_signs[sign_index] += 1;
                }
            }
            unanimous_block_flips += u64::from(flipped_blocks == 4);
        }
    }
    println!(
        "{{\"operation\":\"compare\",\"symbols\":{symbols},\"errors\":{errors},\"erasures\":{erasures},\"berPpm\":{},\"meanAbsoluteLlr\":{},\"skippedFrames\":{skipped_frames},\"candidateDomainMismatchFrames\":{candidate_domain_mismatches},\"blockErrors\":{block_errors:?},\"unanimousBlockFlips\":{unanimous_block_flips},\"errorsByExpectedBit\":{errors_by_expected_bit:?},\"erroneousDifferentialSigns\":{erroneous_differential_signs:?}}}",
        errors * 1_000_000 / symbols.max(1),
        absolute_llr / symbols.max(1)
    );
    Ok(())
}

fn scan_frame(frame: &[u8], previous: Option<&[u8]>) -> Result<LumaCandidateScan, String> {
    scan_luma_candidates(
        LumaPlane::new(WIDTH, HEIGHT, STRIDE, &frame[..LUMA_BYTES]),
        previous.map(|samples| LumaPlane::new(WIDTH, HEIGHT, STRIDE, samples)),
    )
    .map_err(debug_error)
}

fn selected_candidates(placement: &TemporalFramePlacement) -> Vec<usize> {
    let mut result = Vec::with_capacity(usize::from(
        placement.bootstrap_symbol_count + placement.payload_symbol_count,
    ));
    for offset in 0..usize::from(placement.bootstrap_symbol_count) {
        if let Some(candidate) = placement.candidates.bootstrap_candidate(offset) {
            result.push(candidate as usize);
        }
    }
    for offset in 0..usize::from(placement.payload_symbol_count) {
        if let Some(candidate) = placement.candidates.payload_candidate(offset) {
            result.push(candidate as usize);
        }
    }
    result
}

fn open_yuv(path: &Path) -> Result<BufReader<File>, String> {
    File::open(path).map(BufReader::new).map_err(io_error)
}

fn frame_count(path: &Path) -> Result<u32, String> {
    let length = std::fs::metadata(path).map_err(io_error)?.len();
    if length == 0 || length % FRAME_BYTES as u64 != 0 {
        return Err("raw YUV input has invalid frame geometry".to_owned());
    }
    u32::try_from(length / FRAME_BYTES as u64)
        .map_err(|_| "frame count exceeds the fixture limit".to_owned())
}

fn embed(output: &Path, reference: &Path, fps: u32) -> Result<(), String> {
    let frame_count = fps
        .checked_mul(10)
        .ok_or_else(|| "frame count overflow".to_owned())?;
    let padding = vec![
        0xb8;
        PlatformFrameEmbedSession::required_padding_bytes(TRANSPORT.len())
            .map_err(debug_error)?
    ];
    let mut session = PlatformFrameEmbedSession::new(PlatformEmbedInput {
        width: WIDTH,
        height: HEIGHT,
        stride: STRIDE,
        session_id: &SESSION_ID,
        locator_descriptor: &LOCATOR,
        locator_key: &LOCATOR_KEY,
        transport_block: &TRANSPORT,
        padding: &padding,
    })
    .map_err(debug_error)?;
    let mut writer = BufWriter::new(File::create(output).map_err(io_error)?);
    let mut reference_writer = BufWriter::new(File::create(reference).map_err(io_error)?);
    for index in 0..frame_count {
        let pts = frame_pts_micros(index, fps)?;
        let reference_frame = textured_luma(index);
        let mut embedded_frame = reference_frame.clone();
        session
            .process_frame(pts, &mut embedded_frame)
            .map_err(debug_error)?;
        write_yuv_frame(&mut writer, &embedded_frame)?;
        write_yuv_frame(&mut reference_writer, &reference_frame)?;
    }
    writer.flush().map_err(io_error)?;
    reference_writer.flush().map_err(io_error)?;
    let stats = session.finish().map_err(debug_error)?;
    println!(
        "{{\"operation\":\"embed\",\"fps\":{fps},\"frames\":{},\"embeddedFrames\":{},\"candidates\":{},\"changedPixels\":{}}}",
        stats.input_frames, stats.embedded_frames, stats.candidate_symbols, stats.changed_pixels
    );
    Ok(())
}

fn reveal(input: &Path, fps: u32) -> Result<(), String> {
    let file = File::open(input).map_err(io_error)?;
    let length = file.metadata().map_err(io_error)?.len();
    if length == 0 || length % FRAME_BYTES as u64 != 0 {
        return Err("raw YUV input has invalid frame geometry".to_owned());
    }
    let frame_count = u32::try_from(length / FRAME_BYTES as u64)
        .map_err(|_| "frame count exceeds the fixture limit".to_owned())?;
    let mut reader = BufReader::new(file);
    let mut session = PlatformFrameRevealSession::new(WIDTH, HEIGHT, STRIDE, &LOCATOR_KEY)
        .map_err(debug_error)?;
    let mut frame = vec![0_u8; FRAME_BYTES];
    let mut signal_stats = Default::default();
    for index in 0..frame_count {
        reader.read_exact(&mut frame).map_err(io_error)?;
        signal_stats = session
            .process_frame(frame_pts_micros(index, fps)?, &frame[..LUMA_BYTES])
            .map_err(debug_error)?;
    }
    let recovered = session
        .finish(|bytes| {
            if bytes == TRANSPORT {
                Ok(bytes.len())
            } else {
                Err(())
            }
        })
        .map_err(|error| {
            format!(
                "robust-video fixture failed: {error:?}; observedFrames={}; candidates={}",
                signal_stats.observed_frames, signal_stats.candidate_symbols
            )
        })?;
    println!(
        "{{\"operation\":\"reveal\",\"fps\":{fps},\"frames\":{frame_count},\"candidateSymbols\":{},\"authenticatedBytes\":{},\"observedSymbols\":{},\"unknownSymbols\":{}}}",
        signal_stats.candidate_symbols,
        recovered.authenticated.payload,
        recovered.merge_stats.payload_observed_symbols,
        recovered.merge_stats.payload_unknown_symbols
    );
    Ok(())
}

fn write_yuv_frame(writer: &mut impl Write, luma: &[u8]) -> Result<(), String> {
    writer.write_all(luma).map_err(io_error)?;
    let chroma = vec![128_u8; CHROMA_BYTES];
    writer.write_all(&chroma).map_err(io_error)?;
    writer.write_all(&chroma).map_err(io_error)
}

fn textured_luma(frame_index: u32) -> Vec<u8> {
    let mut frame = vec![0_u8; LUMA_BYTES];
    for y in 0..HEIGHT as usize {
        for x in 0..WIDTH as usize {
            let tile = ((x / 4) + (y / 4)) & 1;
            let drift = ((frame_index / 24) % 3) as u8;
            frame[y * STRIDE + x] = if tile == 0 { 80 + drift } else { 176 - drift };
        }
    }
    frame
}

fn frame_pts_micros(index: u32, fps: u32) -> Result<u64, String> {
    u64::from(index)
        .checked_mul(1_000_000)
        .map(|value| value / u64::from(fps))
        .ok_or_else(|| "timestamp overflow".to_owned())
}

fn parse_fps(value: &str) -> Result<u32, String> {
    value
        .parse::<u32>()
        .ok()
        .filter(|fps| (1..=120).contains(fps))
        .ok_or_else(|| "fps must be in 1..=120".to_owned())
}

fn io_error(error: std::io::Error) -> String {
    format!("fixture I/O failed: {error}")
}

fn debug_error(error: impl std::fmt::Debug) -> String {
    format!("robust-video fixture failed: {error:?}")
}
