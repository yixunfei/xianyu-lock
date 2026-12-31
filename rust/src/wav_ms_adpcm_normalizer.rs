use std::slice;

use crate::error::{NativeError, NativeResult};
use crate::{ffi_support, wav_sample_regions};

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHANNELS: usize = 2;
const MAX_COEFFICIENTS: usize = 32;
const MIN_ADAPTATION_DELTA: i32 = 16;

pub(crate) struct MsAdpcmToPcm16Request {
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) channels: u32,
    pub(crate) block_align: u32,
    pub(crate) samples_per_block: u32,
    pub(crate) output_frames: usize,
    pub(crate) coefficients: *const i16,
    pub(crate) coefficient_count: usize,
    pub(crate) output: *mut u8,
    pub(crate) output_len: usize,
}

pub(crate) fn ms_adpcm_to_pcm16(request: MsAdpcmToPcm16Request) -> NativeResult {
    let layout = validate_request(&request)?;
    wav_sample_regions::require_disjoint(
        request.input,
        request.input_len,
        request.output,
        request.output_len,
    )?;
    // SAFETY: validation requires a non-null, bounded input region containing
    // an exact number of complete blocks.
    let input = unsafe { slice::from_raw_parts(request.input, request.input_len) };
    // SAFETY: the caller supplies the exact writable PCM16 output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    decode_blocks(input, output, layout)
}

fn validate_request(request: &MsAdpcmToPcm16Request) -> NativeResult<ValidatedLayout> {
    let channels = usize::try_from(request.channels).map_err(|_| NativeError::InvalidLength)?;
    let block_align =
        usize::try_from(request.block_align).map_err(|_| NativeError::InvalidLength)?;
    let samples_per_block =
        usize::try_from(request.samples_per_block).map_err(|_| NativeError::InvalidLength)?;
    if request.input.is_null()
        || request.output.is_null()
        || request.coefficients.is_null()
        || request.input_len == 0
        || request.input_len > MAX_INPUT_BYTES
        || request.output_len == 0
        || request.output_len > MAX_OUTPUT_BYTES
        || channels == 0
        || channels > MAX_CHANNELS
        || request.coefficient_count == 0
        || request.coefficient_count > MAX_COEFFICIENTS
        || block_align == 0
        || !request.input_len.is_multiple_of(block_align)
    {
        return Err(NativeError::InvalidLength);
    }
    let coefficients = copy_coefficients(request)?;
    let header_bytes = channels.checked_mul(7).ok_or(NativeError::InvalidLength)?;
    let payload_bytes = block_align
        .checked_sub(header_bytes)
        .ok_or(NativeError::InvalidLength)?;
    let encoded_nibbles = payload_bytes
        .checked_mul(2)
        .ok_or(NativeError::InvalidLength)?;
    if payload_bytes == 0 || encoded_nibbles % channels != 0 {
        return Err(NativeError::InvalidLength);
    }
    let expected_samples = 2 + (encoded_nibbles / channels);
    if samples_per_block != expected_samples {
        return Err(NativeError::InvalidLength);
    }
    let block_count = request.input_len / block_align;
    let minimum_frames = (block_count - 1)
        .checked_mul(samples_per_block)
        .and_then(|value| value.checked_add(1))
        .ok_or(NativeError::InvalidLength)?;
    let maximum_frames = block_count
        .checked_mul(samples_per_block)
        .ok_or(NativeError::InvalidLength)?;
    let expected_output = request
        .output_frames
        .checked_mul(channels)
        .and_then(|value| value.checked_mul(2))
        .ok_or(NativeError::InvalidLength)?;
    if request.output_frames < minimum_frames
        || request.output_frames > maximum_frames
        || request.output_len != expected_output
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(ValidatedLayout {
        channels,
        block_align,
        samples_per_block,
        output_frames: request.output_frames,
        coefficients,
        coefficient_count: request.coefficient_count,
    })
}

fn copy_coefficients(request: &MsAdpcmToPcm16Request) -> NativeResult<[Coefficient; 32]> {
    let value_count = request
        .coefficient_count
        .checked_mul(2)
        .ok_or(NativeError::InvalidLength)?;
    // SAFETY: the non-null table length is bounded to 64 signed values. It is
    // copied before output writes, so caller-owned storage is never retained.
    let source = unsafe { slice::from_raw_parts(request.coefficients, value_count) };
    let mut coefficients = [Coefficient::ZERO; MAX_COEFFICIENTS];
    for (index, pair) in source.chunks_exact(2).enumerate() {
        coefficients[index] = Coefficient {
            first: i32::from(pair[0]),
            second: i32::from(pair[1]),
        };
    }
    Ok(coefficients)
}

fn decode_blocks(input: &[u8], output: &mut [u8], layout: ValidatedLayout) -> NativeResult {
    let mut consumed_frames = 0;
    for block in input.chunks_exact(layout.block_align) {
        let remaining = layout.output_frames - consumed_frames;
        let block_frames = remaining.min(layout.samples_per_block);
        let output_bytes = block_frames * layout.channels * 2;
        let output_offset = consumed_frames * layout.channels * 2;
        decode_block(
            block,
            &mut output[output_offset..output_offset + output_bytes],
            layout,
            block_frames,
        )?;
        consumed_frames += block_frames;
    }
    if consumed_frames != layout.output_frames {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn decode_block(
    block: &[u8],
    output: &mut [u8],
    layout: ValidatedLayout,
    output_frames: usize,
) -> NativeResult {
    let mut states = [ChannelState::EMPTY; MAX_CHANNELS];
    for channel in 0..layout.channels {
        let predictor = usize::from(block[channel]);
        let delta_offset = layout.channels + (channel * 2);
        let sample1_offset = (layout.channels * 3) + (channel * 2);
        let sample2_offset = (layout.channels * 5) + (channel * 2);
        let delta = i32::from(u16::from_le_bytes([
            block[delta_offset],
            block[delta_offset + 1],
        ]));
        if predictor >= layout.coefficient_count || delta == 0 {
            return Err(NativeError::InvalidParameter);
        }
        states[channel] = ChannelState {
            coefficient: layout.coefficients[predictor],
            delta,
            sample1: read_i16(block, sample1_offset),
            sample2: read_i16(block, sample2_offset),
        };
        write_sample(output, 0, channel, layout.channels, states[channel].sample2);
        if output_frames > 1 {
            write_sample(output, 1, channel, layout.channels, states[channel].sample1);
        }
    }
    if output_frames <= 2 {
        return Ok(());
    }
    let payload = &block[layout.channels * 7..];
    if layout.channels == 1 {
        decode_mono_payload(payload, output, &mut states[0], output_frames);
    } else {
        decode_stereo_payload(payload, output, &mut states, output_frames);
    }
    Ok(())
}

fn decode_mono_payload(
    payload: &[u8],
    output: &mut [u8],
    state: &mut ChannelState,
    output_frames: usize,
) {
    let mut frame = 2;
    for byte in payload {
        for nibble in [byte >> 4, byte & 0x0f] {
            if frame >= output_frames {
                return;
            }
            let sample = state.decode(nibble);
            write_sample(output, frame, 0, 1, sample);
            frame += 1;
        }
    }
}

fn decode_stereo_payload(
    payload: &[u8],
    output: &mut [u8],
    states: &mut [ChannelState; MAX_CHANNELS],
    output_frames: usize,
) {
    for (index, byte) in payload.iter().enumerate() {
        let frame = index + 2;
        if frame >= output_frames {
            return;
        }
        let left = states[0].decode(byte >> 4);
        let right = states[1].decode(byte & 0x0f);
        write_sample(output, frame, 0, 2, left);
        write_sample(output, frame, 1, 2, right);
    }
}

fn read_i16(bytes: &[u8], offset: usize) -> i32 {
    i32::from(i16::from_le_bytes([bytes[offset], bytes[offset + 1]]))
}

fn write_sample(output: &mut [u8], frame: usize, channel: usize, channels: usize, value: i32) {
    let offset = ((frame * channels) + channel) * 2;
    output[offset..offset + 2].copy_from_slice(&(value as i16).to_le_bytes());
}

#[derive(Clone, Copy)]
struct Coefficient {
    first: i32,
    second: i32,
}

impl Coefficient {
    const ZERO: Self = Self {
        first: 0,
        second: 0,
    };
}

#[derive(Clone, Copy)]
struct ChannelState {
    coefficient: Coefficient,
    delta: i32,
    sample1: i32,
    sample2: i32,
}

impl ChannelState {
    const EMPTY: Self = Self {
        coefficient: Coefficient::ZERO,
        delta: 0,
        sample1: 0,
        sample2: 0,
    };

    fn decode(&mut self, nibble: u8) -> i32 {
        let prediction = ((i64::from(self.sample1) * i64::from(self.coefficient.first))
            + (i64::from(self.sample2) * i64::from(self.coefficient.second)))
            >> 8;
        let signed_nibble = if nibble & 0x08 == 0 {
            i32::from(nibble)
        } else {
            i32::from(nibble) - 16
        };
        let decoded = prediction + (i64::from(signed_nibble) * i64::from(self.delta));
        let sample = decoded.clamp(i64::from(i16::MIN), i64::from(i16::MAX)) as i32;
        self.sample2 = self.sample1;
        self.sample1 = sample;
        let adapted =
            (i64::from(ADAPTATION_TABLE[usize::from(nibble)]) * i64::from(self.delta)) >> 8;
        self.delta = adapted.clamp(i64::from(MIN_ADAPTATION_DELTA), i64::from(i32::MAX)) as i32;
        sample
    }
}

#[derive(Clone, Copy)]
struct ValidatedLayout {
    channels: usize,
    block_align: usize,
    samples_per_block: usize,
    output_frames: usize,
    coefficients: [Coefficient; MAX_COEFFICIENTS],
    coefficient_count: usize,
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_wav_ms_adpcm_to_pcm16(
    input: *const u8,
    input_len: usize,
    channels: u32,
    block_align: u32,
    samples_per_block: u32,
    output_frames: usize,
    coefficients: *const i16,
    coefficient_count: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        ms_adpcm_to_pcm16(MsAdpcmToPcm16Request {
            input,
            input_len,
            channels,
            block_align,
            samples_per_block,
            output_frames,
            coefficients,
            coefficient_count,
            output,
            output_len,
        })
    })
}

const ADAPTATION_TABLE: [i32; 16] = [
    230, 230, 230, 230, 307, 409, 512, 614, 768, 614, 512, 409, 307, 230, 230, 230,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_adaptation_does_not_wrap_to_minimum() {
        let mut state = ChannelState {
            delta: 20,
            ..ChannelState::EMPTY
        };
        for _ in 0..17 {
            state.decode(8);
        }
        assert_eq!(state.decode(1), i32::from(i16::MAX));
        assert_eq!(state.decode(15), i32::from(i16::MIN));
    }

    const STANDARD_COEFFICIENTS: [i16; 14] = [
        256, 0, 512, -256, 0, 0, 192, 64, 240, 0, 460, -208, 392, -232,
    ];

    #[test]
    fn decodes_standard_mono_nibble_order() {
        let block = mono_block(0, 16, 1000, 900, &[0x10, 0x2f]);
        let output = convert(&block, 1, 9, 6, 6, &STANDARD_COEFFICIENTS).expect("valid mono block");
        assert_eq!(decode_i16(&output), vec![900, 1000, 1016, 1016, 1048, 1032]);
    }

    #[test]
    fn decodes_standard_stereo_channel_order() {
        let block = stereo_block(0, 16, 1000, 900, -1000, -900, &[0x1f, 0x28]);
        let output =
            convert(&block, 2, 16, 4, 4, &STANDARD_COEFFICIENTS).expect("valid stereo block");
        assert_eq!(
            decode_i16(&output),
            vec![900, -900, 1000, -1000, 1016, -1016, 1048, -1144]
        );
    }

    #[test]
    fn truncates_only_the_last_complete_block() {
        let mut input = stereo_block(0, 16, 1000, 900, -1000, -900, &[0x10, 0x10]);
        input.extend_from_slice(&stereo_block(
            0,
            16,
            2000,
            1900,
            -2000,
            -1900,
            &[0x10, 0x10],
        ));
        let output = convert(&input, 2, 16, 4, 5, &STANDARD_COEFFICIENTS)
            .expect("valid partial final block");
        assert_eq!(&decode_i16(&output)[8..], &[1900, -1900]);
    }

    #[test]
    fn clamps_extreme_coefficients_without_overflow() {
        let coefficients = [i16::MAX, i16::MAX];
        let block = mono_block(0, u16::MAX, i16::MAX, i16::MAX, &[0x70]);
        let output =
            convert(&block, 1, 8, 4, 4, &coefficients).expect("bounded extreme coefficients");
        assert!(
            decode_i16(&output)
                .iter()
                .all(|sample| (i16::MIN..=i16::MAX).contains(sample))
        );
    }

    #[test]
    fn rejects_predictor_delta_layout_and_overlap_attacks() {
        let bad_predictor = mono_block(7, 16, 0, 0, &[0x00]);
        assert_eq!(
            convert(&bad_predictor, 1, 8, 4, 4, &STANDARD_COEFFICIENTS),
            Err(NativeError::InvalidParameter)
        );
        let bad_delta = mono_block(0, 0, 0, 0, &[0x00]);
        assert_eq!(
            convert(&bad_delta, 1, 8, 4, 4, &STANDARD_COEFFICIENTS),
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(
            convert(
                &mono_block(0, 16, 0, 0, &[0x00]),
                3,
                8,
                4,
                4,
                &STANDARD_COEFFICIENTS
            ),
            Err(NativeError::InvalidLength)
        );
        let mut aliased = [0_u8; 64];
        assert_eq!(
            ms_adpcm_to_pcm16(MsAdpcmToPcm16Request {
                input: aliased.as_ptr(),
                input_len: 8,
                channels: 1,
                block_align: 8,
                samples_per_block: 4,
                output_frames: 4,
                coefficients: STANDARD_COEFFICIENTS.as_ptr(),
                coefficient_count: 7,
                output: aliased.as_mut_ptr(),
                output_len: 8,
            }),
            Err(NativeError::InvalidParameter)
        );
    }

    fn mono_block(
        predictor: u8,
        delta: u16,
        sample1: i16,
        sample2: i16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut block = vec![predictor];
        block.extend_from_slice(&delta.to_le_bytes());
        block.extend_from_slice(&sample1.to_le_bytes());
        block.extend_from_slice(&sample2.to_le_bytes());
        block.extend_from_slice(payload);
        block
    }

    fn stereo_block(
        predictor: u8,
        delta: u16,
        left1: i16,
        left2: i16,
        right1: i16,
        right2: i16,
        payload: &[u8],
    ) -> Vec<u8> {
        let mut block = vec![predictor, predictor];
        block.extend_from_slice(&delta.to_le_bytes());
        block.extend_from_slice(&delta.to_le_bytes());
        block.extend_from_slice(&left1.to_le_bytes());
        block.extend_from_slice(&right1.to_le_bytes());
        block.extend_from_slice(&left2.to_le_bytes());
        block.extend_from_slice(&right2.to_le_bytes());
        block.extend_from_slice(payload);
        block
    }

    fn convert(
        input: &[u8],
        channels: u32,
        block_align: u32,
        samples_per_block: u32,
        output_frames: usize,
        coefficients: &[i16],
    ) -> NativeResult<Vec<u8>> {
        let mut output = vec![0_u8; output_frames * channels as usize * 2];
        ms_adpcm_to_pcm16(MsAdpcmToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len(),
            channels,
            block_align,
            samples_per_block,
            output_frames,
            coefficients: coefficients.as_ptr(),
            coefficient_count: coefficients.len() / 2,
            output: output.as_mut_ptr(),
            output_len: output.len(),
        })?;
        Ok(output)
    }

    fn decode_i16(bytes: &[u8]) -> Vec<i16> {
        bytes
            .chunks_exact(2)
            .map(|chunk| i16::from_le_bytes(chunk.try_into().expect("two-byte chunk")))
            .collect()
    }
}
