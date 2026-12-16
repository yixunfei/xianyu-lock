use std::slice;

use crate::error::{NativeError, NativeResult};
use crate::{ffi_support, wav_sample_regions};

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_CHANNELS: usize = 32;
const MAX_STEP_INDEX: i32 = 88;

pub(crate) struct ImaAdpcmToPcm16Request {
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) channels: u32,
    pub(crate) block_align: u32,
    pub(crate) samples_per_block: u32,
    pub(crate) output_frames: usize,
    pub(crate) output: *mut u8,
    pub(crate) output_len: usize,
}

pub(crate) fn ima_adpcm_to_pcm16(request: ImaAdpcmToPcm16Request) -> NativeResult {
    let layout = validate_request(&request)?;
    wav_sample_regions::require_disjoint(
        request.input,
        request.input_len,
        request.output,
        request.output_len,
    )?;
    // SAFETY: validation requires non-null, bounded, disjoint regions with
    // exact block and output lengths.
    let input = unsafe { slice::from_raw_parts(request.input, request.input_len) };
    // SAFETY: the caller supplies the exact writable PCM16 output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    decode_blocks(input, output, layout)
}

fn validate_request(request: &ImaAdpcmToPcm16Request) -> NativeResult<ValidatedLayout> {
    let channels = usize::try_from(request.channels).map_err(|_| NativeError::InvalidLength)?;
    let block_align =
        usize::try_from(request.block_align).map_err(|_| NativeError::InvalidLength)?;
    let samples_per_block =
        usize::try_from(request.samples_per_block).map_err(|_| NativeError::InvalidLength)?;
    if request.input_len == 0
        || request.input_len > MAX_INPUT_BYTES
        || request.output_len == 0
        || request.output_len > MAX_OUTPUT_BYTES
        || channels == 0
        || channels > MAX_CHANNELS
        || block_align == 0
        || !request.input_len.is_multiple_of(block_align)
    {
        return Err(NativeError::InvalidLength);
    }
    let header_bytes = channels.checked_mul(4).ok_or(NativeError::InvalidLength)?;
    let payload_bytes = block_align
        .checked_sub(header_bytes)
        .ok_or(NativeError::InvalidLength)?;
    if payload_bytes == 0 || payload_bytes % (4 * channels) != 0 {
        return Err(NativeError::InvalidLength);
    }
    let expected_samples = 1 + ((payload_bytes * 2) / channels);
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
    })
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
            layout.channels,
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
    channels: usize,
    output_frames: usize,
) -> NativeResult {
    let header_bytes = channels * 4;
    let mut states = [ChannelState::EMPTY; MAX_CHANNELS];
    for (channel, state) in states.iter_mut().enumerate().take(channels) {
        let offset = channel * 4;
        let step_index = block[offset + 2];
        if step_index > MAX_STEP_INDEX as u8 || block[offset + 3] != 0 {
            return Err(NativeError::InvalidParameter);
        }
        *state = ChannelState {
            predictor: i32::from(i16::from_le_bytes([block[offset], block[offset + 1]])),
            step_index: i32::from(step_index),
        };
        write_sample(output, 0, channel, channels, state.predictor);
    }
    let group_bytes = channels * 4;
    for (group, encoded) in block[header_bytes..].chunks_exact(group_bytes).enumerate() {
        for sample in 0..8 {
            let frame = 1 + (group * 8) + sample;
            if frame >= output_frames {
                return Ok(());
            }
            for (channel, state) in states.iter_mut().enumerate().take(channels) {
                let byte = encoded[(channel * 4) + (sample / 2)];
                let nibble = if sample % 2 == 0 {
                    byte & 0x0f
                } else {
                    byte >> 4
                };
                let value = state.decode(nibble);
                write_sample(output, frame, channel, channels, value);
            }
        }
    }
    Ok(())
}

fn write_sample(output: &mut [u8], frame: usize, channel: usize, channels: usize, value: i32) {
    let offset = ((frame * channels) + channel) * 2;
    output[offset..offset + 2].copy_from_slice(&(value as i16).to_le_bytes());
}

#[derive(Clone, Copy)]
struct ChannelState {
    predictor: i32,
    step_index: i32,
}

impl ChannelState {
    const EMPTY: Self = Self {
        predictor: 0,
        step_index: 0,
    };

    fn decode(&mut self, nibble: u8) -> i32 {
        let step = STEP_TABLE[self.step_index as usize];
        let mut difference = step >> 3;
        if nibble & 1 != 0 {
            difference += step >> 2;
        }
        if nibble & 2 != 0 {
            difference += step >> 1;
        }
        if nibble & 4 != 0 {
            difference += step;
        }
        self.predictor += if nibble & 8 == 0 {
            difference
        } else {
            -difference
        };
        self.predictor = self
            .predictor
            .clamp(i32::from(i16::MIN), i32::from(i16::MAX));
        self.step_index =
            (self.step_index + INDEX_TABLE[usize::from(nibble & 7)]).clamp(0, MAX_STEP_INDEX);
        self.predictor
    }
}

#[derive(Clone, Copy)]
struct ValidatedLayout {
    channels: usize,
    block_align: usize,
    samples_per_block: usize,
    output_frames: usize,
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_wav_ima_adpcm_to_pcm16(
    input: *const u8,
    input_len: usize,
    channels: u32,
    block_align: u32,
    samples_per_block: u32,
    output_frames: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        ima_adpcm_to_pcm16(ImaAdpcmToPcm16Request {
            input,
            input_len,
            channels,
            block_align,
            samples_per_block,
            output_frames,
            output,
            output_len,
        })
    })
}

const INDEX_TABLE: [i32; 8] = [-1, -1, -1, -1, 2, 4, 6, 8];
const STEP_TABLE: [i32; 89] = [
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, 34, 37, 41, 45, 50, 55, 60, 66,
    73, 80, 88, 97, 107, 118, 130, 143, 157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449,
    494, 544, 598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272,
    2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493,
    10442, 11487, 12635, 13899, 15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_standard_stereo_group_order() {
        let block = stereo_block(1000, -1000, 0, 0);
        let output = convert(&block, 2, 16, 9, 9).expect("valid stereo block");
        assert_eq!(
            decode_i16(&output),
            vec![
                1000, -1000, 1000, -1000, 1001, -1001, 1004, -1004, 1008, -1008, 1015, -1015, 1027,
                -1027, 1047, -1047, 1088, -1088,
            ]
        );
    }

    #[test]
    fn truncates_only_the_last_full_encoded_block_by_fact_frames() {
        let mut input = stereo_block(1000, -1000, 0, 0);
        input.extend_from_slice(&stereo_block(2000, -2000, 0, 0));
        let output = convert(&input, 2, 16, 9, 12).expect("valid partial last block");
        let samples = decode_i16(&output);
        assert_eq!(samples.len(), 24);
        assert_eq!(&samples[18..], &[2000, -2000, 2000, -2000, 2001, -2001]);
    }

    #[test]
    fn clamps_extreme_predictors_without_integer_overflow() {
        let block = stereo_block(i16::MAX, i16::MIN, 88, 88);
        let output = convert(&block, 2, 16, 9, 9).expect("bounded extreme predictors");
        let samples = decode_i16(&output);
        assert_eq!(&samples[..4], &[i16::MAX, i16::MIN, i16::MAX, i16::MIN]);
        assert!(
            samples
                .iter()
                .all(|sample| (i16::MIN..=i16::MAX).contains(sample))
        );
    }

    #[test]
    fn rejects_invalid_header_lengths_and_overlap() {
        let mut bad_header = stereo_block(0, 0, 89, 0);
        assert_eq!(
            convert(&bad_header, 2, 16, 9, 9),
            Err(NativeError::InvalidParameter)
        );
        bad_header[2] = 0;
        bad_header[3] = 1;
        assert_eq!(
            convert(&bad_header, 2, 16, 9, 9),
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(
            convert(&stereo_block(0, 0, 0, 0), 2, 15, 9, 9),
            Err(NativeError::InvalidLength)
        );
        let mut aliased = [0_u8; 64];
        assert_eq!(
            ima_adpcm_to_pcm16(ImaAdpcmToPcm16Request {
                input: aliased.as_ptr(),
                input_len: 16,
                channels: 2,
                block_align: 16,
                samples_per_block: 9,
                output_frames: 9,
                output: aliased.as_mut_ptr(),
                output_len: 36,
            }),
            Err(NativeError::InvalidParameter)
        );
    }

    fn stereo_block(left: i16, right: i16, left_index: u8, right_index: u8) -> Vec<u8> {
        let mut block = Vec::with_capacity(16);
        block.extend_from_slice(&left.to_le_bytes());
        block.extend_from_slice(&[left_index, 0]);
        block.extend_from_slice(&right.to_le_bytes());
        block.extend_from_slice(&[right_index, 0]);
        block.extend_from_slice(&[0x10, 0x32, 0x54, 0x76]);
        block.extend_from_slice(&[0x98, 0xba, 0xdc, 0xfe]);
        block
    }

    fn convert(
        input: &[u8],
        channels: u32,
        block_align: u32,
        samples_per_block: u32,
        output_frames: usize,
    ) -> NativeResult<Vec<u8>> {
        let mut output = vec![0_u8; output_frames * channels as usize * 2];
        ima_adpcm_to_pcm16(ImaAdpcmToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len(),
            channels,
            block_align,
            samples_per_block,
            output_frames,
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
