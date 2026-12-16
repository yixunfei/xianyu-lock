use std::slice;

use crate::error::{NativeError, NativeResult};
use crate::wav_sample_regions;

const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;

pub(crate) struct FloatToPcm16Request {
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) bits_per_sample: u32,
    pub(crate) output: *mut u8,
    pub(crate) output_len: usize,
    pub(crate) output_non_finite_samples: *mut u64,
    pub(crate) output_clipped_samples: *mut u64,
}

pub(crate) fn float_to_pcm16(request: FloatToPcm16Request) -> NativeResult {
    validate_request(&request)?;
    let bytes_per_sample =
        usize::try_from(request.bits_per_sample / 8).map_err(|_| NativeError::InvalidLength)?;
    let sample_count = request.input_len / bytes_per_sample;
    let expected_output = sample_count
        .checked_mul(2)
        .ok_or(NativeError::InvalidLength)?;
    if request.output_len != expected_output {
        return Err(NativeError::InvalidLength);
    }
    wav_sample_regions::require_disjoint(
        request.input,
        request.input_len,
        request.output,
        request.output_len,
    )?;

    // SAFETY: validation requires non-null pointers, bounded lengths, an exact
    // sample layout, and disjoint input/output regions.
    let input = unsafe { slice::from_raw_parts(request.input, request.input_len) };
    // SAFETY: the output pointer is non-null, bounded, writable by the caller,
    // and disjoint from the immutable input region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    let stats = match request.bits_per_sample {
        32 => decode_float32(input, output),
        64 => decode_float64(input, output),
        _ => return Err(NativeError::UnsupportedAlgorithm),
    };

    // SAFETY: both result pointers are required to be non-null. Slice borrows
    // end before these scalar results are published.
    unsafe {
        request
            .output_non_finite_samples
            .write(stats.non_finite_samples);
        request.output_clipped_samples.write(stats.clipped_samples);
    }
    Ok(())
}

fn validate_request(request: &FloatToPcm16Request) -> NativeResult {
    if request.output_non_finite_samples.is_null() || request.output_clipped_samples.is_null() {
        return Err(NativeError::NullPointer);
    }
    let bytes_per_sample = match request.bits_per_sample {
        32 => 4,
        64 => 8,
        _ => return Err(NativeError::UnsupportedAlgorithm),
    };
    if request.input_len == 0
        || request.input_len > MAX_INPUT_BYTES
        || request.output_len == 0
        || request.output_len > MAX_OUTPUT_BYTES
        || !request.input_len.is_multiple_of(bytes_per_sample)
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn decode_float32(input: &[u8], output: &mut [u8]) -> ConversionStats {
    let mut stats = ConversionStats::default();
    for (source, target) in input.chunks_exact(4).zip(output.chunks_exact_mut(2)) {
        let value = f32::from_le_bytes(source.try_into().expect("four-byte chunk"));
        write_pcm16(target, convert_sample(f64::from(value)), &mut stats);
    }
    stats
}

fn decode_float64(input: &[u8], output: &mut [u8]) -> ConversionStats {
    let mut stats = ConversionStats::default();
    for (source, target) in input.chunks_exact(8).zip(output.chunks_exact_mut(2)) {
        let value = f64::from_le_bytes(source.try_into().expect("eight-byte chunk"));
        write_pcm16(target, convert_sample(value), &mut stats);
    }
    stats
}

fn write_pcm16(target: &mut [u8], sample: ConvertedSample, stats: &mut ConversionStats) {
    target.copy_from_slice(&sample.value.to_le_bytes());
    stats.non_finite_samples += u64::from(sample.non_finite);
    stats.clipped_samples += u64::from(sample.clipped);
}

fn convert_sample(value: f64) -> ConvertedSample {
    if value.is_nan() {
        return ConvertedSample::new(0, true, false);
    }
    if !value.is_finite() {
        let mapped = if value.is_sign_negative() {
            i16::MIN
        } else {
            i16::MAX
        };
        return ConvertedSample::new(mapped, true, true);
    }
    let clipped = !(-1.0..=1.0).contains(&value);
    let scaled = (value.clamp(-1.0, 1.0) * 32768.0).round();
    let mapped = scaled.clamp(f64::from(i16::MIN), f64::from(i16::MAX)) as i16;
    ConvertedSample::new(mapped, false, clipped)
}

#[derive(Clone, Copy)]
struct ConvertedSample {
    value: i16,
    non_finite: bool,
    clipped: bool,
}

impl ConvertedSample {
    const fn new(value: i16, non_finite: bool, clipped: bool) -> Self {
        Self {
            value,
            non_finite,
            clipped,
        }
    }
}

#[derive(Default)]
struct ConversionStats {
    non_finite_samples: u64,
    clipped_samples: u64,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn float32_maps_endpoints_clipping_and_non_finite_values() {
        let input = encode_f32(&[
            -2.0,
            -1.0,
            -0.5,
            -0.0,
            0.0,
            0.5,
            1.0,
            2.0,
            f32::NAN,
            f32::INFINITY,
            f32::NEG_INFINITY,
        ]);
        let (output, stats) = convert(&input, 32).expect("valid float32 input");

        assert_eq!(
            decode_i16(&output),
            vec![
                -32768, -32768, -16384, 0, 0, 16384, 32767, 32767, 0, 32767, -32768,
            ]
        );
        assert_eq!(stats.non_finite_samples, 3);
        assert_eq!(stats.clipped_samples, 4);
    }

    #[test]
    fn float64_rounds_little_endian_samples_deterministically() {
        let input = encode_f64(&[-0.25, 0.25, 1.0 / 32768.0, -1.0 / 32768.0]);
        let (output, stats) = convert(&input, 64).expect("valid float64 input");

        assert_eq!(decode_i16(&output), vec![-8192, 8192, 1, -1]);
        assert_eq!(stats.non_finite_samples, 0);
        assert_eq!(stats.clipped_samples, 0);
    }

    #[test]
    fn rejects_bad_width_lengths_and_overlapping_regions() {
        let input = encode_f32(&[0.0, 0.5]);
        let mut output = vec![0_u8; 4];
        let mut non_finite = 0_u64;
        let mut clipped = 0_u64;
        let bad_width = float_to_pcm16(FloatToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len(),
            bits_per_sample: 16,
            output: output.as_mut_ptr(),
            output_len: output.len(),
            output_non_finite_samples: &mut non_finite,
            output_clipped_samples: &mut clipped,
        });
        assert_eq!(bad_width, Err(NativeError::UnsupportedAlgorithm));

        let bad_length = float_to_pcm16(FloatToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len() - 1,
            bits_per_sample: 32,
            output: output.as_mut_ptr(),
            output_len: output.len(),
            output_non_finite_samples: &mut non_finite,
            output_clipped_samples: &mut clipped,
        });
        assert_eq!(bad_length, Err(NativeError::InvalidLength));

        let mut aliased = encode_f32(&[0.0, 0.5]);
        let aliased_result = float_to_pcm16(FloatToPcm16Request {
            input: aliased.as_ptr(),
            input_len: aliased.len(),
            bits_per_sample: 32,
            output: aliased.as_mut_ptr(),
            output_len: 4,
            output_non_finite_samples: &mut non_finite,
            output_clipped_samples: &mut clipped,
        });
        assert_eq!(aliased_result, Err(NativeError::InvalidParameter));
    }

    fn convert(input: &[u8], bits_per_sample: u32) -> NativeResult<(Vec<u8>, ConversionStats)> {
        let bytes_per_sample =
            usize::try_from(bits_per_sample / 8).map_err(|_| NativeError::InvalidLength)?;
        let mut output = vec![0_u8; (input.len() / bytes_per_sample) * 2];
        let mut stats = ConversionStats::default();
        float_to_pcm16(FloatToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len(),
            bits_per_sample,
            output: output.as_mut_ptr(),
            output_len: output.len(),
            output_non_finite_samples: &mut stats.non_finite_samples,
            output_clipped_samples: &mut stats.clipped_samples,
        })?;
        Ok((output, stats))
    }

    fn encode_f32(values: &[f32]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    }

    fn encode_f64(values: &[f64]) -> Vec<u8> {
        values
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .collect()
    }

    fn decode_i16(bytes: &[u8]) -> Vec<i16> {
        bytes
            .chunks_exact(2)
            .map(|chunk| i16::from_le_bytes(chunk.try_into().expect("two-byte chunk")))
            .collect()
    }
}
