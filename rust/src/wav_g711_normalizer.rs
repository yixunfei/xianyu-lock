use std::slice;

use crate::error::{NativeError, NativeResult};
use crate::wav_sample_regions;

const MAX_INPUT_BYTES: usize = 64 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const CODEC_A_LAW: u32 = 1;
const CODEC_MU_LAW: u32 = 2;

pub(crate) struct G711ToPcm16Request {
    pub(crate) input: *const u8,
    pub(crate) input_len: usize,
    pub(crate) codec_id: u32,
    pub(crate) output: *mut u8,
    pub(crate) output_len: usize,
}

pub(crate) fn g711_to_pcm16(request: G711ToPcm16Request) -> NativeResult {
    validate_request(&request)?;
    wav_sample_regions::require_disjoint(
        request.input,
        request.input_len,
        request.output,
        request.output_len,
    )?;
    // SAFETY: validation requires non-null pointers, bounded exact lengths,
    // and disjoint input/output regions.
    let input = unsafe { slice::from_raw_parts(request.input, request.input_len) };
    // SAFETY: the caller supplies a writable output region exactly twice the
    // input length, disjoint from the immutable input.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };
    match request.codec_id {
        CODEC_A_LAW => decode(input, output, decode_a_law),
        CODEC_MU_LAW => decode(input, output, decode_mu_law),
        _ => return Err(NativeError::UnsupportedAlgorithm),
    }
    Ok(())
}

fn validate_request(request: &G711ToPcm16Request) -> NativeResult {
    if request.codec_id != CODEC_A_LAW && request.codec_id != CODEC_MU_LAW {
        return Err(NativeError::UnsupportedAlgorithm);
    }
    if request.input_len == 0
        || request.input_len > MAX_INPUT_BYTES
        || request.output_len == 0
        || request.output_len > MAX_OUTPUT_BYTES
        || request.output_len
            != request
                .input_len
                .checked_mul(2)
                .ok_or(NativeError::InvalidLength)?
    {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn decode(input: &[u8], output: &mut [u8], decoder: fn(u8) -> i16) {
    for (encoded, target) in input.iter().zip(output.chunks_exact_mut(2)) {
        target.copy_from_slice(&decoder(*encoded).to_le_bytes());
    }
}

fn decode_a_law(encoded: u8) -> i16 {
    let value = encoded ^ 0x55;
    let exponent = (value & 0x70) >> 4;
    let mantissa = i32::from(value & 0x0f);
    let magnitude = if exponent == 0 {
        (mantissa << 4) + 8
    } else {
        ((mantissa << 4) + 0x108) << (exponent - 1)
    };
    if value & 0x80 == 0 {
        (-magnitude) as i16
    } else {
        magnitude as i16
    }
}

fn decode_mu_law(encoded: u8) -> i16 {
    let value = !encoded;
    let exponent = (value & 0x70) >> 4;
    let mantissa = i32::from(value & 0x0f);
    let magnitude = (((mantissa << 3) + 0x84) << exponent) - 0x84;
    if value & 0x80 == 0 {
        magnitude as i16
    } else {
        (-magnitude) as i16
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_law_matches_g711_boundary_vectors() {
        let input = [0xd5, 0x55, 0xd4, 0x54, 0xaa, 0x2a];
        let output = convert(&input, CODEC_A_LAW).expect("valid A-law input");
        assert_eq!(decode_i16(&output), vec![8, -8, 24, -24, 32256, -32256]);
    }

    #[test]
    fn mu_law_matches_g711_boundary_vectors() {
        let input = [0xff, 0x7f, 0xfe, 0x7e, 0x80, 0x00];
        let output = convert(&input, CODEC_MU_LAW).expect("valid mu-law input");
        assert_eq!(decode_i16(&output), vec![0, 0, 8, -8, 32124, -32124]);
    }

    #[test]
    fn rejects_unknown_codec_bad_length_and_overlap() {
        let input = [0xd5, 0x55];
        let mut output = [0_u8; 4];
        assert_eq!(convert(&input, 99), Err(NativeError::UnsupportedAlgorithm));
        assert_eq!(
            g711_to_pcm16(G711ToPcm16Request {
                input: input.as_ptr(),
                input_len: input.len(),
                codec_id: CODEC_A_LAW,
                output: output.as_mut_ptr(),
                output_len: output.len() - 1,
            }),
            Err(NativeError::InvalidLength)
        );
        let mut aliased = [0xd5, 0x55, 0, 0];
        assert_eq!(
            g711_to_pcm16(G711ToPcm16Request {
                input: aliased.as_ptr(),
                input_len: 2,
                codec_id: CODEC_A_LAW,
                output: aliased.as_mut_ptr(),
                output_len: 4,
            }),
            Err(NativeError::InvalidParameter)
        );
    }

    fn convert(input: &[u8], codec_id: u32) -> NativeResult<Vec<u8>> {
        let mut output = vec![0_u8; input.len() * 2];
        g711_to_pcm16(G711ToPcm16Request {
            input: input.as_ptr(),
            input_len: input.len(),
            codec_id,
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
