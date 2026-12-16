//! K=7, rate-1/2 convolutional codec with bounded soft Viterbi decoding.

use crate::robust_video_wire::{
    CONVOLUTIONAL_POLYNOMIAL_A_OCTAL, CONVOLUTIONAL_POLYNOMIAL_B_OCTAL, CONVOLUTIONAL_TAIL_BITS,
    MAX_OUTER_RS_CODED_BYTES,
};

const STATE_COUNT: usize = 64;
const UNREACHABLE_METRIC: i64 = i64::MIN / 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ConvolutionalError {
    InvalidLength,
    InvalidBit,
    ResourceLimit,
    Unrecoverable,
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct ConvolutionalDecodeResult {
    pub bytes: Vec<u8>,
    pub byte_reliability: Vec<u16>,
    pub path_metric: i64,
}

pub(crate) fn encoded_symbol_count(input_bytes: usize) -> Result<usize, ConvolutionalError> {
    if input_bytes == 0 || input_bytes > MAX_OUTER_RS_CODED_BYTES {
        return Err(ConvolutionalError::ResourceLimit);
    }
    input_bytes
        .checked_mul(8)
        .and_then(|bits| bits.checked_add(CONVOLUTIONAL_TAIL_BITS as usize))
        .and_then(|steps| steps.checked_mul(2))
        .ok_or(ConvolutionalError::ResourceLimit)
}

pub(crate) fn encode(input: &[u8]) -> Result<Vec<u8>, ConvolutionalError> {
    let symbol_count = encoded_symbol_count(input.len())?;
    let mut symbols = Vec::with_capacity(symbol_count);
    let mut state = 0_u8;
    for byte in input {
        for shift in (0..8).rev() {
            encode_transition(&mut symbols, &mut state, (byte >> shift) & 1);
        }
    }
    for _ in 0..CONVOLUTIONAL_TAIL_BITS {
        encode_transition(&mut symbols, &mut state, 0);
    }
    debug_assert_eq!(state, 0);
    Ok(symbols)
}

pub(crate) fn decode(
    soft_symbols: &[i16],
    expected_bytes: usize,
) -> Result<ConvolutionalDecodeResult, ConvolutionalError> {
    if soft_symbols.len() != encoded_symbol_count(expected_bytes)? {
        return Err(ConvolutionalError::InvalidLength);
    }
    let (decisions, path_metric) = forward_viterbi(soft_symbols)?;
    traceback(soft_symbols, expected_bytes, &decisions, path_metric)
}

fn encode_transition(output: &mut Vec<u8>, state: &mut u8, input_bit: u8) {
    let register = (*state << 1) | input_bit;
    output.push(parity(register & CONVOLUTIONAL_POLYNOMIAL_A_OCTAL));
    output.push(parity(register & CONVOLUTIONAL_POLYNOMIAL_B_OCTAL));
    *state = register & 0x3f;
}

fn forward_viterbi(soft_symbols: &[i16]) -> Result<(Vec<u64>, i64), ConvolutionalError> {
    let steps = soft_symbols.len() / 2;
    let mut metrics = [UNREACHABLE_METRIC; STATE_COUNT];
    metrics[0] = 0;
    let mut decisions = Vec::with_capacity(steps);
    for step in 0..steps {
        let llr_a = soft_symbols[step * 2];
        let llr_b = soft_symbols[step * 2 + 1];
        let mut next_metrics = [UNREACHABLE_METRIC; STATE_COUNT];
        let mut decision_mask = 0_u64;
        for (next_state, next_metric) in next_metrics.iter_mut().enumerate() {
            let input_bit = (next_state & 1) as u8;
            let predecessor_zero = next_state >> 1;
            let predecessor_one = predecessor_zero | 0x20;
            let zero_score = transition_score(predecessor_zero, input_bit, llr_a, llr_b);
            let one_score = transition_score(predecessor_one, input_bit, llr_a, llr_b);
            let candidate_zero = add_metric(metrics[predecessor_zero], zero_score);
            let candidate_one = add_metric(metrics[predecessor_one], one_score);
            if candidate_one > candidate_zero {
                *next_metric = candidate_one;
                decision_mask |= 1_u64 << next_state;
            } else {
                *next_metric = candidate_zero;
            }
        }
        if next_metrics
            .iter()
            .all(|metric| *metric == UNREACHABLE_METRIC)
        {
            return Err(ConvolutionalError::Unrecoverable);
        }
        decisions.push(decision_mask);
        metrics = next_metrics;
    }
    if metrics[0] == UNREACHABLE_METRIC {
        return Err(ConvolutionalError::Unrecoverable);
    }
    Ok((decisions, metrics[0]))
}

fn traceback(
    soft_symbols: &[i16],
    expected_bytes: usize,
    decisions: &[u64],
    path_metric: i64,
) -> Result<ConvolutionalDecodeResult, ConvolutionalError> {
    let steps = soft_symbols.len() / 2;
    if decisions.len() != steps {
        return Err(ConvolutionalError::Unrecoverable);
    }
    let mut decoded_bits = vec![0_u8; steps];
    let mut bit_reliability = vec![0_u16; steps];
    let mut state = 0_usize;
    for step in (0..steps).rev() {
        let input_bit = (state & 1) as u8;
        let high_predecessor = (decisions[step] >> state) & 1 == 1;
        let predecessor = (state >> 1) | (usize::from(high_predecessor) << 5);
        decoded_bits[step] = input_bit;
        bit_reliability[step] = transition_reliability(soft_symbols, step);
        state = predecessor;
    }
    if state != 0 {
        return Err(ConvolutionalError::Unrecoverable);
    }
    let data_bits = expected_bytes * 8;
    let bytes = pack_msb_bits(&decoded_bits[..data_bits])?;
    let byte_reliability = bit_reliability[..data_bits]
        .chunks_exact(8)
        .map(|bits| *bits.iter().min().unwrap_or(&0))
        .collect();
    Ok(ConvolutionalDecodeResult {
        bytes,
        byte_reliability,
        path_metric,
    })
}

fn transition_score(predecessor: usize, input_bit: u8, llr_a: i16, llr_b: i16) -> i64 {
    let register = ((predecessor as u8) << 1) | input_bit;
    symbol_score(parity(register & CONVOLUTIONAL_POLYNOMIAL_A_OCTAL), llr_a)
        + symbol_score(parity(register & CONVOLUTIONAL_POLYNOMIAL_B_OCTAL), llr_b)
}

fn transition_reliability(soft_symbols: &[i16], step: usize) -> u16 {
    soft_symbols[step * 2]
        .unsigned_abs()
        .min(soft_symbols[step * 2 + 1].unsigned_abs())
}

fn symbol_score(expected: u8, llr: i16) -> i64 {
    if expected == 1 {
        i64::from(llr)
    } else {
        -i64::from(llr)
    }
}

fn add_metric(metric: i64, score: i64) -> i64 {
    if metric == UNREACHABLE_METRIC {
        UNREACHABLE_METRIC
    } else {
        metric + score
    }
}

fn pack_msb_bits(bits: &[u8]) -> Result<Vec<u8>, ConvolutionalError> {
    if !bits.len().is_multiple_of(8) || bits.iter().any(|bit| *bit > 1) {
        return Err(ConvolutionalError::InvalidBit);
    }
    Ok(bits
        .chunks_exact(8)
        .map(|chunk| chunk.iter().fold(0_u8, |byte, bit| (byte << 1) | bit))
        .collect())
}

const fn parity(value: u8) -> u8 {
    (value.count_ones() as u8) & 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hard_llrs(bits: &[u8]) -> Vec<i16> {
        bits.iter()
            .map(|bit| if *bit == 1 { 4096 } else { -4096 })
            .collect()
    }

    #[test]
    fn convolutional_kat_and_soft_round_trip_freeze_bit_order() {
        let encoded = encode(&[0xa5]).unwrap();
        assert_eq!(
            encoded,
            [
                1, 1, 0, 1, 1, 1, 1, 0, 1, 1, 1, 0, 0, 1, 0, 1, 0, 1, 1, 1, 0, 1, 0, 0, 1, 0, 1, 1
            ]
        );
        let decoded = decode(&hard_llrs(&encoded), 1).unwrap();
        assert_eq!(decoded.bytes, [0xa5]);
        assert_eq!(decoded.byte_reliability, [4096]);
        assert!(decoded.path_metric > 0);
    }

    #[test]
    fn soft_viterbi_recovers_sparse_coded_symbol_errors() {
        let input: Vec<u8> = (0..96).map(|value| value as u8).collect();
        let encoded = encode(&input).unwrap();
        let mut soft = hard_llrs(&encoded);
        for index in (19..soft.len()).step_by(97) {
            soft[index] = -soft[index];
        }
        let decoded = decode(&soft, input.len()).unwrap();
        assert_eq!(decoded.bytes, input);
    }

    #[test]
    fn convolutional_decoder_rejects_wrong_geometry() {
        assert_eq!(decode(&[0; 10], 1), Err(ConvolutionalError::InvalidLength));
        assert_eq!(encode(&[]), Err(ConvolutionalError::ResourceLimit));
    }
}
