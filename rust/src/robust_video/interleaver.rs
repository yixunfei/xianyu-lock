//! Low-memory keyed bit interleaver for the frozen robust-video profile.

use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::robust_video_wire::{INTERLEAVER_DOMAIN, LOCATOR_DESCRIPTOR_BYTES, SESSION_ID_BYTES};

const ROUND_COUNT: usize = 8;
const MAX_CYCLE_WALKS: usize = 256;
const PAYLOAD_KEY_LABEL: &[u8] = b"payload-key/v1";
const BOOTSTRAP_KEY_LABEL: &[u8] = b"bootstrap-public-key/v1";
const PERMUTATION_LABEL: &[u8] = b"permutation/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InterleaverError {
    InvalidLength,
    ResourceLimit,
    CycleWalkLimit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum InterleaverKind {
    Bootstrap = 1,
    Payload = 2,
}

#[derive(Zeroize, ZeroizeOnDrop)]
pub(crate) struct InterleaverKey([u8; 32]);

pub(crate) fn derive_payload_key(
    locator_key: &[u8; 32],
    session_id: &[u8; SESSION_ID_BYTES],
    locator_descriptor: &[u8; LOCATOR_DESCRIPTOR_BYTES],
) -> InterleaverKey {
    let mut mac = Hmac::<Sha256>::new_from_slice(locator_key).expect("HMAC accepts 32-byte keys");
    mac.update(INTERLEAVER_DOMAIN);
    mac.update(&[0]);
    mac.update(PAYLOAD_KEY_LABEL);
    mac.update(session_id);
    mac.update(locator_descriptor);
    let digest = mac.finalize().into_bytes();
    let mut key = [0_u8; 32];
    key.copy_from_slice(&digest);
    InterleaverKey(key)
}

pub(crate) fn bootstrap_public_key() -> InterleaverKey {
    let mut digest = Sha256::new();
    digest.update(INTERLEAVER_DOMAIN);
    digest.update([0]);
    digest.update(BOOTSTRAP_KEY_LABEL);
    let digest = digest.finalize();
    let mut key = [0_u8; 32];
    key.copy_from_slice(&digest);
    InterleaverKey(key)
}

pub(crate) fn interleave_bits(
    input: &[u8],
    key: &InterleaverKey,
    kind: InterleaverKind,
) -> Result<Vec<u8>, InterleaverError> {
    if input.iter().any(|bit| *bit > 1) {
        return Err(InterleaverError::InvalidLength);
    }
    let permutation = InterleaverPermutation::new(input.len(), key, kind)?;
    let mut output = vec![0_u8; input.len()];
    for (index, target) in output.iter_mut().enumerate() {
        *target = input[permutation.at(index)?];
    }
    Ok(output)
}

pub(crate) fn deinterleave_soft_symbols(
    input: &[i16],
    key: &InterleaverKey,
    kind: InterleaverKind,
) -> Result<Vec<i16>, InterleaverError> {
    let permutation = InterleaverPermutation::new(input.len(), key, kind)?;
    let mut output = vec![0_i16; input.len()];
    for (index, symbol) in input.iter().copied().enumerate() {
        output[permutation.at(index)?] = symbol;
    }
    Ok(output)
}

struct InterleaverPermutation {
    total: usize,
    bit_width: usize,
    right_bits: usize,
    right_mask: usize,
    swap_bit: usize,
    round_keys: [u64; ROUND_COUNT],
}

impl InterleaverPermutation {
    fn new(
        total: usize,
        key: &InterleaverKey,
        kind: InterleaverKind,
    ) -> Result<Self, InterleaverError> {
        if total == 0 || total > u32::MAX as usize {
            return Err(InterleaverError::ResourceLimit);
        }
        let bit_width = (usize::BITS - (total - 1).leading_zeros()) as usize;
        let right_bits = bit_width.div_ceil(2);
        let right_mask = bit_mask(right_bits)?;
        let round_keys = derive_round_keys(key, kind, total)?;
        Ok(Self {
            total,
            bit_width,
            right_bits,
            right_mask,
            swap_bit: (round_keys[0] & 1) as usize,
            round_keys,
        })
    }

    fn at(&self, input: usize) -> Result<usize, InterleaverError> {
        if input >= self.total {
            return Err(InterleaverError::InvalidLength);
        }
        let mut value = input;
        for _ in 0..MAX_CYCLE_WALKS {
            value = self.permute_power_of_two(value)?;
            if value < self.total {
                return Ok(value);
            }
        }
        Err(InterleaverError::CycleWalkLimit)
    }

    fn permute_power_of_two(&self, input: usize) -> Result<usize, InterleaverError> {
        if self.bit_width == 0 {
            return Ok(0);
        }
        if self.bit_width == 1 {
            return Ok(input ^ self.swap_bit);
        }
        let left_bits = self.bit_width - self.right_bits;
        let mut left = input >> self.right_bits;
        let mut right = input & self.right_mask;
        for (round, key) in self.round_keys.iter().copied().enumerate() {
            let output_bits = if round.is_multiple_of(2) {
                left_bits
            } else {
                self.right_bits
            };
            let mask = bit_mask(output_bits)?;
            let next_left = right;
            let next_right = left ^ (mix64((right as u64) ^ key) as usize & mask);
            left = next_left;
            right = next_right;
        }
        Ok((left << self.right_bits) | right)
    }
}

fn derive_round_keys(
    key: &InterleaverKey,
    kind: InterleaverKind,
    total: usize,
) -> Result<[u64; ROUND_COUNT], InterleaverError> {
    let total = u64::try_from(total).map_err(|_| InterleaverError::ResourceLimit)?;
    let mut round_keys = [0_u64; ROUND_COUNT];
    for (round, output) in round_keys.iter_mut().enumerate() {
        let mut mac = Hmac::<Sha256>::new_from_slice(&key.0).expect("HMAC accepts 32-byte keys");
        mac.update(INTERLEAVER_DOMAIN);
        mac.update(&[0]);
        mac.update(PERMUTATION_LABEL);
        mac.update(&[kind as u8]);
        mac.update(&total.to_be_bytes());
        mac.update(&[round as u8]);
        let digest = mac.finalize().into_bytes();
        *output = u64::from_be_bytes(
            digest[..8]
                .try_into()
                .map_err(|_| InterleaverError::InvalidLength)?,
        );
    }
    Ok(round_keys)
}

fn bit_mask(bits: usize) -> Result<usize, InterleaverError> {
    if bits == 0 {
        Ok(0)
    } else {
        1_usize
            .checked_shl(bits as u32)
            .map(|value| value - 1)
            .ok_or(InterleaverError::ResourceLimit)
    }
}

const fn mix64(mut value: u64) -> u64 {
    value ^= value >> 30;
    value = value.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    value ^= value >> 27;
    value = value.wrapping_mul(0x94d0_49bb_1331_11eb);
    value ^ (value >> 31)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interleaver_is_a_deterministic_bijection_and_soft_inverse() {
        let key = derive_payload_key(
            &[0x41; 32],
            &[0x52; SESSION_ID_BYTES],
            &[0x63; LOCATOR_DESCRIPTOR_BYTES],
        );
        let kat = InterleaverPermutation::new(17, &key, InterleaverKind::Payload).unwrap();
        assert_eq!(
            (0..17)
                .map(|index| kat.at(index).unwrap())
                .collect::<Vec<_>>(),
            vec![3, 11, 2, 6, 13, 10, 12, 14, 9, 4, 1, 16, 0, 15, 5, 8, 7]
        );
        let input: Vec<u8> = (0..251).map(|index| (index & 1) as u8).collect();
        let first = interleave_bits(&input, &key, InterleaverKind::Payload).unwrap();
        let repeated = interleave_bits(&input, &key, InterleaverKind::Payload).unwrap();
        assert_eq!(first, repeated);
        assert_ne!(first, input);
        let soft: Vec<i16> = first
            .iter()
            .map(|bit| if *bit == 1 { 4096 } else { -4096 })
            .collect();
        let restored = deinterleave_soft_symbols(&soft, &key, InterleaverKind::Payload).unwrap();
        let expected: Vec<i16> = input
            .iter()
            .map(|bit| if *bit == 1 { 4096 } else { -4096 })
            .collect();
        assert_eq!(restored, expected);
    }

    #[test]
    fn payload_permutation_is_key_session_descriptor_and_kind_separated() {
        let first = derive_payload_key(&[1; 32], &[2; 16], &[3; 23]);
        let second = derive_payload_key(&[2; 32], &[2; 16], &[3; 23]);
        let input: Vec<u8> = (0..257).map(|index| (index & 1) as u8).collect();
        assert_ne!(
            interleave_bits(&input, &first, InterleaverKind::Payload).unwrap(),
            interleave_bits(&input, &second, InterleaverKind::Payload).unwrap()
        );
        assert_ne!(
            interleave_bits(&input, &first, InterleaverKind::Payload).unwrap(),
            interleave_bits(&input, &first, InterleaverKind::Bootstrap).unwrap()
        );
    }

    #[test]
    fn bootstrap_uses_a_fixed_public_discovery_key() {
        let input: Vec<u8> = (0..127).map(|index| (index & 1) as u8).collect();
        let first = bootstrap_public_key();
        let second = bootstrap_public_key();
        assert_eq!(
            interleave_bits(&input, &first, InterleaverKind::Bootstrap).unwrap(),
            interleave_bits(&input, &second, InterleaverKind::Bootstrap).unwrap()
        );
    }
}
