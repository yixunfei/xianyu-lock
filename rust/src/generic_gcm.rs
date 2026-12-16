//! GCM composition for the optional 128-bit block-cipher catalog.
//!
//! AES uses the audited `aes-gcm` crate directly. This module exists only to
//! preserve the user-selectable Camellia, Twofish, Serpent, Kuznyechik and SM4
//! profiles. Every supported cipher has a 128-bit block size, and callers must
//! keep these profiles explicitly distinguishable from the default suite.

use cipher::{Block, BlockCipher, BlockEncrypt, BlockSizeUser, KeyInit, consts::U16};
use ghash::{GHash, Key as GHashKey, universal_hash::UniversalHash};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use crate::error::{NativeError, NativeResult};

pub const NONCE_BYTES: usize = 12;
pub const TAG_BYTES: usize = 16;

pub fn encrypt<C>(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    plaintext: &[u8],
    output: &mut [u8],
) -> NativeResult
where
    C: BlockCipher + BlockEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    validate_regions(nonce, plaintext.len(), output.len())?;
    let required = plaintext
        .len()
        .checked_add(TAG_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    if output.len() != required {
        return Err(NativeError::InvalidLength);
    }
    let cipher = C::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    let (ciphertext, tag_output) = output.split_at_mut(plaintext.len());
    apply_counter_mode(&cipher, nonce, plaintext, ciphertext);
    let tag = compute_tag(&cipher, nonce, associated_data, ciphertext)?;
    tag_output.copy_from_slice(tag.as_ref());
    Ok(())
}

pub fn decrypt<C>(
    key: &[u8],
    nonce: &[u8],
    associated_data: &[u8],
    input: &[u8],
    output: &mut [u8],
) -> NativeResult
where
    C: BlockCipher + BlockEncrypt + BlockSizeUser<BlockSize = U16> + KeyInit,
{
    let plaintext_len = input
        .len()
        .checked_sub(TAG_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    validate_regions(nonce, plaintext_len, output.len())?;
    let (ciphertext, supplied_tag) = input.split_at(plaintext_len);
    let cipher = C::new_from_slice(key).map_err(|_| NativeError::InvalidLength)?;
    let expected_tag = compute_tag(&cipher, nonce, associated_data, ciphertext)?;
    if expected_tag.ct_eq(supplied_tag).unwrap_u8() != 1 {
        return Err(NativeError::AuthenticationFailed);
    }
    apply_counter_mode(&cipher, nonce, ciphertext, output);
    Ok(())
}

fn validate_regions(nonce: &[u8], input_len: usize, output_len: usize) -> NativeResult {
    if nonce.len() != NONCE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    let required = input_len
        .checked_add(TAG_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    if output_len != input_len && output_len != required {
        return Err(NativeError::InvalidLength);
    }
    let blocks = input_len.div_ceil(TAG_BYTES);
    if blocks >= u32::MAX as usize {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn apply_counter_mode<C>(cipher: &C, nonce: &[u8], input: &[u8], output: &mut [u8])
where
    C: BlockEncrypt + BlockSizeUser<BlockSize = U16>,
{
    let mut counter = initial_counter(nonce);
    for (input_block, output_block) in input.chunks(TAG_BYTES).zip(output.chunks_mut(TAG_BYTES)) {
        increment_counter(&mut counter);
        let mut key_stream = Block::<C>::clone_from_slice(&counter);
        cipher.encrypt_block(&mut key_stream);
        for (target, (source, mask)) in output_block
            .iter_mut()
            .zip(input_block.iter().zip(key_stream.iter()))
        {
            *target = source ^ mask;
        }
    }
}

fn compute_tag<C>(
    cipher: &C,
    nonce: &[u8],
    associated_data: &[u8],
    ciphertext: &[u8],
) -> NativeResult<Zeroizing<[u8; TAG_BYTES]>>
where
    C: BlockEncrypt + BlockSizeUser<BlockSize = U16>,
{
    let aad_bits = bit_length(associated_data.len())?;
    let ciphertext_bits = bit_length(ciphertext.len())?;
    let mut hash_subkey = Block::<C>::default();
    cipher.encrypt_block(&mut hash_subkey);
    let mut ghash = GHash::new(GHashKey::from_slice(&hash_subkey));
    ghash.update_padded(associated_data);
    ghash.update_padded(ciphertext);
    let mut lengths = ghash::Block::default();
    lengths[..8].copy_from_slice(&aad_bits.to_be_bytes());
    lengths[8..].copy_from_slice(&ciphertext_bits.to_be_bytes());
    ghash.update(&[lengths]);

    let authentication_hash = ghash.finalize();
    let mut tag_mask = Block::<C>::clone_from_slice(&initial_counter(nonce));
    cipher.encrypt_block(&mut tag_mask);
    let mut tag = Zeroizing::new([0_u8; TAG_BYTES]);
    for index in 0..TAG_BYTES {
        tag[index] = authentication_hash[index] ^ tag_mask[index];
    }
    Ok(tag)
}

fn initial_counter(nonce: &[u8]) -> [u8; TAG_BYTES] {
    let mut counter = [0_u8; TAG_BYTES];
    counter[..NONCE_BYTES].copy_from_slice(nonce);
    counter[TAG_BYTES - 1] = 1;
    counter
}

fn increment_counter(counter: &mut [u8; TAG_BYTES]) {
    let value = u32::from_be_bytes(counter[12..].try_into().expect("fixed counter width"));
    counter[12..].copy_from_slice(&value.wrapping_add(1).to_be_bytes());
}

fn bit_length(byte_length: usize) -> NativeResult<u64> {
    u64::try_from(byte_length)
        .ok()
        .and_then(|length| length.checked_mul(8))
        .ok_or(NativeError::InvalidLength)
}
