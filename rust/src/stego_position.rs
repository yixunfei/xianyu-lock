use std::slice;
use std::sync::{Arc, Mutex, OnceLock};

use chacha20::ChaCha20;
use cipher::{KeyIvInit, StreamCipher};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::mac::{self, HmacAlgorithm};
use crate::protected_secret;
use crate::secure_memory::{MemoryProtection, SecureRegion};

const MAX_SESSIONS: usize = 128;
const MAX_DOMAIN_BYTES: usize = 512;
const MAX_CONTEXT_BYTES: usize = 4096;
const MAX_TOTAL: usize = 1 << 30;
const MAX_BATCH: usize = 64 * 1024;
const ROUND_COUNT: usize = 8;
const ROUND_MATERIAL_BYTES: usize = 44;
const MAX_CYCLE_WALKS: usize = 256;
const PRF_PREFIX: &[u8] = b"cipher-vault/steganography/prf-suite/v1";
const PRF_LAYER_PREFIX: &[u8] = b"cipher-vault/steganography/prf-suite/v1/layer";
const ROUND_DOMAIN: &[u8] = b"cipher-vault/steganography/position-prp/round-material/v1";

#[derive(Clone, Copy)]
struct TableDescriptor {
    offset: usize,
    entries: usize,
}

struct PositionState {
    total: usize,
    count: usize,
    bit_width: usize,
    right_bits: usize,
    right_mask: usize,
    swap_bit: usize,
    tables: SecureRegion,
    table_descriptors: Vec<TableDescriptor>,
}

pub(crate) struct PositionPermutation {
    state: PositionState,
}

impl PositionPermutation {
    pub(crate) fn from_key(
        key: &[u8],
        algorithm: u32,
        domain: &[u8],
        context: &[u8],
        total: usize,
        count: usize,
    ) -> NativeResult<Self> {
        if domain.is_empty()
            || domain.len() > MAX_DOMAIN_BYTES
            || context.len() > MAX_CONTEXT_BYTES
            || total == 0
            || total > MAX_TOTAL
            || count > total
        {
            return Err(NativeError::InvalidLength);
        }
        Ok(Self {
            state: build_state(
                key,
                LocatorAlgorithm::parse(algorithm)?,
                domain,
                context,
                total,
                count,
            )?,
        })
    }

    pub(crate) fn at(&self, index: usize) -> NativeResult<usize> {
        if index >= self.state.count {
            return Err(NativeError::InvalidParameter);
        }
        permute_range(&self.state, index)
    }

    pub(crate) const fn count(&self) -> usize {
        self.state.count
    }

    pub(crate) const fn protection(&self) -> MemoryProtection {
        self.state.tables.protection()
    }
}

struct PositionSession {
    state: Mutex<PositionState>,
}

static POSITION_TABLE: OnceLock<Mutex<HandleTable<PositionSession>>> = OnceLock::new();

fn position_table() -> &'static Mutex<HandleTable<PositionSession>> {
    POSITION_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

#[derive(Clone, Copy)]
enum LocatorAlgorithm {
    Sha256 = 1,
    Sha512 = 2,
    Sm3 = 3,
    Sha256Sm3 = 4,
    Sha512Sm3 = 5,
    Sha256Sha512Sm3 = 6,
}

impl LocatorAlgorithm {
    fn parse(value: u32) -> NativeResult<Self> {
        match value {
            1 => Ok(Self::Sha256),
            2 => Ok(Self::Sha512),
            3 => Ok(Self::Sm3),
            4 => Ok(Self::Sha256Sm3),
            5 => Ok(Self::Sha512Sm3),
            6 => Ok(Self::Sha256Sha512Sm3),
            _ => Err(NativeError::UnsupportedAlgorithm),
        }
    }

    const fn code(self) -> u8 {
        self as u8
    }

    fn primitives(self) -> &'static [HmacAlgorithm] {
        match self {
            Self::Sha256 => &[HmacAlgorithm::Sha256],
            Self::Sha512 => &[HmacAlgorithm::Sha512],
            Self::Sm3 => &[HmacAlgorithm::Sm3],
            Self::Sha256Sm3 => &[HmacAlgorithm::Sha256, HmacAlgorithm::Sm3],
            Self::Sha512Sm3 => &[HmacAlgorithm::Sha512, HmacAlgorithm::Sm3],
            Self::Sha256Sha512Sm3 => &[
                HmacAlgorithm::Sha256,
                HmacAlgorithm::Sha512,
                HmacAlgorithm::Sm3,
            ],
        }
    }
}

pub(crate) struct CreatePositionSessionRequest {
    pub(crate) key_handle: u64,
    pub(crate) algorithm: u32,
    pub(crate) domain: *const u8,
    pub(crate) domain_len: usize,
    pub(crate) context: *const u8,
    pub(crate) context_len: usize,
    pub(crate) total: usize,
    pub(crate) count: usize,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_protection: *mut u8,
}

pub(crate) fn create(request: CreatePositionSessionRequest) -> NativeResult {
    if request.output_handle.is_null()
        || request.output_protection.is_null()
        || request.domain.is_null()
        || (request.context_len > 0 && request.context.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    if request.domain_len == 0
        || request.domain_len > MAX_DOMAIN_BYTES
        || request.context_len > MAX_CONTEXT_BYTES
        || request.total == 0
        || request.total > MAX_TOTAL
        || request.count > request.total
    {
        return Err(NativeError::InvalidLength);
    }
    let algorithm = LocatorAlgorithm::parse(request.algorithm)?;
    // SAFETY: pointers were checked and lengths are bounded above.
    let domain = unsafe { slice::from_raw_parts(request.domain, request.domain_len) };
    let context = if request.context_len == 0 {
        &[]
    } else {
        // SAFETY: pointer was checked and length is bounded above.
        unsafe { slice::from_raw_parts(request.context, request.context_len) }
    };
    let state = protected_secret::with_binary_key_bytes(request.key_handle, |key| {
        build_state(
            key,
            algorithm,
            domain,
            context,
            request.total,
            request.count,
        )
    })?;
    let protection = state.tables.protection();
    let session = Arc::new(PositionSession {
        state: Mutex::new(state),
    });
    let handle = position_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(session)?;
    // SAFETY: output pointers were validated before allocating the session.
    unsafe {
        request.output_handle.write(handle);
        request.output_protection.write(protection.code());
    }
    Ok(())
}

pub(crate) fn next_batch(
    handle: u64,
    start: usize,
    output: *mut u32,
    output_capacity: usize,
    output_count: *mut usize,
) -> NativeResult {
    if output_count.is_null() || (output_capacity > 0 && output.is_null()) {
        return Err(NativeError::NullPointer);
    }
    if output_capacity == 0 || output_capacity > MAX_BATCH {
        return Err(NativeError::InvalidLength);
    }
    let session = position_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)?;
    let state = session
        .state
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    if start > state.count {
        return Err(NativeError::InvalidParameter);
    }
    // SAFETY: output is non-null and writable for output_capacity u32 values.
    let output = unsafe { slice::from_raw_parts_mut(output, output_capacity) };
    let available = state.count - start;
    let take = available.min(output_capacity);
    for (offset, slot) in output.iter_mut().take(take).enumerate() {
        let input = start
            .checked_add(offset)
            .ok_or(NativeError::InvalidLength)?;
        *slot =
            u32::try_from(permute_range(&state, input)?).map_err(|_| NativeError::InvalidLength)?;
    }
    // SAFETY: output_count was validated before acquiring the session.
    unsafe { output_count.write(take) };
    Ok(())
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    position_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn build_state(
    key: &[u8],
    algorithm: LocatorAlgorithm,
    domain: &[u8],
    context: &[u8],
    total: usize,
    count: usize,
) -> NativeResult<PositionState> {
    let seed = derive_prf(key, algorithm, domain, context, 64)?;
    let bit_width = usize::try_from(usize::BITS - (total - 1).leading_zeros())
        .map_err(|_| NativeError::InvalidLength)?;
    if bit_width <= 1 {
        let mut tables = SecureRegion::allocate(1)?;
        tables.with_initialized_mut(1, |bytes| {
            bytes[0] = 0;
            Ok(())
        })?;
        let swap_bit = if bit_width == 1 {
            let round_context = round_context(total, bit_width, 0, 1, 0)?;
            let material = seed.with_bytes(|seed_bytes| {
                derive_prf(
                    seed_bytes,
                    algorithm,
                    ROUND_DOMAIN,
                    &round_context,
                    ROUND_MATERIAL_BYTES,
                )
            })?;
            material.with_bytes(|bytes| usize::from(bytes[0] & 1))
        } else {
            0
        };
        return Ok(PositionState {
            total,
            count,
            bit_width,
            right_bits: bit_width,
            right_mask: usize::from(bit_width == 1),
            swap_bit,
            tables,
            table_descriptors: Vec::new(),
        });
    }

    let left_bits = bit_width / 2;
    let right_bits = bit_width - left_bits;
    let mut descriptors = Vec::with_capacity(ROUND_COUNT);
    let mut table_bytes = 0_usize;
    for round in 0..ROUND_COUNT {
        let input_bits = if round % 2 == 0 {
            right_bits
        } else {
            left_bits
        };
        let entries = 1_usize
            .checked_shl(u32::try_from(input_bits).map_err(|_| NativeError::InvalidLength)?)
            .ok_or(NativeError::InvalidLength)?;
        descriptors.push(TableDescriptor {
            offset: table_bytes,
            entries,
        });
        table_bytes = table_bytes
            .checked_add(entries.checked_mul(2).ok_or(NativeError::InvalidLength)?)
            .ok_or(NativeError::InvalidLength)?;
    }
    let mut tables = SecureRegion::allocate(table_bytes)?;
    tables.with_initialized_mut(table_bytes, |table_storage| {
        for (round, descriptor) in descriptors.iter().copied().enumerate() {
            let input_bits = if round % 2 == 0 {
                right_bits
            } else {
                left_bits
            };
            let output_bits = if round % 2 == 0 {
                left_bits
            } else {
                right_bits
            };
            let output_mask = (1_usize << output_bits) - 1;
            let round_context = round_context(total, bit_width, left_bits, right_bits, round)?;
            let material = seed.with_bytes(|seed_bytes| {
                derive_prf(
                    seed_bytes,
                    algorithm,
                    ROUND_DOMAIN,
                    &round_context,
                    ROUND_MATERIAL_BYTES,
                )
            })?;
            let end = descriptor
                .offset
                .checked_add(descriptor.entries * 2)
                .ok_or(NativeError::InvalidLength)?;
            let output = table_storage
                .get_mut(descriptor.offset..end)
                .ok_or(NativeError::InvalidLength)?;
            material.with_bytes(|bytes| {
                let mut cipher = ChaCha20::new_from_slices(&bytes[..32], &bytes[32..44])
                    .map_err(|_| NativeError::InvalidParameter)?;
                cipher.apply_keystream(output);
                Ok::<(), NativeError>(())
            })?;
            for entry in output.chunks_exact_mut(2) {
                let value = ((usize::from(entry[0]) << 8) | usize::from(entry[1])) & output_mask;
                entry.copy_from_slice(
                    &u16::try_from(value)
                        .map_err(|_| NativeError::InvalidLength)?
                        .to_be_bytes(),
                );
            }
            let _ = input_bits;
        }
        Ok(())
    })?;
    Ok(PositionState {
        total,
        count,
        bit_width,
        right_bits,
        right_mask: (1_usize << right_bits) - 1,
        swap_bit: 0,
        tables,
        table_descriptors: descriptors,
    })
}

fn derive_prf(
    key: &[u8],
    algorithm: LocatorAlgorithm,
    domain: &[u8],
    context: &[u8],
    output_len: usize,
) -> NativeResult<SecureRegion> {
    if key.is_empty() || domain.is_empty() || output_len == 0 || output_len > 1024 {
        return Err(NativeError::InvalidLength);
    }
    let mut output = SecureRegion::allocate(output_len)?;
    output.with_initialized_mut(output_len, |_| Ok(()))?;
    let mut output_offset = 0_usize;
    let mut counter = 0_u64;
    while output_offset < output_len {
        let initial = initial_prf_frame(algorithm, domain, context, counter)?;
        let mut state = SecureRegion::allocate(initial.len())?;
        state.replace(&initial)?;
        for (layer, primitive) in algorithm.primitives().iter().copied().enumerate() {
            let input_len = PRF_LAYER_PREFIX
                .len()
                .checked_add(1 + 3 + 4)
                .and_then(|length| length.checked_add(state.len()))
                .ok_or(NativeError::InvalidLength)?;
            let mut layer_input = SecureRegion::allocate(input_len)?;
            state.with_bytes(|state_bytes| {
                layer_input.with_initialized_mut(input_len, |bytes| {
                    let mut offset = 0;
                    bytes[offset..offset + PRF_LAYER_PREFIX.len()]
                        .copy_from_slice(PRF_LAYER_PREFIX);
                    offset += PRF_LAYER_PREFIX.len();
                    bytes[offset] = 0;
                    bytes[offset + 1] = algorithm.code();
                    bytes[offset + 2] = primitive_wire_code(primitive);
                    bytes[offset + 3] =
                        u8::try_from(layer).map_err(|_| NativeError::InvalidLength)?;
                    offset += 4;
                    bytes[offset..offset + 4].copy_from_slice(
                        &u32::try_from(state_bytes.len())
                            .map_err(|_| NativeError::InvalidLength)?
                            .to_be_bytes(),
                    );
                    offset += 4;
                    bytes[offset..].copy_from_slice(state_bytes);
                    Ok(())
                })
            })?;
            let mut next = SecureRegion::allocate(primitive.output_bytes())?;
            next.with_initialized_mut(primitive.output_bytes(), |digest| {
                layer_input
                    .with_bytes(|input| mac::calculate_into_slices(primitive, key, input, digest))
            })?;
            state = next;
        }
        let take = state.len().min(output_len - output_offset);
        state.with_bytes(|state_bytes| {
            output.with_bytes_mut(|output_bytes| {
                output_bytes[output_offset..output_offset + take]
                    .copy_from_slice(&state_bytes[..take]);
            });
        });
        output_offset += take;
        counter = counter.checked_add(1).ok_or(NativeError::InvalidLength)?;
    }
    Ok(output)
}

fn initial_prf_frame(
    algorithm: LocatorAlgorithm,
    domain: &[u8],
    context: &[u8],
    counter: u64,
) -> NativeResult<Vec<u8>> {
    let capacity = PRF_PREFIX
        .len()
        .checked_add(2 + 4 + domain.len() + 4 + context.len() + 8)
        .ok_or(NativeError::InvalidLength)?;
    let mut frame = Vec::with_capacity(capacity);
    frame.extend_from_slice(PRF_PREFIX);
    frame.push(0);
    frame.push(algorithm.code());
    frame.extend_from_slice(
        &u32::try_from(domain.len())
            .map_err(|_| NativeError::InvalidLength)?
            .to_be_bytes(),
    );
    frame.extend_from_slice(domain);
    frame.extend_from_slice(
        &u32::try_from(context.len())
            .map_err(|_| NativeError::InvalidLength)?
            .to_be_bytes(),
    );
    frame.extend_from_slice(context);
    frame.extend_from_slice(&counter.to_be_bytes());
    Ok(frame)
}

fn primitive_wire_code(algorithm: HmacAlgorithm) -> u8 {
    match algorithm {
        HmacAlgorithm::Sha256 => 1,
        HmacAlgorithm::Sha512 => 2,
        HmacAlgorithm::Sm3 => 3,
        HmacAlgorithm::Sha1 | HmacAlgorithm::Whirlpool => 0,
    }
}

fn round_context(
    total: usize,
    bit_width: usize,
    left_bits: usize,
    right_bits: usize,
    round: usize,
) -> NativeResult<[u8; 12]> {
    let mut context = [0_u8; 12];
    context[..4].copy_from_slice(
        &u32::try_from(total)
            .map_err(|_| NativeError::InvalidLength)?
            .to_be_bytes(),
    );
    context[4] = u8::try_from(bit_width).map_err(|_| NativeError::InvalidLength)?;
    context[5] = u8::try_from(left_bits).map_err(|_| NativeError::InvalidLength)?;
    context[6] = u8::try_from(right_bits).map_err(|_| NativeError::InvalidLength)?;
    context[7] = u8::try_from(round).map_err(|_| NativeError::InvalidLength)?;
    context[8..].copy_from_slice(&(ROUND_COUNT as u32).to_be_bytes());
    Ok(context)
}

fn permute_range(state: &PositionState, input: usize) -> NativeResult<usize> {
    if input >= state.total {
        return Err(NativeError::InvalidParameter);
    }
    let mut value = input;
    for _ in 0..MAX_CYCLE_WALKS {
        value = permute_power_of_two(state, value)?;
        if value < state.total {
            return Ok(value);
        }
    }
    Err(NativeError::InvalidLength)
}

fn permute_power_of_two(state: &PositionState, input: usize) -> NativeResult<usize> {
    if state.bit_width == 0 {
        return Ok(0);
    }
    if state.bit_width == 1 {
        return Ok(input ^ state.swap_bit);
    }
    let mut left = input >> state.right_bits;
    let mut right = input & state.right_mask;
    state.tables.with_bytes(|tables| {
        for descriptor in &state.table_descriptors {
            if right >= descriptor.entries {
                return Err(NativeError::CryptoFailure);
            }
            let offset = descriptor
                .offset
                .checked_add(right * 2)
                .ok_or(NativeError::InvalidLength)?;
            let entry = tables
                .get(offset..offset + 2)
                .ok_or(NativeError::CryptoFailure)?;
            let next_left = right;
            let next_right = left ^ usize::from(u16::from_be_bytes([entry[0], entry[1]]));
            left = next_left;
            right = next_right;
        }
        Ok((left << state.right_bits) | right)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(key: &[u8], total: usize, count: usize) -> Vec<u32> {
        let state = build_state(
            key,
            LocatorAlgorithm::Sha256Sha512Sm3,
            b"image-position-seed/payload",
            b"public carrier context",
            total,
            count,
        )
        .unwrap();
        (0..count)
            .map(|index| u32::try_from(permute_range(&state, index).unwrap()).unwrap())
            .collect()
    }

    #[test]
    fn sequence_is_deterministic_unique_and_bounded() {
        let first = collect(&[0x41; 64], 10_003, 10_003);
        let repeated = collect(&[0x41; 64], 10_003, 10_003);
        assert_eq!(first, repeated);
        let mut sorted = first.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), 10_003);
        assert!(sorted.iter().all(|value| *value < 10_003));
    }

    #[test]
    fn sequence_is_key_separated() {
        assert_ne!(
            collect(&[0x11; 64], 4099, 512),
            collect(&[0x12; 64], 4099, 512)
        );
    }
}
