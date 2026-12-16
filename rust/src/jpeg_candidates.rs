use std::slice;
use std::sync::{Arc, Mutex, OnceLock};

use libjpeg_turbo_rs::JpegCoefficients;
use libjpeg_turbo_rs::common::quant_table::ZIGZAG_ORDER;
use sha2::{Digest, Sha256};

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::jpeg_probe;
use crate::protected_secret;
use crate::stego_position::PositionPermutation;

const MIN_FREQUENCY_INDEX: usize = 5;
const MAX_FREQUENCY_INDEX: usize = 32;
const ACTIVITY_FREQUENCY_END: usize = 40;
const MAX_QUANTIZATION_STEP: u16 = 96;
const MIN_CANDIDATES_PER_BLOCK: u32 = 2;
const TEXTURE_EXCLUSION_PERCENT: u64 = 35;
const MAX_OCCUPANCY_BASIS_POINTS: u32 = 1500;
const BASIS_POINTS: u64 = 10_000;
const POSITION_ALGORITHM_SHA256: u32 = 1;
const CANDIDATE_ORDER_DOMAIN: &[u8] = b"cipher-vault/steganography/jpeg-candidate-order/v1";
const CANDIDATE_CONTEXT_DOMAIN: &[u8] = b"cipher-vault/steganography/jpeg-candidate-context/v1";
const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_SESSIONS: usize = 64;
const MAX_BATCH: usize = 64 * 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JpegCandidateFacts {
    pub(crate) raw_pair_stable_count: u32,
    pub(crate) textured_candidate_count: u32,
    pub(crate) textured_block_count: u32,
    pub(crate) texture_threshold_bucket: u8,
    pub(crate) maximum_occupancy_basis_points: u32,
    pub(crate) ordered_candidate_limit: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct JpegCandidateCoordinate {
    pub(crate) block_index: u32,
    pub(crate) coefficient_index: u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct JpegCandidateFactsOutput {
    pub(crate) raw_pair_stable_count: u32,
    pub(crate) textured_candidate_count: u32,
    pub(crate) textured_block_count: u32,
    pub(crate) texture_threshold_bucket: u32,
    pub(crate) maximum_occupancy_basis_points: u32,
    pub(crate) ordered_candidate_limit: u32,
}

impl From<JpegCandidateFacts> for JpegCandidateFactsOutput {
    fn from(value: JpegCandidateFacts) -> Self {
        Self {
            raw_pair_stable_count: value.raw_pair_stable_count,
            textured_candidate_count: value.textured_candidate_count,
            textured_block_count: value.textured_block_count,
            texture_threshold_bucket: u32::from(value.texture_threshold_bucket),
            maximum_occupancy_basis_points: value.maximum_occupancy_basis_points,
            ordered_candidate_limit: value.ordered_candidate_limit,
        }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub(crate) struct JpegCandidateMask {
    block_masks: Vec<u64>,
    prefix_counts: Vec<u32>,
    facts: JpegCandidateFacts,
}

impl JpegCandidateMask {
    pub(crate) fn build(coefficients: &JpegCoefficients) -> NativeResult<Self> {
        let (luma, quantization) = validate_luma_layout(coefficients)?;
        let (histogram, raw_pair_stable_count, scored_blocks) =
            build_activity_histogram(&luma.blocks, quantization)?;
        let threshold = texture_threshold(&histogram, scored_blocks);
        let mut block_masks = Vec::with_capacity(luma.blocks.len());
        let mut textured_block_count = 0_u32;
        for block in &luma.blocks {
            let mask = pair_stable_mask(block, quantization);
            let textured = mask.count_ones() >= MIN_CANDIDATES_PER_BLOCK
                && activity_bucket(block, quantization) >= threshold;
            block_masks.push(if textured { mask } else { 0 });
            textured_block_count = textured_block_count
                .checked_add(u32::from(textured))
                .ok_or(NativeError::InvalidLength)?;
        }
        let prefix_counts = build_prefix_counts(&block_masks)?;
        let textured_candidate_count = *prefix_counts.last().unwrap_or(&0);
        let ordered_candidate_limit = occupancy_limit(textured_candidate_count);
        Ok(Self {
            block_masks,
            prefix_counts,
            facts: JpegCandidateFacts {
                raw_pair_stable_count,
                textured_candidate_count,
                textured_block_count,
                texture_threshold_bucket: threshold,
                maximum_occupancy_basis_points: MAX_OCCUPANCY_BASIS_POINTS,
                ordered_candidate_limit,
            },
        })
    }

    pub(crate) const fn facts(&self) -> JpegCandidateFacts {
        self.facts
    }

    pub(crate) fn select(&self, ordinal: u32) -> NativeResult<JpegCandidateCoordinate> {
        if ordinal >= self.facts.textured_candidate_count {
            return Err(NativeError::InvalidParameter);
        }
        let prefix_index = self
            .prefix_counts
            .partition_point(|count| *count <= ordinal);
        let block_index = prefix_index
            .checked_sub(1)
            .ok_or(NativeError::InvalidParameter)?;
        let within_block = ordinal - self.prefix_counts[block_index];
        let coefficient_index = select_set_bit(self.block_masks[block_index], within_block)?;
        Ok(JpegCandidateCoordinate {
            block_index: u32::try_from(block_index).map_err(|_| NativeError::InvalidLength)?,
            coefficient_index,
        })
    }
}

pub(crate) struct JpegCandidateOrder {
    mask: JpegCandidateMask,
    permutation: PositionPermutation,
    excluded_ordinals: Vec<u32>,
}

struct JpegCandidateSession {
    order: JpegCandidateOrder,
}

static CANDIDATE_SESSIONS: OnceLock<Mutex<HandleTable<JpegCandidateSession>>> = OnceLock::new();

fn candidate_sessions() -> &'static Mutex<HandleTable<JpegCandidateSession>> {
    CANDIDATE_SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

impl JpegCandidateOrder {
    pub(crate) fn from_key(
        mask: JpegCandidateMask,
        key: &[u8],
        context: &[u8],
    ) -> NativeResult<Self> {
        let facts = mask.facts();
        Self::from_key_with_layout(
            mask,
            key,
            CANDIDATE_ORDER_DOMAIN,
            context,
            facts.ordered_candidate_limit as usize,
            &[],
        )
    }

    pub(crate) fn from_key_with_layout(
        mask: JpegCandidateMask,
        key: &[u8],
        domain: &[u8],
        context: &[u8],
        count: usize,
        excluded_ordinals: &[u32],
    ) -> NativeResult<Self> {
        let facts = mask.facts();
        let total = usize::try_from(facts.textured_candidate_count)
            .map_err(|_| NativeError::InvalidLength)?;
        let excluded_ordinals = normalize_excluded_ordinals(excluded_ordinals, total)?;
        let available = total
            .checked_sub(excluded_ordinals.len())
            .ok_or(NativeError::InvalidLength)?;
        if count == 0 || count > available {
            return Err(NativeError::InvalidLength);
        }
        let permutation = PositionPermutation::from_key(
            key,
            POSITION_ALGORITHM_SHA256,
            domain,
            context,
            available,
            count,
        )?;
        Ok(Self {
            mask,
            permutation,
            excluded_ordinals,
        })
    }

    pub(crate) fn from_protected_key(
        mask: JpegCandidateMask,
        key_handle: u64,
        context: &[u8],
    ) -> NativeResult<Self> {
        protected_secret::with_binary_key_bytes(key_handle, move |key| {
            Self::from_key(mask, key, context)
        })
    }

    #[cfg(test)]
    pub(crate) fn from_coefficients_with_key(
        coefficients: &JpegCoefficients,
        key: &[u8],
    ) -> NativeResult<Self> {
        let mask = JpegCandidateMask::build(coefficients)?;
        let context = candidate_context(coefficients, mask.facts());
        Self::from_key(mask, key, &context)
    }

    pub(crate) const fn count(&self) -> usize {
        self.permutation.count()
    }

    pub(crate) fn at(&self, index: usize) -> NativeResult<JpegCandidateCoordinate> {
        let ordinal = self.ordinal_at(index)?;
        self.mask
            .select(u32::try_from(ordinal).map_err(|_| NativeError::InvalidLength)?)
    }

    pub(crate) fn ordinal_at(&self, index: usize) -> NativeResult<usize> {
        let compact = self.permutation.at(index)?;
        if self.excluded_ordinals.is_empty() {
            return Ok(compact);
        }
        select_non_excluded_ordinal(compact, &self.excluded_ordinals)
    }

    pub(crate) const fn facts(&self) -> JpegCandidateFacts {
        self.mask.facts()
    }

    pub(crate) const fn protection(&self) -> crate::secure_memory::MemoryProtection {
        self.permutation.protection()
    }
}

pub(crate) fn create_session(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    output_handle: *mut u64,
    output_facts: *mut JpegCandidateFactsOutput,
    output_protection: *mut u8,
) -> NativeResult {
    if input.is_null()
        || output_handle.is_null()
        || output_facts.is_null()
        || output_protection.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    if input_len == 0 || input_len > MAX_INPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller supplies a readable region and the length was bounded.
    let input = unsafe { slice::from_raw_parts(input, input_len) };
    let coefficients = jpeg_probe::read_validated_coefficients(input)?;
    let mask = JpegCandidateMask::build(&coefficients)?;
    let context = candidate_context(&coefficients, mask.facts());
    let order = JpegCandidateOrder::from_protected_key(mask, key_handle, &context)?;
    let facts = order.facts();
    let protection = order.protection();
    let handle = candidate_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(JpegCandidateSession { order }))?;
    // SAFETY: both output pointers were validated before allocating the session.
    unsafe {
        output_handle.write(handle);
        output_facts.write(JpegCandidateFactsOutput::from(facts));
        output_protection.write(protection.code());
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
    let session = candidate_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)?;
    if start > session.order.count() {
        return Err(NativeError::InvalidParameter);
    }
    let take = (session.order.count() - start).min(output_capacity);
    // SAFETY: output is non-null and writable for output_capacity u32 values.
    let output = unsafe { slice::from_raw_parts_mut(output, output_capacity) };
    for (offset, slot) in output.iter_mut().take(take).enumerate() {
        let coordinate = session.order.at(start + offset)?;
        *slot = coordinate
            .block_index
            .checked_mul(64)
            .and_then(|value| value.checked_add(u32::from(coordinate.coefficient_index)))
            .ok_or(NativeError::InvalidLength)?;
    }
    // SAFETY: output_count is a validated writable pointer.
    unsafe { output_count.write(take) };
    Ok(())
}

pub(crate) fn destroy_session(handle: u64) -> NativeResult {
    candidate_sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_candidate_session_create(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    output_handle: *mut u64,
    output_facts: *mut JpegCandidateFactsOutput,
    output_protection: *mut u8,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        create_session(
            input,
            input_len,
            key_handle,
            output_handle,
            output_facts,
            output_protection,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_candidate_session_next(
    handle: u64,
    start: usize,
    output: *mut u32,
    output_capacity: usize,
    output_count: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        next_batch(handle, start, output, output_capacity, output_count)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_candidate_session_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| destroy_session(handle))
}

fn candidate_context(coefficients: &JpegCoefficients, facts: JpegCandidateFacts) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(CANDIDATE_CONTEXT_DOMAIN);
    digest.update(coefficients.width.to_be_bytes());
    digest.update(coefficients.height.to_be_bytes());
    digest.update([coefficients.effective_precision()]);
    digest.update((coefficients.components.len() as u32).to_be_bytes());
    for component in &coefficients.components {
        digest.update([
            component.component_id,
            component.h_sampling,
            component.v_sampling,
            component.quant_table_index,
        ]);
        digest.update((component.blocks_x as u64).to_be_bytes());
        digest.update((component.blocks_y as u64).to_be_bytes());
    }
    for table in &coefficients.quant_tables {
        for value in table {
            digest.update(value.to_be_bytes());
        }
    }
    digest.update(facts.textured_candidate_count.to_be_bytes());
    for block in &coefficients.components[0].blocks {
        for coefficient in block {
            let magnitude = coefficient.unsigned_abs() & !1;
            digest.update(magnitude.to_be_bytes());
            digest.update([u8::from(coefficient.is_negative())]);
        }
    }
    digest.finalize().into()
}

pub(crate) fn build_candidate_context(
    coefficients: &JpegCoefficients,
    facts: JpegCandidateFacts,
) -> [u8; 32] {
    candidate_context(coefficients, facts)
}

fn normalize_excluded_ordinals(excluded: &[u32], total: usize) -> NativeResult<Vec<u32>> {
    let mut normalized = excluded.to_vec();
    normalized.sort_unstable();
    normalized.dedup();
    if normalized
        .iter()
        .any(|ordinal| usize::try_from(*ordinal).map_or(true, |value| value >= total))
    {
        return Err(NativeError::InvalidParameter);
    }
    if normalized.len() != excluded.len() {
        return Err(NativeError::InvalidParameter);
    }
    Ok(normalized)
}

fn select_non_excluded_ordinal(compact: usize, excluded_ordinals: &[u32]) -> NativeResult<usize> {
    let mut low = compact;
    let mut high = compact
        .checked_add(excluded_ordinals.len())
        .ok_or(NativeError::InvalidLength)?;
    while low < high {
        let middle = low + (high - low) / 2;
        let excluded_before_or_at = excluded_ordinals.partition_point(|ordinal| {
            usize::try_from(*ordinal).is_ok_and(|value| value <= middle)
        });
        let non_excluded_before_or_at = middle
            .checked_sub(excluded_before_or_at)
            .ok_or(NativeError::InvalidLength)?;
        if non_excluded_before_or_at < compact {
            low = middle.checked_add(1).ok_or(NativeError::InvalidLength)?;
        } else {
            high = middle;
        }
    }
    Ok(low)
}

fn validate_luma_layout(
    coefficients: &JpegCoefficients,
) -> NativeResult<(&libjpeg_turbo_rs::ComponentCoefficients, &[u16; 64])> {
    let luma = coefficients
        .components
        .first()
        .ok_or(NativeError::InvalidParameter)?;
    if luma.blocks.is_empty()
        || luma.blocks.len()
            != luma
                .blocks_x
                .checked_mul(luma.blocks_y)
                .ok_or(NativeError::InvalidLength)?
    {
        return Err(NativeError::InvalidParameter);
    }
    let quantization = coefficients
        .quant_tables
        .get(usize::from(luma.quant_table_index))
        .ok_or(NativeError::InvalidParameter)?;
    if quantization.contains(&0) {
        return Err(NativeError::InvalidParameter);
    }
    Ok((luma, quantization))
}

fn build_activity_histogram(
    blocks: &[[i16; 64]],
    quantization: &[u16; 64],
) -> NativeResult<([u32; 64], u32, u32)> {
    let mut histogram = [0_u32; 64];
    let mut raw_candidate_count = 0_u32;
    let mut scored_blocks = 0_u32;
    for block in blocks {
        let candidate_count = pair_stable_mask(block, quantization).count_ones();
        raw_candidate_count = raw_candidate_count
            .checked_add(candidate_count)
            .ok_or(NativeError::InvalidLength)?;
        if candidate_count < MIN_CANDIDATES_PER_BLOCK {
            continue;
        }
        let bucket = usize::from(activity_bucket(block, quantization));
        histogram[bucket] = histogram[bucket]
            .checked_add(1)
            .ok_or(NativeError::InvalidLength)?;
        scored_blocks = scored_blocks
            .checked_add(1)
            .ok_or(NativeError::InvalidLength)?;
    }
    Ok((histogram, raw_candidate_count, scored_blocks))
}

fn pair_stable_mask(block: &[i16; 64], quantization: &[u16; 64]) -> u64 {
    let mut mask = 0_u64;
    for coefficient_index in MIN_FREQUENCY_INDEX..=MAX_FREQUENCY_INDEX {
        let coefficient = block[coefficient_index];
        let natural_index = ZIGZAG_ORDER[coefficient_index];
        let canonical_magnitude = coefficient.unsigned_abs() & !1;
        if canonical_magnitude >= 2
            && coefficient != i16::MIN
            && quantization[natural_index] <= MAX_QUANTIZATION_STEP
        {
            mask |= 1_u64 << coefficient_index;
        }
    }
    mask
}

fn activity_bucket(block: &[i16; 64], quantization: &[u16; 64]) -> u8 {
    let mut activity = 0_u64;
    for coefficient_index in 1..=ACTIVITY_FREQUENCY_END {
        let canonical_magnitude = u64::from(block[coefficient_index].unsigned_abs() & !1);
        let quantization_step = u64::from(quantization[ZIGZAG_ORDER[coefficient_index]]);
        activity = activity.saturating_add(canonical_magnitude.saturating_mul(quantization_step));
    }
    if activity == 0 {
        0
    } else {
        (u64::BITS - 1 - activity.leading_zeros()) as u8
    }
}

fn texture_threshold(histogram: &[u32; 64], scored_blocks: u32) -> u8 {
    if scored_blocks == 0 {
        return u8::MAX;
    }
    let excluded_rank = u64::from(scored_blocks) * TEXTURE_EXCLUSION_PERCENT / 100;
    let mut cumulative = 0_u64;
    for (bucket, count) in histogram.iter().copied().enumerate() {
        cumulative += u64::from(count);
        if cumulative > excluded_rank {
            return bucket as u8;
        }
    }
    63
}

fn build_prefix_counts(block_masks: &[u64]) -> NativeResult<Vec<u32>> {
    let mut prefix = Vec::with_capacity(block_masks.len() + 1);
    prefix.push(0_u32);
    for mask in block_masks {
        let next = prefix
            .last()
            .copied()
            .unwrap_or(0)
            .checked_add(mask.count_ones())
            .ok_or(NativeError::InvalidLength)?;
        prefix.push(next);
    }
    Ok(prefix)
}

fn occupancy_limit(candidate_count: u32) -> u32 {
    ((u64::from(candidate_count) * u64::from(MAX_OCCUPANCY_BASIS_POINTS)) / BASIS_POINTS) as u32
}

fn select_set_bit(mut mask: u64, ordinal: u32) -> NativeResult<u8> {
    for _ in 0..ordinal {
        mask &= mask.wrapping_sub(1);
    }
    if mask == 0 {
        return Err(NativeError::InvalidParameter);
    }
    u8::try_from(mask.trailing_zeros()).map_err(|_| NativeError::InvalidLength)
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use libjpeg_turbo_rs::{PixelFormat, Subsampling, compress};

    use super::*;

    #[test]
    fn mask_is_invariant_under_pair_stable_parity_changes() {
        let mut coefficients = fixture_coefficients();
        let before = JpegCandidateMask::build(&coefficients).expect("candidate mask");
        let facts = before.facts();
        let context_before = candidate_context(&coefficients, facts);
        assert!(facts.textured_candidate_count > 100);

        for ordinal in 0..facts.textured_candidate_count {
            let coordinate = before.select(ordinal).expect("candidate coordinate");
            toggle_pair_stable(&mut coefficients, coordinate);
        }

        let after = JpegCandidateMask::build(&coefficients).expect("rebuilt candidate mask");
        let context_after = candidate_context(&coefficients, after.facts());
        assert_eq!(after, before);
        assert_eq!(context_after, context_before);
    }

    #[test]
    fn keyed_order_is_deterministic_unique_and_limited_to_fifteen_percent() {
        let coefficients = fixture_coefficients();
        let mask = JpegCandidateMask::build(&coefficients).expect("candidate mask");
        let expected_limit = mask.facts().textured_candidate_count * 15 / 100;
        let first = JpegCandidateOrder::from_key(mask, &[7_u8; 32], b"fixture-context")
            .expect("candidate order");
        assert_eq!(first.count(), expected_limit as usize);
        assert_eq!(first.facts().ordered_candidate_limit, expected_limit);

        let first_positions = ordered_positions(&first);
        assert_eq!(
            first_positions
                .iter()
                .copied()
                .collect::<HashSet<_>>()
                .len(),
            first_positions.len()
        );

        let same_mask = JpegCandidateMask::build(&coefficients).expect("same mask");
        let same = JpegCandidateOrder::from_key(same_mask, &[7_u8; 32], b"fixture-context")
            .expect("same order");
        assert_eq!(ordered_positions(&same), first_positions);

        let other_mask = JpegCandidateMask::build(&coefficients).expect("other mask");
        let other = JpegCandidateOrder::from_key(other_mask, &[8_u8; 32], b"fixture-context")
            .expect("other order");
        assert_ne!(ordered_positions(&other), first_positions);
    }

    #[test]
    fn mask_excludes_unstable_sensitive_and_high_step_coefficients() {
        let mut coefficients = minimal_coefficients(2);
        let quantization = &mut coefficients.quant_tables[0];
        coefficients.components[0].blocks[0][1] = 8;
        coefficients.components[0].blocks[0][5] = 1;
        coefficients.components[0].blocks[0][6] = 2;
        coefficients.components[0].blocks[0][7] = -3;
        coefficients.components[0].blocks[0][33] = 8;
        quantization[ZIGZAG_ORDER[8]] = 97;
        coefficients.components[0].blocks[0][8] = 4;
        coefficients.components[0].blocks[1][6] = 4;

        let mask = JpegCandidateMask::build(&coefficients).expect("manual mask");
        let facts = mask.facts();
        assert_eq!(facts.raw_pair_stable_count, 3);
        assert_eq!(facts.textured_candidate_count, 2);
        assert_eq!(mask.select(0).expect("first").coefficient_index, 6);
        assert_eq!(mask.select(1).expect("second").coefficient_index, 7);
    }

    #[test]
    fn blocks_without_two_candidates_do_not_enter_texture_mask() {
        let mut coefficients = minimal_coefficients(2);
        coefficients.components[0].blocks[0][6] = 2;
        coefficients.components[0].blocks[1][6] = 8;
        coefficients.components[0].blocks[1][7] = -6;
        coefficients.components[0].blocks[1][8] = 4;

        let mask = JpegCandidateMask::build(&coefficients).expect("manual mask");
        assert_eq!(mask.facts().raw_pair_stable_count, 4);
        assert_eq!(mask.facts().textured_block_count, 1);
        assert_eq!(mask.facts().textured_candidate_count, 3);
        assert_eq!(mask.select(0).expect("first").block_index, 1);
    }

    #[test]
    fn candidate_session_batches_packed_coordinates_and_rejects_destroyed_handle() {
        let coefficients = fixture_coefficients();
        let mask = JpegCandidateMask::build(&coefficients).expect("candidate mask");
        let order = JpegCandidateOrder::from_key(mask, &[9_u8; 32], b"session-context")
            .expect("candidate order");
        let expected: Vec<u32> = (0..8)
            .map(|index| {
                let coordinate = order.at(index).expect("coordinate");
                coordinate.block_index * 64 + u32::from(coordinate.coefficient_index)
            })
            .collect();
        let handle = candidate_sessions()
            .lock()
            .expect("candidate table")
            .insert(Arc::new(JpegCandidateSession { order }))
            .expect("session handle");
        let mut output = [0_u32; 8];
        let mut output_count = 0_usize;
        next_batch(
            handle,
            0,
            output.as_mut_ptr(),
            output.len(),
            &mut output_count,
        )
        .expect("candidate batch");
        assert_eq!(output_count, expected.len());
        assert_eq!(output.as_slice(), expected.as_slice());
        destroy_session(handle).expect("destroy session");
        assert_eq!(
            next_batch(
                handle,
                0,
                output.as_mut_ptr(),
                output.len(),
                &mut output_count,
            ),
            Err(NativeError::InvalidHandle)
        );
    }

    #[test]
    fn ffi_session_create_consumes_an_opaque_protected_key_handle() {
        let password: Vec<u16> = "jpeg-candidate-test".encode_utf16().collect();
        let mut credential_handle = 0_u64;
        let mut protection = 0_u8;
        protected_secret::create_credential_utf16(
            password.as_ptr(),
            password.len(),
            64,
            &mut credential_handle,
            &mut protection,
        )
        .expect("credential handle");
        let mut key_handle = 0_u64;
        let mut workspace_protection = 0_u8;
        protected_secret::derive_argon2id_key(protected_secret::DeriveArgon2idKeyRequest {
            credential_handle,
            salt: b"jpeg-order-salt!".as_ptr(),
            salt_len: b"jpeg-order-salt!".len(),
            memory_kib: 32,
            iterations: 3,
            parallelism: 1,
            output_len: 32,
            output_handle: &mut key_handle,
            output_key_protection: &mut protection,
            output_workspace_protection: &mut workspace_protection,
        })
        .expect("opaque candidate key");

        let jpeg = fixture_jpeg();
        let mut session_handle = 0_u64;
        let mut facts = JpegCandidateFactsOutput::default();
        let mut session_protection = 0_u8;
        create_session(
            jpeg.as_ptr(),
            jpeg.len(),
            key_handle,
            &mut session_handle,
            &mut facts,
            &mut session_protection,
        )
        .expect("candidate session");
        assert!(session_handle > 0);
        assert!(facts.ordered_candidate_limit > 0);
        assert!(session_protection > 0);
        destroy_session(session_handle).expect("destroy candidate session");
        protected_secret::destroy(key_handle).expect("destroy key");
        protected_secret::destroy(credential_handle).expect("destroy credential");
    }

    fn fixture_coefficients() -> JpegCoefficients {
        let jpeg = fixture_jpeg();
        libjpeg_turbo_rs::read_coefficients(&jpeg).expect("fixture coefficients")
    }

    fn fixture_jpeg() -> Vec<u8> {
        const WIDTH: usize = 128;
        const HEIGHT: usize = 96;
        let mut pixels = Vec::with_capacity(WIDTH * HEIGHT * 3);
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                let noise = ((x * 37 + y * 73 + x * y * 3) & 0xff) as u8;
                pixels.extend_from_slice(&[
                    noise,
                    noise.rotate_left(3).wrapping_add((x * 5) as u8),
                    noise.rotate_right(2).wrapping_add((y * 7) as u8),
                ]);
            }
        }
        compress(
            &pixels,
            WIDTH,
            HEIGHT,
            PixelFormat::Rgb,
            82,
            Subsampling::S420,
        )
        .expect("JPEG fixture")
    }

    fn minimal_coefficients(block_count: usize) -> JpegCoefficients {
        JpegCoefficients {
            width: u16::try_from(block_count * 8).expect("test width"),
            height: 8,
            data_precision: 8,
            components: vec![libjpeg_turbo_rs::ComponentCoefficients {
                blocks: vec![[0_i16; 64]; block_count],
                blocks_x: block_count,
                blocks_y: 1,
                h_sampling: 1,
                v_sampling: 1,
                quant_table_index: 0,
                component_id: 1,
            }],
            quant_tables: vec![[1_u16; 64]],
            restart_interval: 0,
            density_unit: 0,
            x_density: 1,
            y_density: 1,
            saw_jfif_marker: false,
            adobe_transform: None,
        }
    }

    fn toggle_pair_stable(
        coefficients: &mut JpegCoefficients,
        coordinate: JpegCandidateCoordinate,
    ) {
        let coefficient = &mut coefficients.components[0].blocks[coordinate.block_index as usize]
            [coordinate.coefficient_index as usize];
        let magnitude = coefficient.unsigned_abs();
        let new_magnitude = if magnitude & 1 == 0 {
            magnitude + 1
        } else {
            magnitude - 1
        };
        *coefficient = if coefficient.is_negative() {
            -(new_magnitude as i16)
        } else {
            new_magnitude as i16
        };
    }

    fn ordered_positions(order: &JpegCandidateOrder) -> Vec<(u32, u8)> {
        (0..order.count())
            .map(|index| {
                let coordinate = order.at(index).expect("ordered coordinate");
                (coordinate.block_index, coordinate.coefficient_index)
            })
            .collect()
    }
}
