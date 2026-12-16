use std::slice;

use libjpeg_turbo_rs::{
    JpegCoefficients, write_coefficients_optimized, write_coefficients_progressive,
};
use sha2::{Digest, Sha256};

use crate::error::{NativeError, NativeResult};
use crate::jpeg_candidates::{JpegCandidateMask, JpegCandidateOrder, build_candidate_context};
use crate::jpeg_matrix_codec::{embed_matrix_bits, ensure_matrix_capacity, extract_matrix_bits};
use crate::jpeg_probe;
use crate::protected_secret;

const MAX_INPUT_BYTES: usize = 128 * 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 128 * 1024 * 1024;
const LOCATOR_DESCRIPTOR_BYTES: usize = 23;
const LOCATOR_BITS: usize = LOCATOR_DESCRIPTOR_BYTES * 8;
const LOCATOR_GROUPS: usize = LOCATOR_BITS.div_ceil(3);
const LOCATOR_POSITION_COUNT: usize = LOCATOR_GROUPS * 7;
const BLOCK_HEADER_BYTES: usize = 10;
const BLOCK_CHECKSUM_BYTES: usize = 16;
const BLOCK_MAGIC: &[u8; 4] = b"CVSB";
const BLOCK_VERSION: u8 = 1;
const BLOCK_FLAGS: u8 = 0;
const MAX_BLOCK_BYTES: usize = MAX_OUTPUT_BYTES;
const PUBLIC_LOCATOR_DOMAIN: &[u8] = b"cipher-vault/steganography/jpeg-public-locator/v1";
const PAYLOAD_ORDER_DOMAIN: &[u8] = b"cipher-vault/steganography/jpeg-payload-order/v1";
const PUBLIC_KEY_DOMAIN: &[u8] = b"cipher-vault/steganography/jpeg-public-locator-key/v1";

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct JpegProtocolFactsOutput {
    pub(crate) textured_candidate_count: u32,
    pub(crate) ordered_candidate_limit: u32,
    pub(crate) locator_supported: u32,
    pub(crate) locator_position_count: u32,
    pub(crate) payload_candidate_limit: u32,
    pub(crate) payload_capacity_bits: u64,
    pub(crate) payload_capacity_bytes: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct JpegEmbedStatsOutput {
    pub(crate) locator_bits: u32,
    pub(crate) payload_bits: u64,
    pub(crate) locator_modified_coefficients: u32,
    pub(crate) payload_modified_coefficients: u32,
    pub(crate) output_bytes: u64,
    pub(crate) secure_memory_protection: u8,
}

struct ProtocolOrders {
    public: JpegCandidateOrder,
    payload: JpegCandidateOrder,
}

struct PreparedPayloadExtraction {
    coefficients: JpegCoefficients,
    order: JpegCandidateOrder,
    required_bytes: usize,
    protection: u8,
}

pub(crate) fn protocol_capacity_ffi(
    input: *const u8,
    input_len: usize,
    output: *mut JpegProtocolFactsOutput,
) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let input = checked_input(input, input_len)?;
    let coefficients = jpeg_probe::read_validated_coefficients(input)?;
    let candidate_mask = JpegCandidateMask::build(&coefficients)?;
    let facts = candidate_mask.facts();
    let locator_supported = usize::try_from(facts.textured_candidate_count)
        .is_ok_and(|count| count >= LOCATOR_POSITION_COUNT)
        && usize::try_from(facts.ordered_candidate_limit)
            .is_ok_and(|count| count >= LOCATOR_POSITION_COUNT);
    let payload_candidate_limit = if locator_supported {
        facts
            .ordered_candidate_limit
            .saturating_sub(LOCATOR_POSITION_COUNT as u32)
    } else {
        0
    };
    let payload_capacity_bits = if locator_supported {
        matrix_capacity_bits(payload_candidate_limit as usize)
    } else {
        0
    };
    // SAFETY: output was checked for null and points to a caller-owned struct.
    unsafe {
        output.write(JpegProtocolFactsOutput {
            textured_candidate_count: facts.textured_candidate_count,
            ordered_candidate_limit: facts.ordered_candidate_limit,
            locator_supported: u32::from(locator_supported),
            locator_position_count: LOCATOR_POSITION_COUNT as u32,
            payload_candidate_limit,
            payload_capacity_bits: payload_capacity_bits as u64,
            payload_capacity_bytes: (payload_capacity_bits / 8) as u64,
        });
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Fixed-width C ABI request/response buffers.
pub(crate) fn embed_ffi(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    locator: *const u8,
    locator_len: usize,
    payload: *const u8,
    payload_len: usize,
    max_output_bytes: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_stats: *mut JpegEmbedStatsOutput,
) -> NativeResult {
    if output_len.is_null() || output_stats.is_null() {
        return Err(NativeError::NullPointer);
    }
    if output_capacity > 0 && output.is_null() {
        return Err(NativeError::NullPointer);
    }
    // Keep failure paths from exposing stale caller-owned metadata.
    unsafe {
        output_len.write(0);
        output_stats.write(JpegEmbedStatsOutput::default());
    }
    let input = checked_input(input, input_len)?;
    let locator = checked_bytes(locator, locator_len, LOCATOR_DESCRIPTOR_BYTES)?;
    let payload = checked_payload(payload, payload_len)?;
    validate_output_budget(max_output_bytes)?;
    jpeg_probe::validate_coefficient_budget(input, max_output_bytes)?;
    let query_only = output_capacity == 0 && output.is_null();
    let (encoded, stats) = embed(input, key_handle, locator, payload, !query_only)?;
    let required = encoded.len();
    if required > max_output_bytes || output_capacity < required {
        if query_only && required <= max_output_bytes {
            // A size query intentionally has no output buffer. Returning the
            // required size is safe because the pointer itself was validated.
            unsafe { output_len.write(required) };
        }
        return Err(NativeError::BufferTooSmall);
    }
    // SAFETY: output is non-null and writable for output_capacity bytes.
    unsafe { slice::from_raw_parts_mut(output, required).copy_from_slice(&encoded) };
    // SAFETY: both output pointers were validated before encoding and the
    // output capacity was checked above.
    unsafe {
        output_len.write(required);
        output_stats.write(stats);
    }
    Ok(())
}

pub(crate) fn extract_locator_ffi(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> NativeResult {
    if output_len.is_null() || (output_capacity > 0 && output.is_null()) {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: output_len was validated above.
    unsafe { output_len.write(0) };
    let input = checked_input(input, input_len)?;
    let locator = extract_locator(input)?;
    if output_capacity < locator.len() {
        if output_capacity == 0 && output.is_null() {
            unsafe { output_len.write(locator.len()) };
        }
        return Err(NativeError::BufferTooSmall);
    }
    // SAFETY: output is non-null and writable for locator.len() bytes.
    unsafe { slice::from_raw_parts_mut(output, locator.len()).copy_from_slice(&locator) };
    // SAFETY: output_len was validated above and the output capacity was
    // checked before writing.
    unsafe { output_len.write(locator.len()) };
    Ok(())
}

#[allow(clippy::too_many_arguments)] // Fixed-width C ABI request/response buffers.
pub(crate) fn extract_payload_ffi(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    max_output_bytes: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_protection: *mut u8,
) -> NativeResult {
    if output_len.is_null()
        || output_protection.is_null()
        || (output_capacity > 0 && output.is_null())
    {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: both metadata pointers were validated above.
    unsafe {
        output_len.write(0);
        output_protection.write(0);
    }
    validate_output_budget(max_output_bytes)?;
    let input = checked_input(input, input_len)?;
    let prepared = prepare_payload_extraction(input, key_handle, max_output_bytes)?;
    if output_capacity < prepared.required_bytes {
        if output_capacity == 0 && output.is_null() {
            unsafe { output_len.write(prepared.required_bytes) };
        }
        return Err(NativeError::BufferTooSmall);
    }
    let payload = extract_matrix_bits(
        &prepared.coefficients,
        &prepared.order,
        prepared.required_bytes * 8,
    )?;
    // SAFETY: output is non-null and writable for payload.len() bytes.
    unsafe { slice::from_raw_parts_mut(output, payload.len()).copy_from_slice(&payload) };
    // SAFETY: the output capacity was checked and both metadata pointers were
    // validated before extraction.
    unsafe {
        output_len.write(payload.len());
        output_protection.write(prepared.protection);
    }
    Ok(())
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_protocol_capacity_scan(
    input: *const u8,
    input_len: usize,
    output: *mut JpegProtocolFactsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| protocol_capacity_ffi(input, input_len, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_embed(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    locator: *const u8,
    locator_len: usize,
    payload: *const u8,
    payload_len: usize,
    max_output_bytes: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_stats: *mut JpegEmbedStatsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        embed_ffi(
            input,
            input_len,
            key_handle,
            locator,
            locator_len,
            payload,
            payload_len,
            max_output_bytes,
            output,
            output_capacity,
            output_len,
            output_stats,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_locator_extract(
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        extract_locator_ffi(input, input_len, output, output_capacity, output_len)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_jpeg_payload_extract(
    input: *const u8,
    input_len: usize,
    key_handle: u64,
    max_output_bytes: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_protection: *mut u8,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        extract_payload_ffi(
            input,
            input_len,
            key_handle,
            max_output_bytes,
            output,
            output_capacity,
            output_len,
            output_protection,
        )
    })
}

fn embed(
    input: &[u8],
    key_handle: u64,
    locator: &[u8],
    payload: &[u8],
    verify_output: bool,
) -> NativeResult<(Vec<u8>, JpegEmbedStatsOutput)> {
    validate_locator(locator)?;
    validate_block(payload)?;
    let (mut coefficients, progressive) = jpeg_probe::read_validated_coefficients_with_mode(input)?;
    let orders = build_protocol_orders(&coefficients, key_handle)?;
    let payload_bits = payload
        .len()
        .checked_mul(8)
        .ok_or(NativeError::InvalidLength)?;
    ensure_matrix_capacity(&orders.public, LOCATOR_BITS)?;
    ensure_matrix_capacity(&orders.payload, payload_bits)?;
    let locator_stats =
        embed_matrix_bits(&mut coefficients, &orders.public, locator, LOCATOR_BITS)?;
    let payload_stats =
        embed_matrix_bits(&mut coefficients, &orders.payload, payload, payload_bits)?;
    let encoded = write_coefficients(&coefficients, progressive)?;
    if verify_output {
        verify_rewritten_output(input, &encoded, key_handle, locator, payload, progressive)?;
    }
    let protection = orders.payload.protection().code();
    let output_bytes = encoded.len() as u64;
    Ok((
        encoded,
        JpegEmbedStatsOutput {
            locator_bits: LOCATOR_BITS as u32,
            payload_bits: payload_bits as u64,
            locator_modified_coefficients: locator_stats.modified_coefficients as u32,
            payload_modified_coefficients: payload_stats.modified_coefficients as u32,
            output_bytes,
            secure_memory_protection: protection,
        },
    ))
}

fn extract_locator(input: &[u8]) -> NativeResult<Vec<u8>> {
    let coefficients = jpeg_probe::read_validated_coefficients(input)?;
    let orders = build_public_order(&coefficients)?;
    extract_matrix_bits(&coefficients, &orders, LOCATOR_BITS)
}

fn extract_payload(
    input: &[u8],
    key_handle: u64,
    max_output_bytes: usize,
) -> NativeResult<(Vec<u8>, u8)> {
    let prepared = prepare_payload_extraction(input, key_handle, max_output_bytes)?;
    let payload = extract_matrix_bits(
        &prepared.coefficients,
        &prepared.order,
        prepared.required_bytes * 8,
    )?;
    Ok((payload, prepared.protection))
}

fn prepare_payload_extraction(
    input: &[u8],
    key_handle: u64,
    max_output_bytes: usize,
) -> NativeResult<PreparedPayloadExtraction> {
    let coefficients = jpeg_probe::read_validated_coefficients(input)?;
    let orders = build_protocol_orders(&coefficients, key_handle)?;
    let header = extract_matrix_bits(&coefficients, &orders.payload, BLOCK_HEADER_BYTES * 8)?;
    let required = parse_block_length(&header)?;
    if required > max_output_bytes {
        return Err(NativeError::InvalidLength);
    }
    let protection = orders.payload.protection().code();
    Ok(PreparedPayloadExtraction {
        coefficients,
        order: orders.payload,
        required_bytes: required,
        protection,
    })
}

fn build_protocol_orders(
    coefficients: &JpegCoefficients,
    key_handle: u64,
) -> NativeResult<ProtocolOrders> {
    let public = build_public_order(coefficients)?;
    let mask = JpegCandidateMask::build(coefficients)?;
    let facts = mask.facts();
    let context = build_candidate_context(coefficients, facts);
    let reserved = (0..public.count())
        .map(|index| {
            public
                .ordinal_at(index)
                .and_then(|ordinal| u32::try_from(ordinal).map_err(|_| NativeError::InvalidLength))
        })
        .collect::<NativeResult<Vec<_>>>()?;
    let payload_limit = usize::try_from(facts.ordered_candidate_limit)
        .map_err(|_| NativeError::InvalidLength)?
        .checked_sub(reserved.len())
        .ok_or(NativeError::BufferTooSmall)?;
    if payload_limit == 0 {
        return Err(NativeError::BufferTooSmall);
    }
    let payload = protected_secret::with_binary_key_bytes(key_handle, move |key| {
        JpegCandidateOrder::from_key_with_layout(
            mask,
            key,
            PAYLOAD_ORDER_DOMAIN,
            &context,
            payload_limit,
            &reserved,
        )
    })?;
    Ok(ProtocolOrders { public, payload })
}

fn build_public_order(coefficients: &JpegCoefficients) -> NativeResult<JpegCandidateOrder> {
    let mask = JpegCandidateMask::build(coefficients)?;
    let facts = mask.facts();
    let total =
        usize::try_from(facts.textured_candidate_count).map_err(|_| NativeError::InvalidLength)?;
    if total < LOCATOR_POSITION_COUNT {
        return Err(NativeError::BufferTooSmall);
    }
    let context = build_candidate_context(coefficients, facts);
    let key = public_order_key(&context);
    JpegCandidateOrder::from_key_with_layout(
        mask,
        &key,
        PUBLIC_LOCATOR_DOMAIN,
        &context,
        LOCATOR_POSITION_COUNT,
        &[],
    )
}

fn public_order_key(context: &[u8; 32]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(PUBLIC_KEY_DOMAIN);
    digest.update(context);
    digest.finalize().into()
}

fn matrix_capacity_bits(candidate_count: usize) -> usize {
    (candidate_count / 7) * 3
}

fn write_coefficients(coefficients: &JpegCoefficients, progressive: bool) -> NativeResult<Vec<u8>> {
    if progressive {
        write_coefficients_progressive(coefficients, None).map_err(|_| NativeError::CryptoFailure)
    } else {
        write_coefficients_optimized(coefficients).map_err(|_| NativeError::CryptoFailure)
    }
}

fn verify_rewritten_output(
    input: &[u8],
    output: &[u8],
    key_handle: u64,
    locator: &[u8],
    payload: &[u8],
    progressive: bool,
) -> NativeResult {
    let (original, _) = jpeg_probe::read_validated_coefficients_with_mode(input)?;
    let (rewritten, rewritten_progressive) =
        jpeg_probe::read_validated_coefficients_with_mode(output)?;
    if progressive != rewritten_progressive || !same_carrier_structure(&original, &rewritten) {
        return Err(NativeError::CryptoFailure);
    }
    let extracted_locator = extract_locator(output)?;
    if extracted_locator != locator {
        return Err(NativeError::CryptoFailure);
    }
    let (extracted_payload, _) = extract_payload(output, key_handle, MAX_BLOCK_BYTES)?;
    if extracted_payload != payload {
        return Err(NativeError::CryptoFailure);
    }
    Ok(())
}

fn same_carrier_structure(left: &JpegCoefficients, right: &JpegCoefficients) -> bool {
    left.width == right.width
        && left.height == right.height
        && left.effective_precision() == right.effective_precision()
        && left.quant_tables == right.quant_tables
        && left.components.len() == right.components.len()
        && left.components.iter().zip(&right.components).all(|(a, b)| {
            a.component_id == b.component_id
                && a.h_sampling == b.h_sampling
                && a.v_sampling == b.v_sampling
                && a.quant_table_index == b.quant_table_index
                && a.blocks_x == b.blocks_x
                && a.blocks_y == b.blocks_y
        })
}

fn validate_locator(locator: &[u8]) -> NativeResult {
    if locator.len() != LOCATOR_DESCRIPTOR_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn validate_block(block: &[u8]) -> NativeResult {
    if block.len() < BLOCK_HEADER_BYTES + BLOCK_CHECKSUM_BYTES
        || block.len() > MAX_BLOCK_BYTES
        || block.get(..4) != Some(BLOCK_MAGIC)
        || block.get(4) != Some(&BLOCK_VERSION)
        || block.get(5) != Some(&BLOCK_FLAGS)
    {
        return Err(NativeError::InvalidParameter);
    }
    let body_length = u32::from_be_bytes(
        block
            .get(6..10)
            .ok_or(NativeError::InvalidParameter)?
            .try_into()
            .map_err(|_| NativeError::InvalidParameter)?,
    ) as usize;
    if body_length == 0
        || body_length.checked_add(BLOCK_HEADER_BYTES + BLOCK_CHECKSUM_BYTES) != Some(block.len())
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(())
}

fn parse_block_length(header: &[u8]) -> NativeResult<usize> {
    if header.len() != BLOCK_HEADER_BYTES
        || header.get(..4) != Some(BLOCK_MAGIC)
        || header.get(4) != Some(&BLOCK_VERSION)
        || header.get(5) != Some(&BLOCK_FLAGS)
    {
        return Err(NativeError::InvalidParameter);
    }
    let body_length = u32::from_be_bytes(
        header
            .get(6..10)
            .ok_or(NativeError::InvalidParameter)?
            .try_into()
            .map_err(|_| NativeError::InvalidParameter)?,
    ) as usize;
    let required = body_length
        .checked_add(BLOCK_HEADER_BYTES + BLOCK_CHECKSUM_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    if body_length == 0 || required > MAX_BLOCK_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(required)
}

fn checked_input<'a>(input: *const u8, input_len: usize) -> NativeResult<&'a [u8]> {
    if input.is_null() {
        return Err(NativeError::NullPointer);
    }
    if input_len == 0 || input_len > MAX_INPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller owns a readable region of the bounded length.
    Ok(unsafe { slice::from_raw_parts(input, input_len) })
}

fn checked_bytes<'a>(
    input: *const u8,
    input_len: usize,
    expected_len: usize,
) -> NativeResult<&'a [u8]> {
    if input.is_null() {
        return Err(NativeError::NullPointer);
    }
    if input_len != expected_len {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller owns a readable region of the validated length.
    Ok(unsafe { slice::from_raw_parts(input, input_len) })
}

fn checked_payload<'a>(input: *const u8, input_len: usize) -> NativeResult<&'a [u8]> {
    if input.is_null() {
        return Err(NativeError::NullPointer);
    }
    if input_len == 0 || input_len > MAX_BLOCK_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller owns a readable region of the bounded length.
    Ok(unsafe { slice::from_raw_parts(input, input_len) })
}

fn validate_output_budget(max_output_bytes: usize) -> NativeResult {
    if max_output_bytes == 0 || max_output_bytes > MAX_OUTPUT_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::io::Cursor;

    use libjpeg_turbo_rs::{
        PixelFormat, Subsampling, compress, compress_progressive, read_coefficients,
    };
    use zune_jpeg::JpegDecoder;

    use super::*;

    #[test]
    fn public_locator_and_keyed_payload_round_trip_through_writer() {
        for progressive in [false, true] {
            let input = insert_app1(
                &fixture_jpeg(TestProfile::Yuv420, progressive, 82),
                b"CVT-JPEG-PRIVATE-METADATA",
            );
            let coefficients = jpeg_probe::read_validated_coefficients(&input).expect("fixture");
            let capacity = protocol_capacity(&coefficients).expect("capacity");
            let locator = [0x31_u8; LOCATOR_DESCRIPTOR_BYTES];
            let payload = block_fixture(20);
            assert!(capacity.payload_capacity_bytes >= payload.len() as u64);
            let key = [0x52_u8; 32];
            let output = embed_with_test_key(&input, &key, &locator, &payload).expect("embed");
            assert_eq!(extract_locator(&output).expect("locator"), locator);
            let (extracted, _) = extract_with_test_key(&output, &key).expect("payload");
            assert_eq!(extracted, payload);
            assert!(read_coefficients(&output).is_ok());
            assert_eq!(
                jpeg_probe::read_validated_coefficients_with_mode(&output)
                    .expect("rewritten probe")
                    .1,
                progressive
            );
            assert!(
                !output
                    .windows(25)
                    .any(|window| window == b"CVT-JPEG-PRIVATE-METADATA")
            );
            assert!(
                JpegDecoder::new(Cursor::new(output.as_slice()))
                    .decode()
                    .is_ok()
            );
        }
    }

    #[test]
    fn protocol_capacity_reserves_locator_before_payload() {
        let coefficients =
            jpeg_probe::read_validated_coefficients(&fixture_jpeg(TestProfile::Yuv420, false, 82))
                .expect("fixture");
        let capacity = protocol_capacity(&coefficients).expect("capacity");
        assert_eq!(
            capacity.locator_position_count,
            LOCATOR_POSITION_COUNT as u32
        );
        assert_eq!(
            capacity.payload_candidate_limit,
            capacity
                .ordered_candidate_limit
                .saturating_sub(LOCATOR_POSITION_COUNT as u32)
        );
        assert_disjoint_orders(&coefficients, &[0x7a_u8; 32]).expect("disjoint orders");
    }

    #[test]
    fn coefficient_codec_covers_process_sampling_and_quality_matrix() {
        let locator = [0x46_u8; LOCATOR_DESCRIPTOR_BYTES];
        let payload = block_fixture(1);
        let key = [0x28_u8; 32];
        for quality in [60, 82, 94] {
            for progressive in [false, true] {
                for profile in [
                    TestProfile::Grayscale,
                    TestProfile::Yuv444,
                    TestProfile::Yuv422,
                    TestProfile::Yuv420,
                ] {
                    let input = fixture_jpeg(profile, progressive, quality);
                    let original = read_coefficients(&input).expect("source coefficients");
                    let output = embed_with_test_key(&input, &key, &locator, &payload)
                        .expect("profile embed");
                    let rewritten = read_coefficients(&output).expect("rewritten coefficients");
                    assert_eq!(rewritten.quant_tables, original.quant_tables);
                    assert_eq!(component_layout(&rewritten), component_layout(&original));
                    assert_eq!(extract_locator(&output).expect("locator"), locator);
                    assert_eq!(
                        extract_with_test_key(&output, &key).expect("payload").0,
                        payload
                    );
                }
            }
        }
    }

    fn protocol_capacity(
        coefficients: &JpegCoefficients,
    ) -> Result<JpegProtocolFactsOutput, NativeError> {
        let mask = JpegCandidateMask::build(coefficients)?;
        let facts = mask.facts();
        let supported = facts.textured_candidate_count as usize >= LOCATOR_POSITION_COUNT
            && facts.ordered_candidate_limit as usize >= LOCATOR_POSITION_COUNT;
        let limit = if supported {
            facts
                .ordered_candidate_limit
                .saturating_sub(LOCATOR_POSITION_COUNT as u32)
        } else {
            0
        };
        let bits = if supported {
            matrix_capacity_bits(limit as usize)
        } else {
            0
        };
        Ok(JpegProtocolFactsOutput {
            textured_candidate_count: facts.textured_candidate_count,
            ordered_candidate_limit: facts.ordered_candidate_limit,
            locator_supported: u32::from(supported),
            locator_position_count: LOCATOR_POSITION_COUNT as u32,
            payload_candidate_limit: limit,
            payload_capacity_bits: bits as u64,
            payload_capacity_bytes: (bits / 8) as u64,
        })
    }

    fn embed_with_test_key(
        input: &[u8],
        key: &[u8],
        locator: &[u8],
        payload: &[u8],
    ) -> NativeResult<Vec<u8>> {
        validate_locator(locator)?;
        validate_block(payload)?;
        let (mut coefficients, progressive) =
            jpeg_probe::read_validated_coefficients_with_mode(input)?;
        let mask = JpegCandidateMask::build(&coefficients)?;
        let facts = mask.facts();
        let context = build_candidate_context(&coefficients, facts);
        let public_key = public_order_key(&context);
        let public = JpegCandidateOrder::from_key_with_layout(
            mask,
            &public_key,
            PUBLIC_LOCATOR_DOMAIN,
            &context,
            LOCATOR_POSITION_COUNT,
            &[],
        )?;
        let reserved = (0..public.count())
            .map(|index| {
                public.ordinal_at(index).and_then(|ordinal| {
                    u32::try_from(ordinal).map_err(|_| NativeError::InvalidLength)
                })
            })
            .collect::<NativeResult<Vec<_>>>()?;
        let mask = JpegCandidateMask::build(&coefficients)?;
        let payload_limit = facts.ordered_candidate_limit as usize - reserved.len();
        let payload_order = JpegCandidateOrder::from_key_with_layout(
            mask,
            key,
            PAYLOAD_ORDER_DOMAIN,
            &context,
            payload_limit,
            &reserved,
        )?;
        ensure_matrix_capacity(&public, LOCATOR_BITS)?;
        ensure_matrix_capacity(&payload_order, payload.len() * 8)?;
        embed_matrix_bits(&mut coefficients, &public, locator, LOCATOR_BITS)?;
        embed_matrix_bits(
            &mut coefficients,
            &payload_order,
            payload,
            payload.len() * 8,
        )?;
        write_coefficients(&coefficients, progressive)
    }

    fn extract_with_test_key(input: &[u8], key: &[u8]) -> NativeResult<(Vec<u8>, u8)> {
        let coefficients = jpeg_probe::read_validated_coefficients(input)?;
        let mask = JpegCandidateMask::build(&coefficients)?;
        let facts = mask.facts();
        let context = build_candidate_context(&coefficients, facts);
        let public_key = public_order_key(&context);
        let public = JpegCandidateOrder::from_key_with_layout(
            mask,
            &public_key,
            PUBLIC_LOCATOR_DOMAIN,
            &context,
            LOCATOR_POSITION_COUNT,
            &[],
        )?;
        let reserved = (0..public.count())
            .map(|index| {
                public.ordinal_at(index).and_then(|ordinal| {
                    u32::try_from(ordinal).map_err(|_| NativeError::InvalidLength)
                })
            })
            .collect::<NativeResult<Vec<_>>>()?;
        let mask = JpegCandidateMask::build(&coefficients)?;
        let payload_limit = facts.ordered_candidate_limit as usize - reserved.len();
        let payload_order = JpegCandidateOrder::from_key_with_layout(
            mask,
            key,
            PAYLOAD_ORDER_DOMAIN,
            &context,
            payload_limit,
            &reserved,
        )?;
        let header = extract_matrix_bits(&coefficients, &payload_order, BLOCK_HEADER_BYTES * 8)?;
        let length = parse_block_length(&header)?;
        Ok((
            extract_matrix_bits(&coefficients, &payload_order, length * 8)?,
            0,
        ))
    }

    fn block_fixture(body_len: usize) -> Vec<u8> {
        let mut block = Vec::with_capacity(BLOCK_HEADER_BYTES + body_len + BLOCK_CHECKSUM_BYTES);
        block.extend_from_slice(BLOCK_MAGIC);
        block.extend([BLOCK_VERSION, BLOCK_FLAGS]);
        block.extend_from_slice(&(body_len as u32).to_be_bytes());
        block.extend((0..body_len).map(|value| value as u8));
        block.extend([0_u8; BLOCK_CHECKSUM_BYTES]);
        block
    }

    fn assert_disjoint_orders(coefficients: &JpegCoefficients, key: &[u8]) -> NativeResult {
        let mask = JpegCandidateMask::build(coefficients)?;
        let facts = mask.facts();
        let context = build_candidate_context(coefficients, facts);
        let public_key = public_order_key(&context);
        let public = JpegCandidateOrder::from_key_with_layout(
            mask,
            &public_key,
            PUBLIC_LOCATOR_DOMAIN,
            &context,
            LOCATOR_POSITION_COUNT,
            &[],
        )?;
        let reserved = (0..public.count())
            .map(|index| {
                public.ordinal_at(index).and_then(|ordinal| {
                    u32::try_from(ordinal).map_err(|_| NativeError::InvalidLength)
                })
            })
            .collect::<NativeResult<Vec<_>>>()?;
        let reserved_set = reserved.iter().copied().collect::<HashSet<_>>();
        let payload = JpegCandidateOrder::from_key_with_layout(
            JpegCandidateMask::build(coefficients)?,
            key,
            PAYLOAD_ORDER_DOMAIN,
            &context,
            facts.ordered_candidate_limit as usize - reserved.len(),
            &reserved,
        )?;
        for index in 0..payload.count() {
            let ordinal = u32::try_from(payload.ordinal_at(index)?)
                .map_err(|_| NativeError::InvalidLength)?;
            assert!(!reserved_set.contains(&ordinal));
        }
        Ok(())
    }

    #[derive(Clone, Copy)]
    enum TestProfile {
        Grayscale,
        Yuv444,
        Yuv422,
        Yuv420,
    }

    fn fixture_jpeg(profile: TestProfile, progressive: bool, quality: u8) -> Vec<u8> {
        let width = 384;
        let height = 384;
        let mut pixels = Vec::with_capacity(width * height * 3);
        let mut state = 0x6d2b_79f5_u32;
        for _ in 0..width * height * 3 {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            pixels.push(state as u8);
        }
        let grayscale;
        let (input, pixel_format, subsampling) = match profile {
            TestProfile::Grayscale => {
                grayscale = pixels
                    .chunks_exact(3)
                    .map(|pixel| pixel[0])
                    .collect::<Vec<_>>();
                (
                    grayscale.as_slice(),
                    PixelFormat::Grayscale,
                    Subsampling::S444,
                )
            }
            TestProfile::Yuv444 => (pixels.as_slice(), PixelFormat::Rgb, Subsampling::S444),
            TestProfile::Yuv422 => (pixels.as_slice(), PixelFormat::Rgb, Subsampling::S422),
            TestProfile::Yuv420 => (pixels.as_slice(), PixelFormat::Rgb, Subsampling::S420),
        };
        let encoded = if progressive {
            compress_progressive(input, width, height, pixel_format, quality, subsampling)
        } else {
            compress(input, width, height, pixel_format, quality, subsampling)
        };
        encoded.expect("fixture JPEG")
    }

    fn component_layout(coefficients: &JpegCoefficients) -> Vec<(u8, u8, u8, u8)> {
        coefficients
            .components
            .iter()
            .map(|component| {
                (
                    component.component_id,
                    component.h_sampling,
                    component.v_sampling,
                    component.quant_table_index,
                )
            })
            .collect()
    }

    fn insert_app1(jpeg: &[u8], payload: &[u8]) -> Vec<u8> {
        let segment_length = payload.len() + 2;
        let mut output = Vec::with_capacity(jpeg.len() + payload.len() + 4);
        output.extend_from_slice(&jpeg[..2]);
        output.extend([0xff, 0xe1]);
        output.extend_from_slice(&(segment_length as u16).to_be_bytes());
        output.extend_from_slice(payload);
        output.extend_from_slice(&jpeg[2..]);
        output
    }
}
