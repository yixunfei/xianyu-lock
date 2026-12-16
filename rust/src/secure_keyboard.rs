use std::slice;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};

use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret::{self, CredentialEditResult};
use crate::random;

const MAX_KEYBOARD_SESSIONS: usize = 128;
const MAX_LAYOUT_KEYS: usize = 40;
pub(crate) const MAX_KEYBOARD_LAYERS: u8 = 4;
const LAYER_MATCH_ATTEMPTS: usize = 8;
const RANDOM_INDEX_ATTEMPTS: usize = 16;
const TOKEN_GENERATION_ATTEMPTS: usize = 16;

const DIGITS_LAYOUT: &[u8] = b"1234567890 ";
const LOWERCASE_LETTERS_LAYOUT: &[u8] = b"qwertyuiopasdfghjklzxcvbnm ";
const UPPERCASE_LETTERS_LAYOUT: &[u8] = b"QWERTYUIOPASDFGHJKLZXCVBNM ";
const SYMBOL_LAYOUT: &[u8] = br#"!@#$%^&*()-_=+[]{};:'",.<>/?\|`~ "#;

struct MappingEntry {
    token: u64,
    scalar: u32,
}

impl Drop for MappingEntry {
    fn drop(&mut self) {
        self.token.zeroize();
        self.scalar.zeroize();
    }
}

struct SecureKeyboardSession {
    credential_handle: u64,
    entries: Vec<MappingEntry>,
    revoked: AtomicBool,
    operation_lock: Mutex<()>,
}

impl SecureKeyboardSession {
    fn begin_operation(&self) -> NativeResult<MutexGuard<'_, ()>> {
        let guard = self
            .operation_lock
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(NativeError::InvalidHandle);
        }
        Ok(guard)
    }

    fn revoke(&self) -> NativeResult {
        let _guard = self
            .operation_lock
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        self.revoked.store(true, Ordering::Release);
        Ok(())
    }
}

impl Drop for SecureKeyboardSession {
    fn drop(&mut self) {
        self.credential_handle.zeroize();
        for entry in &mut self.entries {
            entry.token.zeroize();
            entry.scalar.zeroize();
        }
    }
}

static KEYBOARD_TABLE: OnceLock<Mutex<HandleTable<SecureKeyboardSession>>> = OnceLock::new();

fn keyboard_table() -> &'static Mutex<HandleTable<SecureKeyboardSession>> {
    KEYBOARD_TABLE.get_or_init(|| Mutex::new(HandleTable::new(MAX_KEYBOARD_SESSIONS)))
}

pub(crate) struct CreateRequest {
    pub(crate) credential_handle: u64,
    pub(crate) page: u8,
    pub(crate) randomized: bool,
    pub(crate) layer_count: u8,
    pub(crate) output_handle: *mut u64,
    pub(crate) output_count: *mut usize,
    pub(crate) output_scalars: *mut u32,
    pub(crate) output_tokens: *mut u64,
    pub(crate) output_capacity: usize,
}

pub(crate) struct ApplyRequest {
    pub(crate) keyboard_handle: u64,
    pub(crate) token: u64,
    pub(crate) start: usize,
    pub(crate) end: usize,
    pub(crate) output_utf16_len: *mut usize,
    pub(crate) output_scalar_len: *mut usize,
    pub(crate) output_cursor_scalar_offset: *mut usize,
}

pub(crate) fn create(request: CreateRequest) -> NativeResult {
    validate_create_outputs(&request)?;
    if request.layer_count == 0 || request.layer_count > MAX_KEYBOARD_LAYERS {
        return Err(NativeError::InvalidParameter);
    }
    if request.layer_count > 1 && !request.randomized {
        return Err(NativeError::InvalidParameter);
    }
    // Validate the target before allocating a keyboard mapping for it.
    protected_secret::with_credential_bytes(request.credential_handle, |_| Ok(()))?;

    let layers = layered_scalars(request.page, request.randomized, request.layer_count)?;
    let (entries, slot_count) = create_entries(&layers)?;
    let session = Arc::new(SecureKeyboardSession {
        credential_handle: request.credential_handle,
        entries,
        revoked: AtomicBool::new(false),
        operation_lock: Mutex::new(()),
    });
    let handle = keyboard_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(session.clone())?;

    // SAFETY: the caller supplied non-null buffers with at least the checked
    // capacity. The session owns a separate copy of the mapping.
    unsafe {
        request.output_handle.write(handle);
        request.output_count.write(slot_count);
        let output_scalars =
            slice::from_raw_parts_mut(request.output_scalars, request.output_capacity);
        let output_tokens =
            slice::from_raw_parts_mut(request.output_tokens, request.output_capacity);
        for (index, entry) in session.entries.iter().enumerate() {
            output_scalars[index] = entry.scalar;
            output_tokens[index] = entry.token;
        }
    }
    Ok(())
}

pub(crate) fn apply(request: ApplyRequest) -> NativeResult {
    if request.output_utf16_len.is_null()
        || request.output_scalar_len.is_null()
        || request.output_cursor_scalar_offset.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    let session = keyboard_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(request.keyboard_handle)?;
    let _operation_guard = session.begin_operation()?;
    let scalar = resolve_token_full_scan(&session.entries, request.token)
        .ok_or(NativeError::InvalidParameter)?;
    let edited = protected_secret::edit_credential_scalar(
        session.credential_handle,
        request.start,
        request.end,
        scalar,
    )?;
    write_edit_result(&request, edited);
    Ok(())
}

pub(crate) fn destroy(handle: u64) -> NativeResult {
    let session = {
        let mut table = keyboard_table()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        match table.get(handle) {
            Ok(session) => session,
            Err(NativeError::InvalidHandle) => return table.destroy(handle),
            Err(error) => return Err(error),
        }
    };
    session.revoke()?;
    keyboard_table()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

fn validate_create_outputs(request: &CreateRequest) -> NativeResult {
    if request.output_handle.is_null() || request.output_count.is_null() {
        return Err(NativeError::NullPointer);
    }
    let required_capacity = MAX_LAYOUT_KEYS * usize::from(MAX_KEYBOARD_LAYERS);
    if request.output_capacity < required_capacity {
        return Err(NativeError::BufferTooSmall);
    }
    if request.output_scalars.is_null() || request.output_tokens.is_null() {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn scalar_layout(page: u8) -> NativeResult<Vec<u32>> {
    let bytes = match page {
        0 => DIGITS_LAYOUT,
        1 => LOWERCASE_LETTERS_LAYOUT,
        2 => UPPERCASE_LETTERS_LAYOUT,
        3 => SYMBOL_LAYOUT,
        _ => return Err(NativeError::InvalidParameter),
    };
    if bytes.len() > MAX_LAYOUT_KEYS {
        return Err(NativeError::InvalidLength);
    }
    Ok(bytes.iter().map(|value| u32::from(*value)).collect())
}

fn layered_scalars(page: u8, randomized: bool, layer_count: u8) -> NativeResult<Vec<Vec<u32>>> {
    let mut base = scalar_layout(page)?;
    if layer_count == 1 {
        if randomized {
            shuffle_content_keys(&mut base)?;
        }
        return Ok(vec![base]);
    }

    shuffle_values(&mut base)?;
    if base.len() < usize::from(layer_count) {
        return Err(NativeError::InvalidLength);
    }
    let symbols = base.clone();
    let mut layers = Vec::with_capacity(usize::from(layer_count));
    layers.push(base);
    while layers.len() < usize::from(layer_count) {
        layers.push(build_independent_layer(&symbols, &layers)?);
    }
    Ok(layers)
}

fn build_independent_layer(symbols: &[u32], existing: &[Vec<u32>]) -> NativeResult<Vec<u32>> {
    let length = symbols.len();
    for _ in 0..LAYER_MATCH_ATTEMPTS {
        let mut candidate_order: Vec<usize> = (0..length).collect();
        let mut slot_order: Vec<usize> = (0..length).collect();
        let mut slot_offsets: Vec<usize> = (0..length).collect();
        shuffle_values(&mut candidate_order)?;
        shuffle_values(&mut slot_order)?;
        shuffle_values(&mut slot_offsets)?;
        let mut candidate_slots = vec![None; length];
        let mut matched = true;
        for slot in slot_order {
            let mut visited = vec![false; length];
            if !assign_layer_slot(
                slot,
                symbols,
                existing,
                &candidate_order,
                &slot_offsets,
                &mut candidate_slots,
                &mut visited,
            ) {
                matched = false;
                break;
            }
        }
        if !matched {
            continue;
        }
        let mut layer = vec![0_u32; length];
        for (candidate, slot) in candidate_slots.iter().enumerate() {
            layer[slot.ok_or(NativeError::CryptoFailure)?] = symbols[candidate];
        }
        if existing
            .iter()
            .any(|other| is_cyclic_rotation(&layer, &other[..length]))
        {
            continue;
        }
        return Ok(layer);
    }
    Err(NativeError::CryptoFailure)
}

fn assign_layer_slot(
    slot: usize,
    symbols: &[u32],
    existing: &[Vec<u32>],
    candidate_order: &[usize],
    slot_offsets: &[usize],
    candidate_slots: &mut [Option<usize>],
    visited: &mut [bool],
) -> bool {
    let length = symbols.len();
    for step in 0..length {
        let candidate = candidate_order[(slot_offsets[slot] + step) % length];
        if visited[candidate]
            || existing
                .iter()
                .any(|layer| layer[slot] == symbols[candidate])
        {
            continue;
        }
        visited[candidate] = true;
        let previous_slot = candidate_slots[candidate];
        if previous_slot.is_none()
            || assign_layer_slot(
                previous_slot.unwrap_or_default(),
                symbols,
                existing,
                candidate_order,
                slot_offsets,
                candidate_slots,
                visited,
            )
        {
            candidate_slots[candidate] = Some(slot);
            return true;
        }
    }
    false
}

fn is_cyclic_rotation(left: &[u32], right: &[u32]) -> bool {
    left.len() == right.len()
        && !left.is_empty()
        && (0..left.len()).any(|shift| {
            left.iter()
                .enumerate()
                .all(|(index, value)| *value == right[(index + shift) % right.len()])
        })
}

fn shuffle_content_keys(scalars: &mut [u32]) -> NativeResult {
    let content_len = scalars.len().saturating_sub(1);
    shuffle_values(&mut scalars[..content_len])
}

fn shuffle_values<T>(values: &mut [T]) -> NativeResult {
    for upper in (2..=values.len()).rev() {
        let index = random_index(upper)?;
        values.swap(upper - 1, index);
    }
    Ok(())
}

fn create_entries(layers: &[Vec<u32>]) -> NativeResult<(Vec<MappingEntry>, usize)> {
    let slot_count = layers.first().map_or(0, Vec::len);
    let mut entries = Vec::with_capacity(slot_count * layers.len());
    for slot in 0..slot_count {
        for layer in layers {
            // Dart FFI represents integer arguments as signed native integers;
            // keep the opaque value within its positive range while retaining
            // 63 bits of entropy.
            let token = generate_unique_token(&entries)?;
            entries.push(MappingEntry {
                token,
                scalar: layer[slot],
            });
        }
    }
    Ok((entries, slot_count))
}

fn generate_unique_token(entries: &[MappingEntry]) -> NativeResult<u64> {
    for _ in 0..TOKEN_GENERATION_ATTEMPTS {
        let token = random_u64()? & i64::MAX as u64;
        if token != 0 && entries.iter().all(|entry| entry.token != token) {
            return Ok(token);
        }
    }
    Err(NativeError::CryptoFailure)
}

fn resolve_token_full_scan(entries: &[MappingEntry], token: u64) -> Option<u32> {
    let mut matched = 0_u64;
    let mut selected = 0_u64;
    for entry in entries {
        let equal = u64::from(entry.token == token);
        let mask = 0_u64.wrapping_sub(equal);
        selected = (selected & !mask) | (u64::from(entry.scalar) & mask);
        matched |= equal;
    }
    (matched != 0).then_some(selected as u32)
}

fn random_index(upper_exclusive: usize) -> NativeResult<usize> {
    let upper = u64::try_from(upper_exclusive).map_err(|_| NativeError::InvalidLength)?;
    if upper == 0 {
        return Err(NativeError::InvalidLength);
    }
    let rejection_threshold = upper.wrapping_neg() % upper;
    for _ in 0..RANDOM_INDEX_ATTEMPTS {
        let value = random_u64()?;
        if value >= rejection_threshold {
            return Ok((value % upper) as usize);
        }
    }
    Err(NativeError::CryptoFailure)
}

fn random_u64() -> NativeResult<u64> {
    let mut bytes = [0_u8; 8];
    random::fill_slice(&mut bytes)?;
    let value = u64::from_ne_bytes(bytes);
    bytes.zeroize();
    Ok(value)
}

fn write_edit_result(request: &ApplyRequest, edited: CredentialEditResult) {
    // SAFETY: apply validated each output pointer before mutating the target.
    unsafe {
        request.output_utf16_len.write(edited.utf16_len);
        request.output_scalar_len.write(edited.scalar_len);
        request
            .output_cursor_scalar_offset
            .write(edited.cursor_scalar_offset);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX_OUTPUT_ENTRIES: usize = MAX_LAYOUT_KEYS * MAX_KEYBOARD_LAYERS as usize;

    fn create_test_credential() -> u64 {
        let mut credential = 0_u64;
        let mut protection = 0_u8;
        protected_secret::create_credential_utf16(
            std::ptr::null(),
            0,
            64,
            &mut credential,
            &mut protection,
        )
        .unwrap();
        credential
    }

    fn create_keyboard(
        credential: u64,
        page: u8,
        randomized: bool,
        layer_count: u8,
    ) -> (u64, usize, Vec<u32>, Vec<u64>) {
        let mut handle = 0_u64;
        let mut count = 0_usize;
        let mut scalars = vec![0_u32; MAX_OUTPUT_ENTRIES];
        let mut tokens = vec![0_u64; MAX_OUTPUT_ENTRIES];
        create(CreateRequest {
            credential_handle: credential,
            page,
            randomized,
            layer_count,
            output_handle: &mut handle,
            output_count: &mut count,
            output_scalars: scalars.as_mut_ptr(),
            output_tokens: tokens.as_mut_ptr(),
            output_capacity: MAX_OUTPUT_ENTRIES,
        })
        .unwrap();
        (handle, count, scalars, tokens)
    }

    fn sorted_content(layout: &[u8]) -> Vec<u32> {
        let mut content: Vec<u32> = layout[..layout.len() - 1]
            .iter()
            .map(|value| u32::from(*value))
            .collect();
        content.sort_unstable();
        content
    }

    fn sorted_layout(layout: &[u8]) -> Vec<u32> {
        let mut values: Vec<u32> = layout.iter().map(|value| u32::from(*value)).collect();
        values.sort_unstable();
        values
    }

    #[test]
    fn randomized_layout_preserves_charset_and_fixed_space_key() {
        let canonical = scalar_layout(1).unwrap();
        let mut randomized = canonical.clone();
        shuffle_content_keys(&mut randomized).unwrap();
        assert_eq!(randomized.last(), Some(&u32::from(b' ')));

        let mut expected = canonical[..canonical.len() - 1].to_vec();
        let mut actual = randomized[..randomized.len() - 1].to_vec();
        expected.sort_unstable();
        actual.sort_unstable();
        assert_eq!(actual, expected);
    }

    #[test]
    fn random_index_rejects_an_empty_range() {
        assert_eq!(random_index(0), Err(NativeError::InvalidLength));
    }

    #[test]
    fn randomized_pages_keep_numbers_letters_and_symbols_separate() {
        let digits = scalar_layout(0).unwrap();
        let letters = scalar_layout(1).unwrap();
        let symbols = scalar_layout(3).unwrap();
        assert!(
            digits[..digits.len() - 1]
                .iter()
                .all(|scalar| char::from_u32(*scalar).is_some_and(|value| value.is_ascii_digit()))
        );
        assert!(letters[..letters.len() - 1].iter().all(|scalar| {
            char::from_u32(*scalar).is_some_and(|value| value.is_ascii_alphabetic())
        }));
        assert!(symbols[..symbols.len() - 1].iter().all(|scalar| {
            !char::from_u32(*scalar).is_some_and(|value| value.is_ascii_alphanumeric())
        }));
    }

    #[test]
    fn token_applies_inside_rust_and_stale_handle_is_rejected() {
        let credential = create_test_credential();
        let mut handle = 0_u64;
        let mut count = 0_usize;
        let mut scalars = [0_u32; MAX_OUTPUT_ENTRIES];
        let mut tokens = [0_u64; MAX_OUTPUT_ENTRIES];
        create(CreateRequest {
            credential_handle: credential,
            page: 1,
            randomized: false,
            layer_count: 1,
            output_handle: &mut handle,
            output_count: &mut count,
            output_scalars: scalars.as_mut_ptr(),
            output_tokens: tokens.as_mut_ptr(),
            output_capacity: MAX_OUTPUT_ENTRIES,
        })
        .unwrap();

        let key_index = scalars[..count]
            .iter()
            .position(|scalar| *scalar == u32::from(b'a'))
            .unwrap();
        let mut utf16_len = 0_usize;
        let mut scalar_len = 0_usize;
        let mut cursor = 0_usize;
        apply(ApplyRequest {
            keyboard_handle: handle,
            token: tokens[key_index],
            start: 0,
            end: 0,
            output_utf16_len: &mut utf16_len,
            output_scalar_len: &mut scalar_len,
            output_cursor_scalar_offset: &mut cursor,
        })
        .unwrap();
        assert_eq!((utf16_len, scalar_len, cursor), (1, 1, 1));

        destroy(handle).unwrap();
        let stale = apply(ApplyRequest {
            keyboard_handle: handle,
            token: tokens[key_index],
            start: 1,
            end: 1,
            output_utf16_len: &mut utf16_len,
            output_scalar_len: &mut scalar_len,
            output_cursor_scalar_offset: &mut cursor,
        });
        assert_eq!(stale, Err(NativeError::InvalidHandle));
        protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn destroy_waits_for_in_flight_apply_and_revokes_future_access() {
        let credential = create_test_credential();
        let (handle, _, _, _) = create_keyboard(credential, 1, true, 3);
        let session = keyboard_table().lock().unwrap().get(handle).unwrap();
        let operation = session.begin_operation().unwrap();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let (done_tx, done_rx) = std::sync::mpsc::channel();
        let destroy_thread = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            done_tx.send(destroy(handle)).unwrap();
        });

        started_rx.recv().unwrap();
        assert!(
            done_rx
                .recv_timeout(std::time::Duration::from_millis(50))
                .is_err(),
            "destroy returned before the active keyboard operation completed"
        );
        drop(operation);
        assert_eq!(
            done_rx.recv_timeout(std::time::Duration::from_secs(1)),
            Ok(Ok(()))
        );
        destroy_thread.join().unwrap();
        assert_eq!(
            session.begin_operation().err(),
            Some(NativeError::InvalidHandle)
        );
        protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn layered_create_produces_independent_full_charset_permutations() {
        let credential = create_test_credential();
        const LAYER_COUNT: u8 = 3;
        let (handle, count, scalars, tokens) = create_keyboard(credential, 1, true, LAYER_COUNT);
        assert_eq!(count, LOWERCASE_LETTERS_LAYOUT.len());
        let canonical = sorted_layout(LOWERCASE_LETTERS_LAYOUT);

        let mut seen_tokens = std::collections::HashSet::new();
        for slot in 0..count {
            let distinct: std::collections::HashSet<u32> = (0..usize::from(LAYER_COUNT))
                .map(|layer| scalars[slot * usize::from(LAYER_COUNT) + layer])
                .collect();
            assert_eq!(
                distinct.len(),
                usize::from(LAYER_COUNT),
                "every visible layer in slot {slot} must contain a different character"
            );
        }
        for layer in 0..usize::from(LAYER_COUNT) {
            let mut actual = Vec::with_capacity(count);
            for slot in 0..count {
                let index = slot * usize::from(LAYER_COUNT) + layer;
                assert_ne!(tokens[index], 0, "tokens must never be zero");
                assert!(
                    seen_tokens.insert(tokens[index]),
                    "token {index} collides with another entry"
                );
                actual.push(scalars[index]);
            }
            actual.sort_unstable();
            assert_eq!(
                actual, canonical,
                "layer {layer} must cover the full charset"
            );
        }
        let space_slots: std::collections::HashSet<usize> = (0..usize::from(LAYER_COUNT))
            .map(|layer| {
                (0..count)
                    .find(|slot| {
                        scalars[slot * usize::from(LAYER_COUNT) + layer] == u32::from(b' ')
                    })
                    .expect("every layer must contain a space")
            })
            .collect();
        assert_eq!(space_slots.len(), usize::from(LAYER_COUNT));
        for left in 0..usize::from(LAYER_COUNT) {
            let left_content: Vec<u32> = (0..count)
                .map(|slot| scalars[slot * usize::from(LAYER_COUNT) + left])
                .collect();
            for right in left + 1..usize::from(LAYER_COUNT) {
                let right_content: Vec<u32> = (0..count)
                    .map(|slot| scalars[slot * usize::from(LAYER_COUNT) + right])
                    .collect();
                assert!(
                    !is_cyclic_rotation(&left_content, &right_content),
                    "layers {left} and {right} must not be cyclic shifts"
                );
            }
        }
        destroy(handle).unwrap();
        protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn layered_create_rejects_out_of_range_layer_counts() {
        let mut handle = 0_u64;
        let mut count = 0_usize;
        let mut scalars = vec![0_u32; MAX_OUTPUT_ENTRIES];
        let mut tokens = vec![0_u64; MAX_OUTPUT_ENTRIES];
        for layer_count in [0_u8, MAX_KEYBOARD_LAYERS + 1] {
            let result = create(CreateRequest {
                credential_handle: 1,
                page: 0,
                randomized: true,
                layer_count,
                output_handle: &mut handle,
                output_count: &mut count,
                output_scalars: scalars.as_mut_ptr(),
                output_tokens: tokens.as_mut_ptr(),
                output_capacity: MAX_OUTPUT_ENTRIES,
            });
            assert_eq!(
                result,
                Err(NativeError::InvalidParameter),
                "layer_count {layer_count} must be rejected"
            );
        }
    }

    #[test]
    fn wrong_layer_token_of_the_same_slot_applies_a_charset_scalar() {
        let credential = create_test_credential();
        const LAYER_COUNT: u8 = 2;
        let (handle, count, scalars, tokens) = create_keyboard(credential, 1, true, LAYER_COUNT);
        let slot = (0..count)
            .find(|slot| scalars[slot * usize::from(LAYER_COUNT) + 1] != u32::from(b' '))
            .unwrap();
        let wrong_layer_index = slot * usize::from(LAYER_COUNT) + 1;
        assert!(
            char::from_u32(scalars[wrong_layer_index])
                .is_some_and(|value| value.is_ascii_alphabetic()),
            "wrong-layer glyphs must stay inside the page charset"
        );

        let mut utf16_len = 0_usize;
        let mut scalar_len = 0_usize;
        let mut cursor = 0_usize;
        apply(ApplyRequest {
            keyboard_handle: handle,
            token: tokens[wrong_layer_index],
            start: 0,
            end: 0,
            output_utf16_len: &mut utf16_len,
            output_scalar_len: &mut scalar_len,
            output_cursor_scalar_offset: &mut cursor,
        })
        .unwrap();
        assert_eq!((utf16_len, scalar_len, cursor), (1, 1, 1));
        assert!(count >= 2);
        destroy(handle).unwrap();
        protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn single_layer_create_matches_the_canonical_layout() {
        let credential = create_test_credential();
        let (handle, count, scalars, tokens) = create_keyboard(credential, 0, true, 1);
        assert_eq!(count, DIGITS_LAYOUT.len());
        assert_eq!(scalars[count - 1], u32::from(b' '));

        let mut actual = scalars[..count - 1].to_vec();
        actual.sort_unstable();
        assert_eq!(actual, sorted_content(DIGITS_LAYOUT));

        let mut seen_tokens = std::collections::HashSet::new();
        for token in tokens.iter().take(count) {
            assert_ne!(*token, 0);
            assert!(seen_tokens.insert(*token));
        }
        destroy(handle).unwrap();
        protected_secret::destroy(credential).unwrap();
    }

    #[test]
    fn token_resolution_scans_valid_and_invalid_tokens_without_ambiguity() {
        let entries = vec![
            MappingEntry {
                token: 11,
                scalar: u32::from(b'a'),
            },
            MappingEntry {
                token: 22,
                scalar: u32::from(b'b'),
            },
            MappingEntry {
                token: 33,
                scalar: u32::from(b'c'),
            },
        ];

        expect_token_resolution(&entries, 11, Some(u32::from(b'a')));
        expect_token_resolution(&entries, 22, Some(u32::from(b'b')));
        expect_token_resolution(&entries, 33, Some(u32::from(b'c')));
        expect_token_resolution(&entries, 44, None);
    }

    fn expect_token_resolution(entries: &[MappingEntry], token: u64, expected: Option<u32>) {
        assert_eq!(resolve_token_full_scan(entries, token), expected);
    }
}
