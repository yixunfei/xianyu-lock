use std::hint::black_box;
use std::ptr::{self, NonNull};
use std::sync::atomic::{AtomicBool, Ordering, compiler_fence};
#[cfg(target_os = "android")]
use std::sync::{Arc, LazyLock, Mutex, Weak};

use crate::error::{NativeError, NativeResult};

static ALLOW_UNLOCKED_FOR_SESSION: AtomicBool = AtomicBool::new(false);

/// Describes the strongest protection that was actually applied to a region.
///
/// Values are part of the native ABI. Keep them stable once exposed.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MemoryProtection {
    Locked = 1,
    UnlockedWithSessionConsent = 2,
    LockUnavailable = 3,
    Unsupported = 4,
    UnlockedNoDump = 5,
}

/// Identifies the native stage that prevented page locking.
///
/// Values are part of the native ABI and are surfaced only as diagnostic
/// metadata. They must not be used to silently authorize unlocked memory.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum MemoryLockFailureReason {
    None = 0,
    #[allow(dead_code)] // Used by targets outside the five supported native OS families.
    PlatformUnsupported = 1,
    LockCallFailed = 2,
    #[allow(dead_code)] // Used by the Windows working-set adjustment path.
    WorkingSetQueryFailed = 3,
    #[allow(dead_code)] // Used by the Windows working-set adjustment path.
    ManagedLockLimitExceeded = 4,
    #[allow(dead_code)] // Used by the Windows working-set adjustment path.
    WorkingSetAdjustmentFailed = 5,
    #[allow(dead_code)] // Used by the Windows working-set adjustment path.
    LockRetryFailed = 6,
}

impl MemoryLockFailureReason {
    const fn code(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct MemoryLockDiagnostic {
    reason: MemoryLockFailureReason,
    os_error_code: u32,
    requested_bytes: u64,
    working_set_minimum_bytes: u64,
    working_set_maximum_bytes: u64,
    attempted_minimum_bytes: u64,
}

impl MemoryLockDiagnostic {
    fn none(requested_bytes: usize) -> Self {
        Self {
            reason: MemoryLockFailureReason::None,
            os_error_code: 0,
            requested_bytes: usize_to_u64(requested_bytes),
            working_set_minimum_bytes: 0,
            working_set_maximum_bytes: 0,
            attempted_minimum_bytes: 0,
        }
    }

    fn failure(
        reason: MemoryLockFailureReason,
        os_error_code: u32,
        requested_bytes: usize,
    ) -> Self {
        Self {
            reason,
            os_error_code,
            requested_bytes: usize_to_u64(requested_bytes),
            working_set_minimum_bytes: 0,
            working_set_maximum_bytes: 0,
            attempted_minimum_bytes: 0,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct LockAttempt {
    result: LockResult,
    diagnostic: MemoryLockDiagnostic,
}

impl LockAttempt {
    fn locked(requested_bytes: usize) -> Self {
        Self {
            result: LockResult::Locked,
            diagnostic: MemoryLockDiagnostic::none(requested_bytes),
        }
    }

    fn unavailable(diagnostic: MemoryLockDiagnostic) -> Self {
        Self {
            result: LockResult::Unavailable,
            diagnostic,
        }
    }

    #[allow(dead_code)] // Used by targets outside the five supported native OS families.
    fn unsupported(requested_bytes: usize) -> Self {
        Self {
            result: LockResult::Unsupported,
            diagnostic: MemoryLockDiagnostic::failure(
                MemoryLockFailureReason::PlatformUnsupported,
                0,
                requested_bytes,
            ),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct SecureMemoryProbe {
    protection: MemoryProtection,
    diagnostic: MemoryLockDiagnostic,
}

impl MemoryProtection {
    pub(crate) const fn code(self) -> u8 {
        self as u8
    }
}

/// Enables a process-local degraded mode. The value is deliberately never
/// persisted by the Rust core; the application must ask again after restart.
pub(crate) fn set_unlocked_session_consent(allowed: bool) {
    ALLOW_UNLOCKED_FOR_SESSION.store(allowed && !cfg!(target_os = "android"), Ordering::SeqCst);
}

pub(crate) fn unlocked_session_consent() -> bool {
    ALLOW_UNLOCKED_FOR_SESSION.load(Ordering::SeqCst)
}

/// Exact capacity probe. Android credentials use the same locked arena as
/// actual allocations. This temporary slot never authorizes a later allocation.
pub(crate) fn probe(capacity: usize) -> NativeResult<MemoryProtection> {
    Ok(probe_detailed(capacity)?.protection)
}

fn probe_detailed(capacity: usize) -> NativeResult<SecureMemoryProbe> {
    #[cfg(target_os = "android")]
    {
        validate_capacity(capacity)?;
        let mut diagnostic = MemoryLockDiagnostic::none(capacity);
        let protection = match AndroidArenaAllocation::allocate(capacity, &mut diagnostic) {
            Ok(_slot) => MemoryProtection::Locked,
            Err(NativeError::MemoryLockUnavailable) => MemoryProtection::LockUnavailable,
            Err(error) => return Err(error),
        };
        Ok(SecureMemoryProbe {
            protection,
            diagnostic,
        })
    }
    #[cfg(not(target_os = "android"))]
    probe_detailed_with_policy(capacity, false)
}

fn probe_argon2_workspace_detailed(capacity: usize) -> NativeResult<SecureMemoryProbe> {
    probe_detailed_with_policy(capacity, true)
}

fn probe_detailed_with_policy(
    capacity: usize,
    allow_android_no_dump_fallback: bool,
) -> NativeResult<SecureMemoryProbe> {
    validate_capacity(capacity)?;
    // The probe owns a fresh anonymous mapping. Never write to it or expose
    // its address. Touching every page on release would fault in the entire
    // workspace even when mlock failed immediately.
    let mut allocation = NativeAllocation::allocate(capacity)?;
    allocation.untouched_probe = true;
    let attempt = allocation.try_lock();
    let protection = reported_protection_with_fallback(
        attempt.result,
        unlocked_session_consent(),
        allow_android_no_dump_fallback && allocation.android_no_dump_fallback_available(),
    );
    drop(allocation);
    Ok(SecureMemoryProbe {
        protection,
        diagnostic: attempt.diagnostic,
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_argon2_workspace_detailed_ffi(
    capacity: usize,
    output_protection: *mut u8,
    output_failure_reason: *mut u8,
    output_os_error_code: *mut u32,
    output_requested_bytes: *mut u64,
    output_working_set_minimum_bytes: *mut u64,
    output_working_set_maximum_bytes: *mut u64,
    output_attempted_minimum_bytes: *mut u64,
) -> NativeResult {
    write_probe_report(
        probe_argon2_workspace_detailed(capacity)?,
        output_protection,
        output_failure_reason,
        output_os_error_code,
        output_requested_bytes,
        output_working_set_minimum_bytes,
        output_working_set_maximum_bytes,
        output_attempted_minimum_bytes,
    )
}

pub(crate) fn probe_ffi(capacity: usize, output_protection: *mut u8) -> NativeResult {
    if output_protection.is_null() {
        return Err(NativeError::NullPointer);
    }
    let protection = probe(capacity)?;
    // SAFETY: the caller supplied a validated writable status pointer.
    unsafe { output_protection.write(protection.code()) };
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn probe_detailed_ffi(
    capacity: usize,
    output_protection: *mut u8,
    output_failure_reason: *mut u8,
    output_os_error_code: *mut u32,
    output_requested_bytes: *mut u64,
    output_working_set_minimum_bytes: *mut u64,
    output_working_set_maximum_bytes: *mut u64,
    output_attempted_minimum_bytes: *mut u64,
) -> NativeResult {
    write_probe_report(
        probe_detailed(capacity)?,
        output_protection,
        output_failure_reason,
        output_os_error_code,
        output_requested_bytes,
        output_working_set_minimum_bytes,
        output_working_set_maximum_bytes,
        output_attempted_minimum_bytes,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_probe_report(
    report: SecureMemoryProbe,
    output_protection: *mut u8,
    output_failure_reason: *mut u8,
    output_os_error_code: *mut u32,
    output_requested_bytes: *mut u64,
    output_working_set_minimum_bytes: *mut u64,
    output_working_set_maximum_bytes: *mut u64,
    output_attempted_minimum_bytes: *mut u64,
) -> NativeResult {
    if output_protection.is_null()
        || output_failure_reason.is_null()
        || output_os_error_code.is_null()
        || output_requested_bytes.is_null()
        || output_working_set_minimum_bytes.is_null()
        || output_working_set_maximum_bytes.is_null()
        || output_attempted_minimum_bytes.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: every pointer was checked above and the caller supplies one
    // writable scalar for each output.
    unsafe {
        output_protection.write(report.protection.code());
        output_failure_reason.write(report.diagnostic.reason.code());
        output_os_error_code.write(report.diagnostic.os_error_code);
        output_requested_bytes.write(report.diagnostic.requested_bytes);
        output_working_set_minimum_bytes.write(report.diagnostic.working_set_minimum_bytes);
        output_working_set_maximum_bytes.write(report.diagnostic.working_set_maximum_bytes);
        output_attempted_minimum_bytes.write(report.diagnostic.attempted_minimum_bytes);
    }
    Ok(())
}

/// Protected, page-backed sensitive storage.
///
/// The address and bytes are never exposed across the Dart FFI boundary. The
/// allocation grows only through an explicit protected-memory copy. Dropping
/// the region performs volatile zero writes before releasing its owned pages
/// or Android arena slot.
pub(crate) struct SecureRegion {
    allocation: SecureAllocation,
    capacity: usize,
    len: usize,
    protection: MemoryProtection,
}

impl SecureRegion {
    pub(crate) fn allocate(capacity: usize) -> NativeResult<Self> {
        Self::allocate_with_policy(capacity, false)
    }

    pub(crate) fn allocate_argon2_workspace(capacity: usize) -> NativeResult<Self> {
        Self::allocate_with_policy(capacity, true)
    }

    fn allocate_with_policy(
        capacity: usize,
        allow_android_no_dump_fallback: bool,
    ) -> NativeResult<Self> {
        validate_capacity(capacity)?;

        #[cfg(target_os = "android")]
        if !allow_android_no_dump_fallback {
            let allocation = AndroidArenaAllocation::allocate(
                capacity,
                &mut MemoryLockDiagnostic::none(capacity),
            )?;
            return Ok(Self {
                allocation: SecureAllocation::AndroidArena(allocation),
                capacity,
                len: 0,
                protection: MemoryProtection::Locked,
            });
        }

        let allocation = NativeAllocation::allocate(capacity)?;
        let attempt = allocation.try_lock();
        let protection = accepted_protection_with_fallback(
            attempt.result,
            unlocked_session_consent(),
            allow_android_no_dump_fallback && allocation.android_no_dump_fallback_available(),
        )?;
        Ok(Self {
            allocation: SecureAllocation::Native(allocation),
            capacity,
            len: 0,
            protection,
        })
    }

    pub(crate) const fn capacity(&self) -> usize {
        self.capacity
    }

    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    pub(crate) const fn protection(&self) -> MemoryProtection {
        self.protection
    }

    pub(crate) fn replace(&mut self, bytes: &[u8]) -> NativeResult {
        if bytes.len() > self.capacity {
            return Err(NativeError::InvalidLength);
        }
        self.clear();
        if !bytes.is_empty() {
            // SAFETY: allocation owns at least `capacity` writable bytes and
            // the length check above bounds this non-overlapping copy.
            unsafe {
                ptr::copy_nonoverlapping(
                    bytes.as_ptr(),
                    self.allocation.pointer().as_ptr(),
                    bytes.len(),
                )
            };
        }
        self.len = bytes.len();
        Ok(())
    }

    pub(crate) fn with_bytes<T>(&self, operation: impl FnOnce(&[u8]) -> T) -> T {
        // SAFETY: the initialized prefix is bounded by `capacity` and remains
        // live and immutable for the duration of the borrow.
        let bytes =
            unsafe { std::slice::from_raw_parts(self.allocation.pointer().as_ptr(), self.len) };
        operation(bytes)
    }

    pub(crate) fn with_bytes_mut<T>(&mut self, operation: impl FnOnce(&mut [u8]) -> T) -> T {
        // SAFETY: the initialized prefix is bounded by `capacity` and remains
        // exclusively borrowed for the duration of the operation.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(self.allocation.pointer().as_ptr(), self.len) };
        operation(bytes)
    }

    pub(crate) fn with_initialized_mut<T>(
        &mut self,
        length: usize,
        operation: impl FnOnce(&mut [u8]) -> NativeResult<T>,
    ) -> NativeResult<T> {
        if length > self.capacity {
            return Err(NativeError::InvalidLength);
        }
        self.clear();
        self.len = length;
        // SAFETY: the requested prefix was checked against the fixed capacity.
        // Page-backed allocations start zeroed and `clear` zeroed prior bytes.
        let bytes =
            unsafe { std::slice::from_raw_parts_mut(self.allocation.pointer().as_ptr(), length) };
        operation(bytes)
    }

    /// Expands the writable capacity while keeping every copy inside protected
    /// native memory. Android arena slots first grow into adjacent free space.
    pub(crate) fn ensure_capacity(&mut self, required: usize) -> NativeResult {
        validate_capacity(required)?;
        if required <= self.capacity {
            return Ok(());
        }
        if self.allocation.try_grow(required)? {
            self.capacity = required;
            return Ok(());
        }
        let mut replacement = Self::allocate(required)?;
        self.require_replacement_protection(replacement.protection)?;
        self.with_bytes(|bytes| replacement.replace(bytes))?;
        std::mem::swap(self, &mut replacement);
        Ok(())
    }

    /// Releases edit-time spare capacity after a credential is submitted.
    pub(crate) fn compact(&mut self) -> NativeResult {
        let required = self.len.max(1);
        if required >= self.capacity {
            return Ok(());
        }
        if self.allocation.try_shrink(required)? {
            self.capacity = required;
            return Ok(());
        }
        let mut replacement = Self::allocate(required)?;
        self.require_replacement_protection(replacement.protection)?;
        self.with_bytes(|bytes| replacement.replace(bytes))?;
        std::mem::swap(self, &mut replacement);
        Ok(())
    }

    fn require_replacement_protection(&self, replacement: MemoryProtection) -> NativeResult {
        if self.protection == MemoryProtection::Locked && replacement != MemoryProtection::Locked {
            return Err(NativeError::MemoryLockUnavailable);
        }
        Ok(())
    }

    pub(crate) fn duplicate(&self) -> NativeResult<Self> {
        let mut duplicate = Self::allocate(self.capacity)?;
        self.require_replacement_protection(duplicate.protection)?;
        self.with_bytes(|bytes| duplicate.replace(bytes))?;
        Ok(duplicate)
    }

    pub(crate) fn replace_range_with(
        &mut self,
        start: usize,
        end: usize,
        replacement_len: usize,
        write_replacement: impl FnOnce(&mut [u8]),
    ) -> NativeResult {
        if start > end || end > self.len {
            return Err(NativeError::InvalidParameter);
        }
        let retained = self
            .len
            .checked_sub(end - start)
            .ok_or(NativeError::InvalidLength)?;
        let next_len = retained
            .checked_add(replacement_len)
            .ok_or(NativeError::InvalidLength)?;
        if next_len > self.capacity {
            return Err(NativeError::InvalidLength);
        }
        let previous_len = self.len;
        let tail_len = previous_len - end;
        // SAFETY: all offsets are within the fixed allocation. `ptr::copy`
        // supports overlap when replacement changes the tail position.
        unsafe {
            ptr::copy(
                self.allocation.pointer().as_ptr().add(end),
                self.allocation
                    .pointer()
                    .as_ptr()
                    .add(start + replacement_len),
                tail_len,
            )
        };
        // SAFETY: the replacement gap is bounded by `next_len <= capacity`.
        let replacement = unsafe {
            std::slice::from_raw_parts_mut(
                self.allocation.pointer().as_ptr().add(start),
                replacement_len,
            )
        };
        write_replacement(replacement);
        if next_len < previous_len {
            // SAFETY: this trailing range belonged to the previous value.
            secure_zero(
                unsafe { self.allocation.pointer().as_ptr().add(next_len) },
                previous_len - next_len,
            );
        }
        self.len = next_len;
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        secure_zero(self.allocation.pointer().as_ptr(), self.capacity);
        self.len = 0;
    }
}

impl Drop for SecureRegion {
    fn drop(&mut self) {
        self.clear();
    }
}

fn validate_capacity(capacity: usize) -> NativeResult {
    if capacity == 0 || capacity > isize::MAX as usize {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

#[cfg(test)]
fn accepted_protection(lock_result: LockResult, consent: bool) -> NativeResult<MemoryProtection> {
    accepted_protection_with_fallback(lock_result, consent, false)
}

fn accepted_protection_with_fallback(
    lock_result: LockResult,
    consent: bool,
    allow_no_dump_fallback: bool,
) -> NativeResult<MemoryProtection> {
    match reported_protection_with_fallback(lock_result, consent, allow_no_dump_fallback) {
        MemoryProtection::Locked => Ok(MemoryProtection::Locked),
        MemoryProtection::UnlockedWithSessionConsent => {
            Ok(MemoryProtection::UnlockedWithSessionConsent)
        }
        MemoryProtection::UnlockedNoDump => Ok(MemoryProtection::UnlockedNoDump),
        MemoryProtection::LockUnavailable | MemoryProtection::Unsupported => {
            Err(NativeError::MemoryLockUnavailable)
        }
    }
}

#[cfg(test)]
fn reported_protection(lock_result: LockResult, consent: bool) -> MemoryProtection {
    reported_protection_with_fallback(lock_result, consent, false)
}

fn reported_protection_with_fallback(
    lock_result: LockResult,
    consent: bool,
    allow_no_dump_fallback: bool,
) -> MemoryProtection {
    match lock_result {
        LockResult::Locked => MemoryProtection::Locked,
        LockResult::Unavailable if allow_no_dump_fallback => MemoryProtection::UnlockedNoDump,
        LockResult::Unavailable if consent => MemoryProtection::UnlockedWithSessionConsent,
        LockResult::Unavailable => MemoryProtection::LockUnavailable,
        LockResult::Unsupported if consent => MemoryProtection::UnlockedWithSessionConsent,
        LockResult::Unsupported => MemoryProtection::Unsupported,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LockResult {
    Locked,
    Unavailable,
    #[allow(dead_code)] // Used by targets outside the five supported native OS families.
    Unsupported,
}

const fn usize_to_u64(value: usize) -> u64 {
    if usize::BITS > u64::BITS && value > u64::MAX as usize {
        u64::MAX
    } else {
        value as u64
    }
}

enum SecureAllocation {
    Native(NativeAllocation),
    #[cfg(target_os = "android")]
    AndroidArena(AndroidArenaAllocation),
}

impl SecureAllocation {
    fn pointer(&self) -> NonNull<u8> {
        match self {
            Self::Native(allocation) => allocation.pointer,
            #[cfg(target_os = "android")]
            Self::AndroidArena(allocation) => allocation.pointer(),
        }
    }

    fn try_grow(&mut self, required: usize) -> NativeResult<bool> {
        match self {
            Self::Native(_) => {
                let _ = required;
                Ok(false)
            }
            #[cfg(target_os = "android")]
            Self::AndroidArena(allocation) => allocation.try_grow(required),
        }
    }

    fn try_shrink(&mut self, required: usize) -> NativeResult<bool> {
        match self {
            Self::Native(_) => {
                let _ = required;
                Ok(false)
            }
            #[cfg(target_os = "android")]
            Self::AndroidArena(allocation) => allocation.try_shrink(required),
        }
    }
}

#[cfg(any(target_os = "android", test))]
#[derive(Debug)]
struct RangeAllocator {
    free: Vec<std::ops::Range<usize>>,
}

#[cfg(any(target_os = "android", test))]
impl RangeAllocator {
    fn new(length: usize) -> Self {
        Self {
            free: std::iter::once(0..length).collect(),
        }
    }

    fn allocate(&mut self, length: usize) -> Option<usize> {
        let index = self
            .free
            .iter()
            .position(|range| range.end - range.start >= length)?;
        let offset = self.free[index].start;
        self.free[index].start += length;
        if self.free[index].is_empty() {
            self.free.remove(index);
        }
        Some(offset)
    }

    fn grow(&mut self, offset: usize, current_length: usize, next_length: usize) -> bool {
        let Some(additional) = next_length.checked_sub(current_length) else {
            return false;
        };
        if additional == 0 {
            return true;
        }
        let Some(current_end) = offset.checked_add(current_length) else {
            return false;
        };
        let Some(index) = self
            .free
            .iter()
            .position(|range| range.start == current_end && range.end - range.start >= additional)
        else {
            return false;
        };
        self.free[index].start += additional;
        if self.free[index].is_empty() {
            self.free.remove(index);
        }
        true
    }

    fn release(&mut self, offset: usize, length: usize) {
        // This path is also reached from `AndroidArenaAllocation::drop`, where a
        // panic would abort the process instead of unwinding into the caller, so
        // an inconsistent range is dropped rather than asserted away.
        let Some(end) = offset.checked_add(length) else {
            debug_assert!(false, "arena release overflowed the address space");
            return;
        };
        self.free.push(offset..end);
        self.free.sort_unstable_by_key(|range| range.start);
        let mut merged: Vec<std::ops::Range<usize>> = Vec::with_capacity(self.free.len());
        for range in self.free.drain(..) {
            if let Some(previous) = merged.last_mut() {
                if range.start < previous.end {
                    // Overlapping frees would corrupt the free list; keep the
                    // wider span so the page can never double-issue a slot.
                    debug_assert!(false, "arena ranges must not overlap");
                    previous.end = previous.end.max(range.end);
                    continue;
                }
                if range.start == previous.end {
                    previous.end = range.end;
                    continue;
                }
            }
            merged.push(range);
        }
        self.free = merged;
    }
}

#[cfg(target_os = "android")]
const ANDROID_ARENA_ALIGNMENT: usize = 64;

#[cfg(target_os = "android")]
fn android_arena_slot_length(capacity: usize) -> NativeResult<usize> {
    capacity
        .checked_add(ANDROID_ARENA_ALIGNMENT - 1)
        .map(|value| value / ANDROID_ARENA_ALIGNMENT * ANDROID_ARENA_ALIGNMENT)
        .ok_or(NativeError::InvalidLength)
}

#[cfg(target_os = "android")]
struct AndroidArenaPage {
    allocation: NativeAllocation,
    ranges: Mutex<RangeAllocator>,
}

#[cfg(target_os = "android")]
impl AndroidArenaPage {
    fn try_allocate(&self, length: usize) -> NativeResult<Option<usize>> {
        Ok(self
            .ranges
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .allocate(length))
    }

    fn try_grow(&self, offset: usize, current: usize, next: usize) -> NativeResult<bool> {
        Ok(self
            .ranges
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .grow(offset, current, next))
    }

    fn release(&self, offset: usize, length: usize) {
        self.ranges
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .release(offset, length);
    }
}

#[cfg(target_os = "android")]
#[derive(Default)]
struct AndroidLockedArena {
    pages: Vec<Weak<AndroidArenaPage>>,
}

#[cfg(target_os = "android")]
impl AndroidLockedArena {
    fn allocate(
        &mut self,
        capacity: usize,
        diagnostic: &mut MemoryLockDiagnostic,
    ) -> NativeResult<AndroidArenaAllocation> {
        let slot_length = android_arena_slot_length(capacity)?;
        self.pages.retain(|page| page.strong_count() > 0);
        for page in self.pages.iter().filter_map(Weak::upgrade) {
            if let Some(offset) = page.try_allocate(slot_length)? {
                return Ok(AndroidArenaAllocation {
                    page,
                    offset,
                    slot_length,
                });
            }
        }

        let allocation = NativeAllocation::allocate(slot_length.max(unix_page_size()?))?;
        let attempt = allocation.try_lock();
        if attempt.result != LockResult::Locked {
            *diagnostic = attempt.diagnostic;
            return Err(NativeError::MemoryLockUnavailable);
        }
        let allocation_length = allocation.allocation_len;
        let page = Arc::new(AndroidArenaPage {
            allocation,
            ranges: Mutex::new(RangeAllocator::new(allocation_length)),
        });
        let offset = page
            .try_allocate(slot_length)?
            .ok_or(NativeError::CryptoFailure)?;
        self.pages.push(Arc::downgrade(&page));
        Ok(AndroidArenaAllocation {
            page,
            offset,
            slot_length,
        })
    }
}

#[cfg(target_os = "android")]
static ANDROID_LOCKED_ARENA: LazyLock<Mutex<AndroidLockedArena>> =
    LazyLock::new(|| Mutex::new(AndroidLockedArena::default()));

#[cfg(target_os = "android")]
struct AndroidArenaAllocation {
    page: Arc<AndroidArenaPage>,
    offset: usize,
    slot_length: usize,
}

#[cfg(target_os = "android")]
impl AndroidArenaAllocation {
    fn allocate(capacity: usize, diagnostic: &mut MemoryLockDiagnostic) -> NativeResult<Self> {
        ANDROID_LOCKED_ARENA
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?
            .allocate(capacity, diagnostic)
    }

    fn pointer(&self) -> NonNull<u8> {
        // SAFETY: the arena page outlives this slot and `offset` was allocated
        // from its live mapping.
        unsafe { NonNull::new_unchecked(self.page.allocation.pointer.as_ptr().add(self.offset)) }
    }

    fn try_grow(&mut self, required: usize) -> NativeResult<bool> {
        let next = android_arena_slot_length(required)?;
        if next <= self.slot_length {
            return Ok(true);
        }
        if !self.page.try_grow(self.offset, self.slot_length, next)? {
            return Ok(false);
        }
        self.slot_length = next;
        Ok(true)
    }

    fn try_shrink(&mut self, required: usize) -> NativeResult<bool> {
        let next = android_arena_slot_length(required)?;
        if next >= self.slot_length {
            return Ok(true);
        }
        let released = self.slot_length - next;
        // SAFETY: the released suffix remains owned until it is zeroed here.
        secure_zero(unsafe { self.pointer().as_ptr().add(next) }, released);
        self.page.release(self.offset + next, released);
        self.slot_length = next;
        Ok(true)
    }
}

#[cfg(target_os = "android")]
impl Drop for AndroidArenaAllocation {
    fn drop(&mut self) {
        secure_zero(self.pointer().as_ptr(), self.slot_length);
        self.page.release(self.offset, self.slot_length);
    }
}

struct NativeAllocation {
    pointer: NonNull<u8>,
    allocation_len: usize,
    locked: AtomicBool,
    untouched_probe: bool,
    #[cfg_attr(not(target_os = "android"), allow(dead_code))]
    dump_excluded: bool,
}

// The mapping is exclusively owned by this value. It can back one SecureRegion
// or an Android arena page whose allocator grants disjoint slot ownership.
unsafe impl Send for NativeAllocation {}
// NativeAllocation does not expose slices itself. Its owner enforces either an
// exclusive SecureRegion borrow or disjoint Android arena slots.
unsafe impl Sync for NativeAllocation {}

impl NativeAllocation {
    #[cfg(unix)]
    fn allocate(capacity: usize) -> NativeResult<Self> {
        let allocation_len = unix_page_aligned_length(capacity)?;
        // SAFETY: arguments request a new anonymous private read/write mapping.
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                allocation_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(NativeError::CryptoFailure);
        }
        let pointer = NonNull::new(raw.cast::<u8>()).ok_or(NativeError::CryptoFailure)?;
        let dump_excluded = apply_unix_mapping_advice(pointer, allocation_len);
        Ok(Self {
            pointer,
            allocation_len,
            locked: AtomicBool::new(false),
            untouched_probe: false,
            dump_excluded,
        })
    }

    #[cfg(windows)]
    fn allocate(capacity: usize) -> NativeResult<Self> {
        const MEM_COMMIT: u32 = 0x0000_1000;
        const MEM_RESERVE: u32 = 0x0000_2000;
        const PAGE_READWRITE: u32 = 0x04;
        // SAFETY: asks Windows for a new private committed read/write region.
        let raw = unsafe {
            VirtualAlloc(
                ptr::null_mut(),
                capacity,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        let pointer = NonNull::new(raw.cast::<u8>()).ok_or(NativeError::CryptoFailure)?;
        Ok(Self {
            pointer,
            allocation_len: capacity,
            locked: AtomicBool::new(false),
            untouched_probe: false,
            dump_excluded: false,
        })
    }

    #[cfg(not(any(unix, windows)))]
    fn allocate(_capacity: usize) -> NativeResult<Self> {
        Err(NativeError::MemoryLockUnavailable)
    }

    #[cfg(unix)]
    fn try_lock(&self) -> LockAttempt {
        // SAFETY: pointer and length describe this allocation's live mapping.
        if unsafe { libc::mlock(self.pointer.as_ptr().cast(), self.allocation_len) } == 0 {
            self.locked.store(true, Ordering::Release);
            LockAttempt::locked(self.allocation_len)
        } else {
            let diagnostic = MemoryLockDiagnostic::failure(
                MemoryLockFailureReason::LockCallFailed,
                last_os_error_code(),
                self.allocation_len,
            );
            #[cfg(target_os = "android")]
            let diagnostic = android_lock_diagnostic(diagnostic);
            LockAttempt::unavailable(diagnostic)
        }
    }

    #[cfg(windows)]
    fn try_lock(&self) -> LockAttempt {
        try_lock_windows(self)
    }

    #[cfg(not(any(unix, windows)))]
    fn try_lock(&self) -> LockAttempt {
        LockAttempt::unsupported(self.allocation_len)
    }

    #[cfg(target_os = "android")]
    fn android_no_dump_fallback_available(&self) -> bool {
        self.dump_excluded
    }

    #[cfg(not(target_os = "android"))]
    fn android_no_dump_fallback_available(&self) -> bool {
        false
    }
}

// The Windows working-set fields are unused on Android. Report the soft
// RLIMIT_MEMLOCK in the maximum field for diagnostics only. A failed call
// alone is not evidence of exhaustion, and the limit is not free capacity.
#[cfg(target_os = "android")]
fn android_lock_diagnostic(mut diagnostic: MemoryLockDiagnostic) -> MemoryLockDiagnostic {
    let mut limits = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: limits points to a writable rlimit for this process.
    if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut limits) } == 0
        && limits.rlim_cur != libc::RLIM_INFINITY
    {
        diagnostic.working_set_maximum_bytes = limits.rlim_cur as u64;
    }
    diagnostic
}

impl Drop for NativeAllocation {
    fn drop(&mut self) {
        if !self.untouched_probe {
            secure_zero(self.pointer.as_ptr(), self.allocation_len);
        }
        if self.locked.load(Ordering::Acquire) {
            self.unlock();
        }
        self.release();
    }
}

impl NativeAllocation {
    #[cfg(unix)]
    fn unlock(&self) {
        // SAFETY: pointer and length still describe the live locked mapping.
        unsafe { libc::munlock(self.pointer.as_ptr().cast(), self.allocation_len) };
    }

    #[cfg(windows)]
    fn unlock(&self) {
        unlock_windows(self);
    }

    #[cfg(not(any(unix, windows)))]
    fn unlock(&self) {}

    #[cfg(unix)]
    fn release(&self) {
        // SAFETY: this is the original mapping and is released exactly once.
        unsafe { libc::munmap(self.pointer.as_ptr().cast(), self.allocation_len) };
    }

    #[cfg(windows)]
    fn release(&self) {
        const MEM_RELEASE: u32 = 0x0000_8000;
        // SAFETY: this is the original VirtualAlloc address and is released once.
        unsafe { VirtualFree(self.pointer.as_ptr().cast(), 0, MEM_RELEASE) };
    }

    #[cfg(not(any(unix, windows)))]
    fn release(&self) {}
}

#[cfg(unix)]
fn last_os_error_code() -> u32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .and_then(|code| u32::try_from(code).ok())
        .unwrap_or(0)
}

#[cfg(windows)]
const WINDOWS_LOCK_CHARGE_GRANULARITY: usize = 64 * 1024;
#[cfg(windows)]
const WINDOWS_LOCK_SAFETY_MARGIN_BYTES: usize = 16 * 1024 * 1024;
#[cfg(windows)]
const WINDOWS_MANAGED_LOCK_LIMIT_BYTES: usize = 512 * 1024 * 1024;

#[cfg(windows)]
#[derive(Default)]
struct WindowsLockState {
    locked_bytes: usize,
}

#[cfg(windows)]
static WINDOWS_LOCK_STATE: std::sync::LazyLock<std::sync::Mutex<WindowsLockState>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(WindowsLockState::default()));

#[cfg(windows)]
fn windows_lock_charge(length: usize) -> Option<usize> {
    length
        .checked_add(WINDOWS_LOCK_CHARGE_GRANULARITY - 1)
        .map(|rounded| rounded / WINDOWS_LOCK_CHARGE_GRANULARITY * WINDOWS_LOCK_CHARGE_GRANULARITY)
}

#[cfg(windows)]
fn windows_requested_locked(current: usize, charge: usize) -> Option<usize> {
    current
        .checked_add(charge)
        .filter(|value| *value <= WINDOWS_MANAGED_LOCK_LIMIT_BYTES)
}

#[cfg(windows)]
fn try_lock_windows(allocation: &NativeAllocation) -> LockAttempt {
    let charge = match windows_lock_charge(allocation.allocation_len) {
        Some(value) => value,
        None => {
            return LockAttempt::unavailable(MemoryLockDiagnostic::failure(
                MemoryLockFailureReason::ManagedLockLimitExceeded,
                0,
                allocation.allocation_len,
            ));
        }
    };
    let mut state = WINDOWS_LOCK_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: pointer and length describe this allocation's live mapping.
    if unsafe {
        VirtualLock(
            allocation.pointer.as_ptr().cast(),
            allocation.allocation_len,
        )
    } != 0
    {
        state.locked_bytes = state.locked_bytes.saturating_add(charge);
        allocation.locked.store(true, Ordering::Release);
        return LockAttempt::locked(allocation.allocation_len);
    }
    let first_lock_error = unsafe { GetLastError() };
    let process = unsafe { GetCurrentProcess() };
    let mut current_minimum = 0_usize;
    let mut current_maximum = 0_usize;
    // SAFETY: the pseudo-handle is valid for the current process and both
    // output pointers refer to live writable usize values.
    if unsafe { GetProcessWorkingSetSize(process, &mut current_minimum, &mut current_maximum) } == 0
    {
        return LockAttempt::unavailable(MemoryLockDiagnostic::failure(
            MemoryLockFailureReason::WorkingSetQueryFailed,
            unsafe { GetLastError() },
            allocation.allocation_len,
        ));
    }
    let requested_locked = windows_requested_locked(state.locked_bytes, charge);
    let Some(requested_locked) = requested_locked else {
        return LockAttempt::unavailable(MemoryLockDiagnostic {
            reason: MemoryLockFailureReason::ManagedLockLimitExceeded,
            os_error_code: first_lock_error,
            requested_bytes: usize_to_u64(allocation.allocation_len),
            working_set_minimum_bytes: usize_to_u64(current_minimum),
            working_set_maximum_bytes: usize_to_u64(current_maximum),
            attempted_minimum_bytes: 0,
        });
    };
    let Some(target_minimum) = requested_locked.checked_add(WINDOWS_LOCK_SAFETY_MARGIN_BYTES)
    else {
        return LockAttempt::unavailable(MemoryLockDiagnostic::failure(
            MemoryLockFailureReason::ManagedLockLimitExceeded,
            first_lock_error,
            allocation.allocation_len,
        ));
    };
    if current_minimum >= target_minimum {
        return LockAttempt::unavailable(MemoryLockDiagnostic {
            reason: MemoryLockFailureReason::LockCallFailed,
            os_error_code: first_lock_error,
            requested_bytes: usize_to_u64(allocation.allocation_len),
            working_set_minimum_bytes: usize_to_u64(current_minimum),
            working_set_maximum_bytes: usize_to_u64(current_maximum),
            attempted_minimum_bytes: 0,
        });
    }
    let target_maximum = current_maximum.max(target_minimum);
    // SAFETY: the pseudo-handle targets only this process and the target
    // values are bounded by the managed-lock limit plus the fixed margin.
    if unsafe { SetProcessWorkingSetSize(process, target_minimum, target_maximum) } == 0 {
        return LockAttempt::unavailable(MemoryLockDiagnostic {
            reason: MemoryLockFailureReason::WorkingSetAdjustmentFailed,
            os_error_code: unsafe { GetLastError() },
            requested_bytes: usize_to_u64(allocation.allocation_len),
            working_set_minimum_bytes: usize_to_u64(current_minimum),
            working_set_maximum_bytes: usize_to_u64(current_maximum),
            attempted_minimum_bytes: usize_to_u64(target_minimum),
        });
    }
    // SAFETY: the mapping is still live and the working-set adjustment was
    // completed before retrying the same bounded region.
    if unsafe {
        VirtualLock(
            allocation.pointer.as_ptr().cast(),
            allocation.allocation_len,
        )
    } == 0
    {
        return LockAttempt::unavailable(MemoryLockDiagnostic {
            reason: MemoryLockFailureReason::LockRetryFailed,
            os_error_code: unsafe { GetLastError() },
            requested_bytes: usize_to_u64(allocation.allocation_len),
            working_set_minimum_bytes: usize_to_u64(current_minimum),
            working_set_maximum_bytes: usize_to_u64(current_maximum),
            attempted_minimum_bytes: usize_to_u64(target_minimum),
        });
    }
    state.locked_bytes = requested_locked;
    allocation.locked.store(true, Ordering::Release);
    LockAttempt::locked(allocation.allocation_len)
}

#[cfg(windows)]
fn unlock_windows(allocation: &NativeAllocation) {
    let charge = windows_lock_charge(allocation.allocation_len).unwrap_or(0);
    let mut state = WINDOWS_LOCK_STATE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    // SAFETY: pointer and length still describe the live locked mapping.
    unsafe {
        VirtualUnlock(
            allocation.pointer.as_ptr().cast(),
            allocation.allocation_len,
        )
    };
    state.locked_bytes = state.locked_bytes.saturating_sub(charge);
}

#[cfg(unix)]
fn unix_page_size() -> NativeResult<usize> {
    // SAFETY: sysconf has no pointer preconditions.
    let raw_page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    if raw_page_size <= 0 {
        return Err(NativeError::CryptoFailure);
    }
    usize::try_from(raw_page_size).map_err(|_| NativeError::CryptoFailure)
}

#[cfg(unix)]
fn unix_page_aligned_length(capacity: usize) -> NativeResult<usize> {
    let page_size = unix_page_size()?;
    let with_padding = capacity
        .checked_add(page_size - 1)
        .ok_or(NativeError::InvalidLength)?;
    Ok((with_padding / page_size) * page_size)
}

#[cfg(unix)]
fn apply_unix_mapping_advice(pointer: NonNull<u8>, length: usize) -> bool {
    #[cfg(any(target_os = "android", target_os = "linux"))]
    // SAFETY: madvise only observes the live mapping and failures are advisory.
    return unsafe {
        let dump_excluded =
            libc::madvise(pointer.as_ptr().cast(), length, libc::MADV_DONTDUMP) == 0;
        libc::madvise(pointer.as_ptr().cast(), length, libc::MADV_DONTFORK);
        dump_excluded
    };
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        let _ = (pointer, length); // Apple exposes no portable no-core advice.
        false
    }
    #[cfg(not(any(
        target_os = "android",
        target_os = "linux",
        target_os = "ios",
        target_os = "macos"
    )))]
    {
        let _ = (pointer, length);
        false
    }
}

#[inline(never)]
fn secure_zero(pointer: *mut u8, length: usize) {
    for index in 0..length {
        // SAFETY: callers pass a writable region of exactly `length` bytes.
        unsafe { pointer.add(index).write_volatile(0) };
    }
    compiler_fence(Ordering::SeqCst);
    if length > 0 {
        // SAFETY: a one-byte observable read stays within the live allocation.
        black_box(unsafe { pointer.read_volatile() });
    }
}

#[cfg(windows)]
#[link(name = "Kernel32")]
unsafe extern "system" {
    fn VirtualAlloc(
        address: *mut std::ffi::c_void,
        size: usize,
        kind: u32,
        protect: u32,
    ) -> *mut std::ffi::c_void;
    fn VirtualFree(address: *mut std::ffi::c_void, size: usize, kind: u32) -> i32;
    fn VirtualLock(address: *mut std::ffi::c_void, size: usize) -> i32;
    fn VirtualUnlock(address: *mut std::ffi::c_void, size: usize) -> i32;
    fn GetCurrentProcess() -> *mut std::ffi::c_void;
    fn GetLastError() -> u32;
    fn GetProcessWorkingSetSize(
        process: *mut std::ffi::c_void,
        minimum_working_set_size: *mut usize,
        maximum_working_set_size: *mut usize,
    ) -> i32;
    fn SetProcessWorkingSetSize(
        process: *mut std::ffi::c_void,
        minimum_working_set_size: usize,
        maximum_working_set_size: usize,
    ) -> i32;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_replacements_reject_a_lower_grade() {
        let region = SecureRegion::allocate(64).unwrap();
        assert_eq!(region.protection(), MemoryProtection::Locked);
        for weaker in [
            MemoryProtection::UnlockedNoDump,
            MemoryProtection::UnlockedWithSessionConsent,
        ] {
            assert_eq!(
                region.require_replacement_protection(weaker),
                Err(NativeError::MemoryLockUnavailable)
            );
        }
    }

    #[test]
    fn lock_failure_requires_explicit_session_consent() {
        assert_eq!(
            accepted_protection(LockResult::Unavailable, false),
            Err(NativeError::MemoryLockUnavailable)
        );
        assert_eq!(
            accepted_protection(LockResult::Unavailable, true).unwrap(),
            MemoryProtection::UnlockedWithSessionConsent
        );
    }

    #[test]
    fn no_dump_fallback_is_accepted_only_when_explicitly_enabled() {
        assert_eq!(
            accepted_protection_with_fallback(LockResult::Unavailable, false, true).unwrap(),
            MemoryProtection::UnlockedNoDump
        );
        assert_eq!(
            accepted_protection_with_fallback(LockResult::Unavailable, false, false),
            Err(NativeError::MemoryLockUnavailable)
        );
    }

    #[test]
    fn locked_memory_remains_stronger_than_no_dump_fallback() {
        assert_eq!(
            reported_protection_with_fallback(LockResult::Locked, false, true),
            MemoryProtection::Locked
        );
    }

    #[test]
    fn unsupported_platform_is_distinct_in_probe_report() {
        assert_eq!(
            reported_protection(LockResult::Unsupported, false),
            MemoryProtection::Unsupported
        );
    }

    #[test]
    fn fixed_region_replaces_and_duplicates_without_resizing() {
        let mut region = SecureRegion::allocate(64).unwrap();
        region.replace(b"credential").unwrap();
        let duplicate = region.duplicate().unwrap();
        assert_eq!(duplicate.capacity(), 64);
        assert_eq!(duplicate.len(), 10);
        duplicate.with_bytes(|bytes| assert_eq!(bytes, b"credential"));
        region.clear();
        assert_eq!(region.len(), 0);
    }

    #[test]
    fn protected_resize_preserves_bytes_and_compacts_capacity() {
        let mut region = SecureRegion::allocate(4).unwrap();
        region.replace(b"key").unwrap();
        region.ensure_capacity(32).unwrap();
        assert_eq!(region.capacity(), 32);
        region.with_bytes(|bytes| assert_eq!(bytes, b"key"));
        region.compact().unwrap();
        assert_eq!(region.capacity(), 3);
        region.with_bytes(|bytes| assert_eq!(bytes, b"key"));
    }

    #[test]
    fn range_allocator_reuses_and_coalesces_released_slots() {
        let mut ranges = RangeAllocator::new(256);
        let first = ranges.allocate(64).unwrap();
        let second = ranges.allocate(64).unwrap();
        let third = ranges.allocate(64).unwrap();
        let fourth = ranges.allocate(64).unwrap();
        assert_eq!((first, second, third, fourth), (0, 64, 128, 192));
        ranges.release(second, 64);
        ranges.release(fourth, 64);
        ranges.release(third, 64);
        ranges.release(first, 64);
        assert_eq!(ranges.free, vec![0..256]);
    }

    #[test]
    fn range_allocator_grows_only_into_adjacent_free_space() {
        let mut ranges = RangeAllocator::new(256);
        let first = ranges.allocate(64).unwrap();
        let second = ranges.allocate(64).unwrap();
        assert!(!ranges.grow(first, 64, 128));
        assert!(ranges.grow(second, 64, 128));
        assert_eq!(ranges.free, vec![192..256]);
    }

    #[cfg(windows)]
    #[test]
    fn windows_lock_charge_rounds_to_64_kib_without_overflow() {
        assert_eq!(windows_lock_charge(1), Some(64 * 1024));
        assert_eq!(windows_lock_charge(64 * 1024), Some(64 * 1024));
        assert_eq!(windows_lock_charge(64 * 1024 + 1), Some(128 * 1024));
        assert_eq!(windows_lock_charge(usize::MAX), None);
    }

    #[cfg(windows)]
    #[test]
    fn windows_managed_lock_budget_is_bounded() {
        assert_eq!(
            windows_requested_locked(WINDOWS_MANAGED_LOCK_LIMIT_BYTES - 1, 1),
            Some(WINDOWS_MANAGED_LOCK_LIMIT_BYTES)
        );
        assert_eq!(
            windows_requested_locked(WINDOWS_MANAGED_LOCK_LIMIT_BYTES, 1),
            None
        );
        assert_eq!(windows_requested_locked(usize::MAX, 1), None);
    }
}
