//! Bounded native boundary for authenticated text steganography.
//!
//! Carrier text is public and crosses FFI in a length-prefixed UTF-8 batch. Master keys and
//! payload text remain in protected native handles. Decode returns a new protected credential
//! handle only after the authenticated session has accepted the complete carrier batch.
//! Exact replay rejection is deliberately session-local; a receiver that requires cross-process
//! replay protection must persist an authenticated document identifier outside this boundary.

use std::str;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::Duration;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;
use crate::secure_memory::SecureRegion;

use super::AuthenticatedSession;
use super::authenticated_session::{
    AuthenticatedDecodeResult, AuthenticatedEncodeResult, AuthenticatedSessionError,
    NativeDecodeDelivery,
};
use super::cvc1::Cvc1Session;
use super::frame::{BucketId, FrameError};
use super::operation::{NoopOperationControl, OperationControl, OperationPhase};
use super::prelude::PreludeError;
use super::resource::{Resource, TextSteganographyProfileId};
use super::rewrite::RewriteModel;
use super::session::{MAX_CARRIERS_PER_BATCH, SessionError, min_entropy_q16};

const MAX_SESSIONS: usize = 32;
const BATCH_MAGIC: &[u8; 8] = b"CVTTB101";
const BATCH_HEADER_BYTES: usize = 16;
const MAX_CARRIER_UTF8_BYTES: usize = 400;
const MAX_BATCH_WIRE_BYTES: usize = BATCH_HEADER_BYTES
    + MAX_CARRIERS_PER_BATCH * std::mem::size_of::<u32>()
    + MAX_CARRIERS_PER_BATCH * MAX_CARRIER_UTF8_BYTES;
pub(super) const MAX_ENCODED_BATCH_WIRE_BYTES: usize =
    MAX_BATCH_WIRE_BYTES + MAX_CARRIERS_PER_BATCH * 3;
pub const AUTO_BUCKET_ID: u32 = u32::MAX;

pub(super) struct NativeSession {
    pub(super) codec: AuthenticatedSession<'static>,
    cvc1: Option<Cvc1Session<'static>>,
    key: NativeSessionKey,
    revoked: AtomicBool,
    operation_busy: Mutex<bool>,
    operation_idle: Condvar,
}

impl NativeSession {
    fn new_with_cvc1(
        codec: AuthenticatedSession<'static>,
        cvc1: Option<Cvc1Session<'static>>,
        key_handle: u64,
    ) -> Self {
        Self {
            codec,
            cvc1,
            key: NativeSessionKey::ProtectedHandle(key_handle),
            revoked: AtomicBool::new(false),
            operation_busy: Mutex::new(false),
            operation_idle: Condvar::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn new_cvc1_fixture(key: [u8; 32]) -> Self {
        Self {
            codec: AuthenticatedSession::new(
                Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
            ),
            cvc1: Some(Cvc1Session::new(
                Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
            )),
            key: NativeSessionKey::Fixture(key),
            revoked: AtomicBool::new(false),
            operation_busy: Mutex::new(false),
            operation_idle: Condvar::new(),
        }
    }

    #[cfg(test)]
    pub(super) fn new_fixture(codec: AuthenticatedSession<'static>, key: [u8; 32]) -> Self {
        Self {
            codec,
            cvc1: None,
            key: NativeSessionKey::Fixture(key),
            revoked: AtomicBool::new(false),
            operation_busy: Mutex::new(false),
            operation_idle: Condvar::new(),
        }
    }

    pub(super) fn begin_operation(self: &Arc<Self>) -> NativeResult<SessionOperation> {
        self.begin_operation_with(&NoopOperationControl)
    }

    pub(super) fn begin_operation_with(
        self: &Arc<Self>,
        control: &dyn OperationControl,
    ) -> NativeResult<SessionOperation> {
        control
            .checkpoint(OperationPhase::Admission, 0, 1)
            .map_err(|_| NativeError::OperationTimeout)?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(NativeError::InvalidHandle);
        }
        let mut busy = self
            .operation_busy
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        while *busy {
            control
                .checkpoint(OperationPhase::Admission, 0, 1)
                .map_err(|_| NativeError::OperationTimeout)?;
            if self.revoked.load(Ordering::Acquire) {
                return Err(NativeError::InvalidHandle);
            }
            busy = self
                .operation_idle
                .wait_timeout(busy, Duration::from_millis(10))
                .map_err(|_| NativeError::ThreadPoolFailure)?
                .0;
        }
        control
            .checkpoint(OperationPhase::Admission, 0, 1)
            .map_err(|_| NativeError::OperationTimeout)?;
        if self.revoked.load(Ordering::Acquire) {
            return Err(NativeError::InvalidHandle);
        }
        *busy = true;
        Ok(SessionOperation {
            session: Arc::clone(self),
        })
    }

    fn revoke(&self) -> NativeResult {
        self.revoked.store(true, Ordering::Release);
        self.operation_idle.notify_all();
        Ok(())
    }

    pub(super) fn with_key<T>(
        &self,
        operation: impl FnOnce(&[u8; 32]) -> NativeResult<T>,
    ) -> NativeResult<T> {
        match &self.key {
            NativeSessionKey::ProtectedHandle(handle) => {
                protected_secret::with_binary_key_bytes(*handle, |key| {
                    let key = key.try_into().map_err(|_| NativeError::InvalidLength)?;
                    operation(key)
                })
            }
            #[cfg(test)]
            NativeSessionKey::Fixture(key) => operation(key),
        }
    }

    pub(super) fn encode_with_control(
        &self,
        key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        bucket: Option<BucketId>,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        if let Some(cvc1) = &self.cvc1 {
            let bucket = bucket
                .or_else(|| super::cvc1::bucket_for_payload(payload.len()))
                .ok_or(AuthenticatedSessionError::PayloadTooLarge)?;
            cvc1.encode_with_control(key, carriers, payload, bucket, control)
        } else {
            match bucket {
                Some(bucket) => self
                    .codec
                    .encode_in_bucket_with_control(key, carriers, payload, bucket, control),
                None => self
                    .codec
                    .encode_with_control(key, carriers, payload, control),
            }
        }
    }

    pub(super) fn decode_pending_with_control(
        &self,
        key: &[u8; 32],
        carriers: &[String],
        control: &dyn OperationControl,
    ) -> Result<NativeDecodeDelivery, AuthenticatedSessionError> {
        if let Some(cvc1) = &self.cvc1 {
            cvc1.decode_pending_with_control(key, carriers, control)
                .map(NativeDecodeDelivery::Cvc1)
        } else {
            self.codec
                .decode_any_pending_with_control(key, carriers, control)
                .map(NativeDecodeDelivery::Cvf1)
        }
    }

    pub(super) fn decode_result(delivery: &NativeDecodeDelivery) -> &AuthenticatedDecodeResult {
        match delivery {
            NativeDecodeDelivery::Cvf1(delivery) => &delivery.result,
            NativeDecodeDelivery::Cvc1(delivery) => &delivery.result,
        }
    }

    pub(super) fn preflight_decode_delivery(
        &self,
        delivery: &NativeDecodeDelivery,
    ) -> Result<(), AuthenticatedSessionError> {
        match delivery {
            NativeDecodeDelivery::Cvf1(delivery) => self.codec.preflight_decode_delivery(delivery),
            NativeDecodeDelivery::Cvc1(delivery) => self
                .cvc1
                .as_ref()
                .unwrap()
                .preflight_decode_delivery(delivery),
        }
    }

    pub(super) fn commit_decode(
        &self,
        delivery: NativeDecodeDelivery,
    ) -> Result<(), AuthenticatedSessionError> {
        match delivery {
            NativeDecodeDelivery::Cvf1(delivery) => self
                .codec
                .commit_decode(delivery, &NoopOperationControl)
                .map(|_| ()),
            NativeDecodeDelivery::Cvc1(delivery) => self
                .cvc1
                .as_ref()
                .unwrap()
                .commit_decode(delivery, &NoopOperationControl)
                .map(|_| ()),
        }
    }
}

pub(super) struct SessionOperation {
    session: Arc<NativeSession>,
}

impl Drop for SessionOperation {
    fn drop(&mut self) {
        if let Ok(mut busy) = self.session.operation_busy.lock() {
            *busy = false;
            self.session.operation_idle.notify_one();
        }
    }
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        match self.key {
            NativeSessionKey::ProtectedHandle(handle) => {
                let _ = protected_secret::destroy(handle);
            }
            #[cfg(test)]
            NativeSessionKey::Fixture(_) => {}
        }
    }
}

#[derive(Clone, Copy)]
enum NativeSessionKey {
    ProtectedHandle(u64),
    #[cfg(test)]
    Fixture([u8; 32]),
}

static SESSIONS: OnceLock<Mutex<HandleTable<NativeSession>>> = OnceLock::new();

fn sessions() -> &'static Mutex<HandleTable<NativeSession>> {
    SESSIONS.get_or_init(|| Mutex::new(HandleTable::new(MAX_SESSIONS)))
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextStegoEncodeStatsOutput {
    pub bucket: u32,
    pub reserved: u32,
    pub required_carriers: u64,
    pub eligible_carriers: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct TextStegoDecodeOutput {
    pub payload_handle: u64,
    pub required_carriers: u64,
    pub bucket: u32,
    pub payload_protection: u8,
    pub reserved: [u8; 3],
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_inspect_carriers(
    input: *const u8,
    input_len: usize,
    profile_id: u32,
    output: *mut u64,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        if output_len.is_null() {
            return Err(NativeError::NullPointer);
        }
        let profile = TextSteganographyProfileId::try_from(profile_id)
            .map_err(|_| NativeError::InvalidParameter)?;
        let batch = parse_batch(input_slice(input, input_len)?)?;
        if output_capacity < batch.carriers.len() {
            return Err(NativeError::BufferTooSmall);
        }
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        let model = RewriteModel::new(
            Resource::bundled_for(profile).map_err(|_| NativeError::CryptoFailure)?,
        );
        for (index, carrier) in batch.carriers.iter().enumerate() {
            let value = model
                .capacity_weight(carrier)
                .map_err(|_| NativeError::InvalidParameter)?
                .map(min_entropy_q16)
                .unwrap_or(0);
            // SAFETY: output_capacity covers every carrier and input text remains borrowed.
            unsafe { output.add(index).write(value) };
        }
        // SAFETY: output_len was checked and references one writable usize.
        unsafe { output_len.write(batch.carriers.len()) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_session_create(key_handle: u64, output_handle: *mut u64) -> i32 {
    crate::ffi_support::catch_result(|| create_session(key_handle, output_handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_session_create_format(
    key_handle: u64,
    profile_id: u32,
    format_id: u32,
    output_handle: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        let profile = TextSteganographyProfileId::try_from(profile_id)
            .map_err(|_| NativeError::InvalidParameter)?;
        create_session_for_format(key_handle, profile, format_id, output_handle)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_session_create_profile(
    key_handle: u64,
    profile_id: u32,
    output_handle: *mut u64,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        let profile = TextSteganographyProfileId::try_from(profile_id)
            .map_err(|_| NativeError::InvalidParameter)?;
        create_session_for_profile(key_handle, profile, output_handle)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_encoded_batch_bound(
    input: *const u8,
    input_len: usize,
    output_bound: *mut usize,
) -> i32 {
    crate::ffi_support::catch_result(|| encoded_batch_bound(input, input_len, output_bound))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_stego_text_encode(
    session_handle: u64,
    payload_handle: u64,
    bucket_id: u32,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_stats: *mut TextStegoEncodeStatsOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| {
        encode(EncodeRequest {
            session_handle,
            payload_handle,
            bucket_id,
            input,
            input_len,
            output,
            output_capacity,
            output_len,
            output_stats,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_decode(
    session_handle: u64,
    input: *const u8,
    input_len: usize,
    output: *mut TextStegoDecodeOutput,
) -> i32 {
    crate::ffi_support::catch_result(|| decode(session_handle, input, input_len, output))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_text_session_destroy(handle: u64) -> i32 {
    crate::ffi_support::catch_result(|| destroy_session(handle))
}

struct EncodeRequest {
    session_handle: u64,
    payload_handle: u64,
    bucket_id: u32,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_stats: *mut TextStegoEncodeStatsOutput,
}

pub(super) struct CarrierBatch {
    pub(super) carriers: Vec<String>,
    pub(super) encoded_bound: usize,
}

fn create_session(key_handle: u64, output_handle: *mut u64) -> NativeResult {
    create_session_for_profile(
        key_handle,
        TextSteganographyProfileId::TechnicalStatus,
        output_handle,
    )
}

fn create_session_for_profile(
    key_handle: u64,
    profile: TextSteganographyProfileId,
    output_handle: *mut u64,
) -> NativeResult {
    create_session_for_format(key_handle, profile, 1, output_handle)
}

fn create_session_for_format(
    key_handle: u64,
    profile: TextSteganographyProfileId,
    format_id: u32,
    output_handle: *mut u64,
) -> NativeResult {
    if output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    if format_id != 1 && format_id != 2
        || format_id == 2 && profile != TextSteganographyProfileId::ChineseLongform
    {
        return Err(NativeError::InvalidParameter);
    }
    let resource = Resource::bundled_for(profile).map_err(|_| NativeError::CryptoFailure)?;
    let cvc1 = (format_id == 2).then(|| Cvc1Session::new(resource.clone()));
    protected_secret::with_binary_key_bytes(key_handle, |key| {
        if key.len() == 32 {
            Ok(())
        } else {
            Err(NativeError::InvalidLength)
        }
    })?;
    let mut owned_key_handle = 0_u64;
    let mut _owned_key_protection = 0_u8;
    protected_secret::duplicate(
        key_handle,
        &mut owned_key_handle,
        &mut _owned_key_protection,
    )?;
    let codec = AuthenticatedSession::new(resource);
    let handle = sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .insert(Arc::new(NativeSession::new_with_cvc1(
            codec,
            cvc1,
            owned_key_handle,
        )))?;
    // SAFETY: output_handle was validated and the caller supplies one writable u64.
    unsafe { output_handle.write(handle) };
    Ok(())
}

fn encoded_batch_bound(
    input: *const u8,
    input_len: usize,
    output_bound: *mut usize,
) -> NativeResult {
    if output_bound.is_null() {
        return Err(NativeError::NullPointer);
    }
    let batch = parse_batch(input_slice(input, input_len)?)?;
    // SAFETY: output_bound was validated and the caller supplies one writable usize.
    unsafe { output_bound.write(batch.encoded_bound) };
    Ok(())
}

fn encode(request: EncodeRequest) -> NativeResult {
    validate_encode_outputs(&request)?;
    let batch = parse_batch(input_slice(request.input, request.input_len)?)?;
    if request.output_capacity < batch.encoded_bound {
        return Err(NativeError::BufferTooSmall);
    }
    let bucket = requested_bucket(request.bucket_id)?;
    let session = get_session(request.session_handle)?;
    let _operation = session.begin_operation()?;
    let encoded = session.with_key(|key| {
        protected_secret::with_credential_bytes(request.payload_handle, |payload| {
            session
                .encode_with_control(key, &batch.carriers, payload, bucket, &NoopOperationControl)
                .map_err(map_authenticated_error)
        })
    })?;
    let wire = serialize_batch(&encoded.carriers)?;
    if wire.len() > batch.encoded_bound || wire.len() > request.output_capacity {
        return Err(NativeError::CryptoFailure);
    }
    write_encode_output(&request, &wire, &encoded)
}

fn decode(
    session_handle: u64,
    input: *const u8,
    input_len: usize,
    output: *mut TextStegoDecodeOutput,
) -> NativeResult {
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let batch = parse_batch(input_slice(input, input_len)?)?;
    let session = get_session(session_handle)?;
    let _operation = session.begin_operation()?;
    let decoded = session.with_key(|key| {
        session
            .decode_pending_with_control(key, &batch.carriers, &NoopOperationControl)
            .map_err(map_authenticated_error)
    })?;
    session
        .preflight_decode_delivery(&decoded)
        .map_err(map_authenticated_error)?;
    let decoded_result = NativeSession::decode_result(&decoded);
    let bucket = decoded_result.bucket;
    let required_carriers = decoded_result.required_carriers;
    let payload = decoded_result.payload();
    str::from_utf8(payload).map_err(|_| NativeError::AuthenticationFailed)?;
    let mut region = SecureRegion::allocate(payload.len().max(1))?;
    region.with_initialized_mut(payload.len(), |destination| {
        destination.copy_from_slice(payload);
        Ok(())
    })?;
    let required_carriers = usize_to_u64(required_carriers)?;
    let (payload_handle, protection) = protected_secret::insert_credential_region(region)?;
    let result = TextStegoDecodeOutput {
        payload_handle,
        required_carriers,
        bucket: u32::from(bucket.wire_id()),
        payload_protection: protection.code(),
        reserved: [0; 3],
    };
    let result = commit_decode_output(&session, decoded, result)?;
    // SAFETY: output was validated and the caller supplies one writable result structure.
    unsafe { output.write(result) };
    Ok(())
}

fn commit_decode_output(
    session: &NativeSession,
    delivery: NativeDecodeDelivery,
    output: TextStegoDecodeOutput,
) -> NativeResult<TextStegoDecodeOutput> {
    // A pending asynchronous delivery can win after the synchronous preflight.
    // The newly allocated handle stays ours until replay commit succeeds.
    if let Err(error) = session.commit_decode(delivery) {
        let _ = protected_secret::destroy(output.payload_handle);
        return Err(map_authenticated_error(error));
    }
    Ok(output)
}

#[cfg(test)]
#[path = "ffi_delivery_tests.rs"]
mod delivery_tests;

fn validate_encode_outputs(request: &EncodeRequest) -> NativeResult {
    if request.output.is_null() || request.output_len.is_null() || request.output_stats.is_null() {
        return Err(NativeError::NullPointer);
    }
    if request.output_capacity == 0 || request.output_capacity > MAX_ENCODED_BATCH_WIRE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok(())
}

fn write_encode_output(
    request: &EncodeRequest,
    wire: &[u8],
    encoded: &AuthenticatedEncodeResult,
) -> NativeResult {
    let stats = TextStegoEncodeStatsOutput {
        bucket: u32::from(encoded.bucket.wire_id()),
        reserved: 0,
        required_carriers: usize_to_u64(encoded.required_carriers)?,
        eligible_carriers: usize_to_u64(encoded.eligible_carriers)?,
    };
    // SAFETY: output buffers were validated before encoding, and wire is bounded by the checked
    // capacity. Scalar output pointers each reference one writable value.
    unsafe {
        std::ptr::copy_nonoverlapping(wire.as_ptr(), request.output, wire.len());
        request.output_len.write(wire.len());
        request.output_stats.write(stats);
    }
    Ok(())
}

pub(super) fn requested_bucket(bucket_id: u32) -> NativeResult<Option<BucketId>> {
    if bucket_id == AUTO_BUCKET_ID {
        return Ok(None);
    }
    let bucket_id = u8::try_from(bucket_id).map_err(|_| NativeError::InvalidParameter)?;
    BucketId::try_from(bucket_id)
        .map(Some)
        .map_err(|_| NativeError::InvalidParameter)
}

pub(super) fn get_session(handle: u64) -> NativeResult<Arc<NativeSession>> {
    sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .get(handle)
}

fn destroy_session(handle: u64) -> NativeResult {
    let session = {
        let mut table = sessions()
            .lock()
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        match table.get(handle) {
            Ok(session) => session,
            Err(NativeError::InvalidHandle) => return table.destroy(handle),
            Err(error) => return Err(error),
        }
    };
    session.revoke()?;
    sessions()
        .lock()
        .map_err(|_| NativeError::ThreadPoolFailure)?
        .destroy(handle)
}

pub(super) fn input_slice<'a>(input: *const u8, input_len: usize) -> NativeResult<&'a [u8]> {
    if input.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(BATCH_HEADER_BYTES..=MAX_BATCH_WIRE_BYTES).contains(&input_len) {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller supplies a readable buffer retained for this FFI call; length is bounded.
    Ok(unsafe { std::slice::from_raw_parts(input, input_len) })
}

pub(super) fn parse_batch(bytes: &[u8]) -> NativeResult<CarrierBatch> {
    parse_batch_with_control(bytes, &NoopOperationControl)
}

pub(super) fn parse_batch_with_control(
    bytes: &[u8],
    control: &dyn OperationControl,
) -> NativeResult<CarrierBatch> {
    if bytes.get(..BATCH_MAGIC.len()) != Some(BATCH_MAGIC.as_slice()) {
        return Err(NativeError::InvalidParameter);
    }
    let count = read_u32(bytes, 8)? as usize;
    if count == 0 || count > MAX_CARRIERS_PER_BATCH || read_u32(bytes, 12)? != 0 {
        return Err(NativeError::InvalidLength);
    }
    let table_end = BATCH_HEADER_BYTES
        .checked_add(
            count
                .checked_mul(std::mem::size_of::<u32>())
                .ok_or(NativeError::InvalidLength)?,
        )
        .ok_or(NativeError::InvalidLength)?;
    if table_end > bytes.len() {
        return Err(NativeError::InvalidLength);
    }
    let mut cursor = table_end;
    let mut carriers = Vec::with_capacity(count);
    for index in 0..count {
        control
            .checkpoint(OperationPhase::Parsing, index, count)
            .map_err(|_| NativeError::ThreadPoolFailure)?;
        let length = read_u32(bytes, BATCH_HEADER_BYTES + index * 4)? as usize;
        if length == 0 || length > MAX_CARRIER_UTF8_BYTES {
            return Err(NativeError::InvalidLength);
        }
        let end = cursor
            .checked_add(length)
            .filter(|end| *end <= bytes.len())
            .ok_or(NativeError::InvalidLength)?;
        let carrier = str::from_utf8(&bytes[cursor..end])
            .map_err(|_| NativeError::InvalidParameter)?
            .to_owned();
        carriers.push(carrier);
        cursor = end;
    }
    control
        .checkpoint(OperationPhase::Parsing, count, count)
        .map_err(|_| NativeError::ThreadPoolFailure)?;
    if cursor != bytes.len() {
        return Err(NativeError::InvalidLength);
    }
    let encoded_bound = bytes
        .len()
        .checked_add(count.checked_mul(3).ok_or(NativeError::InvalidLength)?)
        .filter(|bound| *bound <= MAX_ENCODED_BATCH_WIRE_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    Ok(CarrierBatch {
        carriers,
        encoded_bound,
    })
}

pub(super) fn serialize_batch(carriers: &[String]) -> NativeResult<Vec<u8>> {
    if carriers.is_empty() || carriers.len() > MAX_CARRIERS_PER_BATCH {
        return Err(NativeError::InvalidLength);
    }
    let payload_bytes = carriers.iter().try_fold(0_usize, |total, carrier| {
        if carrier.is_empty() || carrier.len() > MAX_CARRIER_UTF8_BYTES {
            return Err(NativeError::CryptoFailure);
        }
        total
            .checked_add(carrier.len())
            .ok_or(NativeError::InvalidLength)
    })?;
    let table_bytes = carriers
        .len()
        .checked_mul(4)
        .ok_or(NativeError::InvalidLength)?;
    let total = BATCH_HEADER_BYTES
        .checked_add(table_bytes)
        .and_then(|value| value.checked_add(payload_bytes))
        .filter(|value| *value <= MAX_ENCODED_BATCH_WIRE_BYTES)
        .ok_or(NativeError::InvalidLength)?;
    let count = u32::try_from(carriers.len()).map_err(|_| NativeError::InvalidLength)?;
    let mut output = Vec::with_capacity(total);
    output.extend_from_slice(BATCH_MAGIC);
    output.extend_from_slice(&count.to_le_bytes());
    output.extend_from_slice(&0_u32.to_le_bytes());
    for carrier in carriers {
        let length = u32::try_from(carrier.len()).map_err(|_| NativeError::InvalidLength)?;
        output.extend_from_slice(&length.to_le_bytes());
    }
    for carrier in carriers {
        output.extend_from_slice(carrier.as_bytes());
    }
    debug_assert_eq!(output.len(), total);
    Ok(output)
}

fn read_u32(bytes: &[u8], offset: usize) -> NativeResult<u32> {
    let value = bytes
        .get(offset..offset + 4)
        .ok_or(NativeError::InvalidLength)?;
    Ok(u32::from_le_bytes(
        value.try_into().map_err(|_| NativeError::InvalidLength)?,
    ))
}

pub(super) fn usize_to_u64(value: usize) -> NativeResult<u64> {
    u64::try_from(value).map_err(|_| NativeError::InvalidLength)
}

pub(super) fn map_authenticated_error(error: AuthenticatedSessionError) -> NativeError {
    match error {
        AuthenticatedSessionError::Cancelled => NativeError::ThreadPoolFailure,
        AuthenticatedSessionError::PayloadTooLarge
        | AuthenticatedSessionError::Capacity { .. }
        | AuthenticatedSessionError::ProbabilityCapacity { .. }
        | AuthenticatedSessionError::SessionStateExhausted => NativeError::InvalidLength,
        AuthenticatedSessionError::Prelude(error) => map_prelude_error(error),
        AuthenticatedSessionError::Rank(error) => map_rank_error(error),
        AuthenticatedSessionError::Frame(error) => map_frame_error(error),
        AuthenticatedSessionError::SessionState => NativeError::ThreadPoolFailure,
        AuthenticatedSessionError::AuthenticationFailed => NativeError::AuthenticationFailed,
        AuthenticatedSessionError::PreludeUniqueness => NativeError::CryptoFailure,
    }
}

fn map_prelude_error(error: PreludeError) -> NativeError {
    match error {
        PreludeError::Cancelled => NativeError::ThreadPoolFailure,
        PreludeError::CarrierCount => NativeError::InvalidLength,
        PreludeError::Carrier { .. } => NativeError::InvalidParameter,
        PreludeError::KeyDerivation | PreludeError::Randomness | PreludeError::SessionInvariant => {
            NativeError::CryptoFailure
        }
    }
}

fn map_rank_error(error: SessionError) -> NativeError {
    match error {
        SessionError::Cancelled => NativeError::ThreadPoolFailure,
        SessionError::CarrierCount
        | SessionError::CandidateCount
        | SessionError::RankOutOfRange
        | SessionError::CapacityExhausted { .. } => NativeError::InvalidLength,
        SessionError::Carrier { .. } => NativeError::InvalidParameter,
        SessionError::KeyDerivation
        | SessionError::ImpossibleObservation { .. }
        | SessionError::OrdinaryTailMismatch { .. }
        | SessionError::IntegerInvariant => NativeError::CryptoFailure,
    }
}

fn map_frame_error(error: FrameError) -> NativeError {
    match error {
        FrameError::PayloadTooLarge | FrameError::InvalidLength => NativeError::InvalidLength,
        FrameError::UnsupportedBucket => NativeError::InvalidParameter,
        FrameError::AuthenticationFailed => NativeError::AuthenticationFailed,
        FrameError::KeyDerivation | FrameError::CipherFailure => NativeError::CryptoFailure,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::NativeError;
    use crate::protected_secret::create_credential_utf8;

    const TEST_KEY: [u8; 32] = [0x42; 32];

    fn carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("API、SDK：第{index}批接口已经完成验证"))
            .collect()
    }

    fn credential(text: &str) -> u64 {
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        create_credential_utf8(text.as_ptr(), text.len(), 128, &mut handle, &mut protection)
            .unwrap();
        handle
    }

    fn session() -> u64 {
        let codec = AuthenticatedSession::new(Resource::bundled().unwrap());
        sessions()
            .lock()
            .unwrap()
            .insert(Arc::new(NativeSession::new_fixture(codec, TEST_KEY)))
            .unwrap()
    }

    #[test]
    fn ffi_round_trip_keeps_payload_behind_handles_and_rejects_replay() {
        let encoder = session();
        let decoder = session();

        let payload_handle = credential("ffi payload");
        let input = serialize_batch(&carriers(BucketId::Small.required_carriers())).unwrap();
        let mut bound = 0_usize;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encoded_batch_bound(input.as_ptr(), input.len(), &mut bound)
        );
        assert_eq!(input.len() + BucketId::Small.required_carriers() * 3, bound);

        let mut encoded = vec![0_u8; bound];
        let mut encoded_len = 0_usize;
        let mut encode_stats = TextStegoEncodeStatsOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encode(
                encoder,
                payload_handle,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                encoded.as_mut_ptr(),
                encoded.len(),
                &mut encoded_len,
                &mut encode_stats,
            )
        );
        protected_secret::destroy(payload_handle).unwrap();
        encoded.truncate(encoded_len);
        assert_eq!(u32::from(BucketId::Small.wire_id()), encode_stats.bucket);
        assert_eq!(
            BucketId::Small.required_carriers() as u64,
            encode_stats.required_carriers
        );

        let mut decoded = TextStegoDecodeOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut decoded)
        );
        let mut payload =
            vec![0_u8; protected_secret::credential_utf8_len(decoded.payload_handle).unwrap()];
        protected_secret::write_credential_utf8(decoded.payload_handle, &mut payload).unwrap();
        assert_eq!(b"ffi payload", payload.as_slice());
        protected_secret::destroy(decoded.payload_handle).unwrap();

        let sentinel = TextStegoDecodeOutput {
            payload_handle: u64::MAX,
            ..TextStegoDecodeOutput::default()
        };
        let mut replay_output = sentinel;
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut replay_output,)
        );
        assert_eq!(sentinel, replay_output);

        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_destroy(encoder)
        );
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_destroy(decoder)
        );
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_destroy(decoder)
        );
    }

    #[test]
    fn cvc1_format_is_explicit_chinese_only_and_handles_are_validated() {
        let key = protected_secret::insert_binary_key_for_test(&TEST_KEY).unwrap();
        for (profile, format) in [(0, 2), (1, 0), (1, 3), (2, 2)] {
            let mut handle = u64::MAX;
            assert_eq!(
                NativeError::InvalidParameter.code(),
                cvt_stego_text_session_create_format(key, profile, format, &mut handle)
            );
            assert_eq!(u64::MAX, handle);
        }
        let mut handle = 0;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_create_profile(key, 1, &mut handle)
        );
        let input = serialize_batch(
            &(0..1000)
                .map(|i| format!("　这是用于容量验证的中文段落第{i}行。"))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let payload = credential("legacy remains cvf1");
        let mut bound = 0;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encoded_batch_bound(input.as_ptr(), input.len(), &mut bound)
        );
        let mut wire = vec![0; bound];
        assert_eq!(
            NativeError::InvalidLength.code(),
            cvt_stego_text_encode(
                handle,
                payload,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                wire.as_mut_ptr(),
                bound,
                &mut 0,
                &mut TextStegoEncodeStatsOutput::default()
            )
        );
        let mut legacy = 0;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_create_format(key, 1, 1, &mut legacy)
        );
        cvt_stego_text_session_destroy(handle);
        cvt_stego_text_session_destroy(legacy);
        cvt_stego_text_session_destroy(handle);
        protected_secret::destroy(payload).unwrap();
        protected_secret::destroy(key).unwrap();
    }

    #[test]
    fn cvc1_native_round_trip_uses_continuous_cursor_and_rejects_replay() {
        let key = protected_secret::insert_binary_key_for_test(&TEST_KEY).unwrap();
        let mut encoder = 0;
        let mut decoder = 0;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_create_format(key, 1, 2, &mut encoder)
        );
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_session_create_format(key, 1, 2, &mut decoder)
        );
        let input = serialize_batch(
            &(0..3000)
                .map(|i| format!("　这是用于容量验证的中文段落第{i}行。"))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let payload = credential("cvc1 native payload");
        let mut bound = 0;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encoded_batch_bound(input.as_ptr(), input.len(), &mut bound)
        );
        assert!(bound > input.len());
        protected_secret::with_binary_key_bytes(key, |bytes| {
            assert_eq!(bytes, TEST_KEY);
            Ok(())
        })
        .unwrap();
        protected_secret::with_credential_bytes(payload, |bytes| {
            assert_eq!(bytes, b"cvc1 native payload");
            Ok(())
        })
        .unwrap();
        let mut wire = vec![0; bound];
        let mut wire_len = 0;
        let mut stats = TextStegoEncodeStatsOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encode(
                encoder,
                payload,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                wire.as_mut_ptr(),
                bound,
                &mut wire_len,
                &mut stats,
            )
        );
        assert!(
            stats.required_carriers < 3000,
            "used={}",
            stats.required_carriers
        );
        assert_eq!(stats.required_carriers, 832);
        wire.truncate(wire_len);
        let mut decoded = TextStegoDecodeOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_decode(decoder, wire.as_ptr(), wire.len(), &mut decoded)
        );
        assert_eq!(decoded.required_carriers, stats.required_carriers);
        let mut text =
            vec![0; protected_secret::credential_utf8_len(decoded.payload_handle).unwrap()];
        protected_secret::write_credential_utf8(decoded.payload_handle, &mut text).unwrap();
        assert_eq!(text, b"cvc1 native payload");
        protected_secret::destroy(decoded.payload_handle).unwrap();
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            cvt_stego_text_decode(decoder, wire.as_ptr(), wire.len(), &mut decoded)
        );
        for handle in [key, payload] {
            protected_secret::destroy(handle).unwrap();
        }
        for handle in [encoder, decoder] {
            cvt_stego_text_session_destroy(handle);
        }
    }

    #[test]
    fn carrier_inspection_keeps_unresolved_selector_capacity_conservative() {
        let input = serialize_batch(&[
            "fix: 修复 Xyzzy 文本边界".to_owned(),
            "API、SDK：第1批接口已经完成验证".to_owned(),
        ])
        .unwrap();
        let mut output = [u64::MAX; 2];
        let mut output_len = usize::MAX;
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_inspect_carriers(
                input.as_ptr(),
                input.len(),
                0,
                output.as_mut_ptr(),
                output.len(),
                &mut output_len,
            )
        );
        assert_eq!(2, output_len);
        assert_eq!(0, output[0]);
        assert!(output[1] > 0);

        let sentinel = output_len;
        assert_eq!(
            NativeError::BufferTooSmall.code(),
            cvt_stego_text_inspect_carriers(
                input.as_ptr(),
                input.len(),
                0,
                output.as_mut_ptr(),
                0,
                &mut output_len,
            )
        );
        assert_eq!(sentinel, output_len);
    }

    #[test]
    fn decode_delivery_failure_does_not_consume_replay_permission() {
        let encoder = session();
        let decoder = session();
        let payload_handle = credential("delivery retry");
        let input = serialize_batch(&carriers(BucketId::Small.required_carriers())).unwrap();
        let mut bound = 0_usize;
        cvt_stego_text_encoded_batch_bound(input.as_ptr(), input.len(), &mut bound);
        let mut encoded = vec![0_u8; bound];
        let mut encoded_len = 0_usize;
        let mut stats = TextStegoEncodeStatsOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encode(
                encoder,
                payload_handle,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                encoded.as_mut_ptr(),
                encoded.len(),
                &mut encoded_len,
                &mut stats,
            )
        );
        protected_secret::destroy(payload_handle).unwrap();
        encoded.truncate(encoded_len);

        protected_secret::fail_next_insert();
        let sentinel = TextStegoDecodeOutput {
            payload_handle: u64::MAX,
            ..TextStegoDecodeOutput::default()
        };
        let mut output = sentinel;
        assert_eq!(
            NativeError::InvalidLength.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut output)
        );
        assert_eq!(sentinel, output);
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut output)
        );
        let mut payload =
            vec![0_u8; protected_secret::credential_utf8_len(output.payload_handle).unwrap()];
        protected_secret::write_credential_utf8(output.payload_handle, &mut payload).unwrap();
        assert_eq!(b"delivery retry", payload.as_slice());
        protected_secret::destroy(output.payload_handle).unwrap();

        output = sentinel;
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut output)
        );
        assert_eq!(sentinel, output);
        cvt_stego_text_session_destroy(encoder);
        cvt_stego_text_session_destroy(decoder);
    }

    #[test]
    fn non_utf8_and_empty_payloads_are_delivery_safe() {
        let codec = AuthenticatedSession::new(Resource::bundled().unwrap());
        let encoded = codec
            .encode(
                &TEST_KEY,
                &carriers(BucketId::Small.required_carriers()),
                &[0xff],
            )
            .unwrap();
        let decoder = session();
        let wire = serialize_batch(&encoded.carriers).unwrap();
        let mut output = TextStegoDecodeOutput::default();
        assert_eq!(
            NativeError::AuthenticationFailed.code(),
            cvt_stego_text_decode(decoder, wire.as_ptr(), wire.len(), &mut output)
        );
        assert_eq!(0, output.payload_handle);

        let encoder = session();
        let payload_handle = credential("");
        let input = serialize_batch(&carriers(BucketId::Small.required_carriers())).unwrap();
        let mut bound = 0_usize;
        cvt_stego_text_encoded_batch_bound(input.as_ptr(), input.len(), &mut bound);
        let mut encoded = vec![0_u8; bound];
        let mut encoded_len = 0_usize;
        let mut stats = TextStegoEncodeStatsOutput::default();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_encode(
                encoder,
                payload_handle,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                encoded.as_mut_ptr(),
                encoded.len(),
                &mut encoded_len,
                &mut stats,
            )
        );
        protected_secret::destroy(payload_handle).unwrap();
        encoded.truncate(encoded_len);
        let decoder = session();
        assert_eq!(
            NativeError::Ok.code(),
            cvt_stego_text_decode(decoder, encoded.as_ptr(), encoded.len(), &mut output)
        );
        assert_eq!(
            0,
            protected_secret::credential_utf8_len(output.payload_handle).unwrap()
        );
        protected_secret::destroy(output.payload_handle).unwrap();
        cvt_stego_text_session_destroy(encoder);
        cvt_stego_text_session_destroy(decoder);
    }

    #[test]
    fn batch_wire_and_encode_outputs_fail_transactionally() {
        let mut invalid = serialize_batch(&carriers(1)).unwrap();
        invalid[0] ^= 1;
        let mut bound = usize::MAX;
        assert_eq!(
            NativeError::InvalidParameter.code(),
            cvt_stego_text_encoded_batch_bound(invalid.as_ptr(), invalid.len(), &mut bound)
        );
        assert_eq!(usize::MAX, bound);
        assert_eq!(
            NativeError::NullPointer.code(),
            cvt_stego_text_encoded_batch_bound(
                invalid.as_ptr(),
                invalid.len(),
                std::ptr::null_mut()
            )
        );

        let input = serialize_batch(&carriers(1)).unwrap();
        let mut output = vec![0_u8; input.len()];
        let mut output_len = usize::MAX;
        let mut stats = TextStegoEncodeStatsOutput {
            bucket: u32::MAX,
            ..TextStegoEncodeStatsOutput::default()
        };
        assert_eq!(
            NativeError::BufferTooSmall.code(),
            cvt_stego_text_encode(
                u64::MAX,
                u64::MAX,
                AUTO_BUCKET_ID,
                input.as_ptr(),
                input.len(),
                output.as_mut_ptr(),
                output.len(),
                &mut output_len,
                &mut stats,
            )
        );
        assert_eq!(usize::MAX, output_len);
        assert_eq!(u32::MAX, stats.bucket);
    }
}
