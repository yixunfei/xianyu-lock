//! LAN ABI: only public connection offers and opaque encrypted artifacts cross
//! the boundary. Destruction is always allowed; all I/O requires strict core.
use std::mem::size_of;
use std::panic::{AssertUnwindSafe, catch_unwind};

use crate::error::{NativeError, NativeResult};

#[cfg(all(
    test,
    any(
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    )
))]
#[path = "lan_ffi_tests.rs"]
mod tests;

#[repr(C)]
pub struct LanRequest {
    pub(crate) size: u32,
    pub(crate) version: u32,
    pub(crate) operation: u32,
    pub(crate) reserved: u32,
    pub(crate) handle: u64,
    pub(crate) input: *const u8,
    pub(crate) input_length: usize,
    pub(crate) peer: *const u8,
    pub(crate) peer_length: usize,
    pub(crate) output: *mut u8,
    pub(crate) output_capacity: usize,
    pub(crate) send_id: u64,
    pub(crate) idle_timeout_ms: u32,
    pub(crate) total_timeout_ms: u32,
}

#[repr(C)]
pub struct LanOutput {
    pub(crate) size: u32,
    pub(crate) version: u32,
    pub(crate) handle: u64,
    pub(crate) output_length: usize,
    pub(crate) queued: u32,
    pub(crate) seconds_remaining: u32,
    pub(crate) discovering: u32,
    pub(crate) matching_peers: u32,
    pub(crate) send_id: u64,
    pub(crate) bytes_transferred: u64,
    pub(crate) send_status: u32,
    pub(crate) send_phase: u32,
    pub(crate) send_error: u32,
    pub(crate) reserved: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_lan(
    request: *const LanRequest,
    output: *mut LanOutput,
) -> i32 {
    match catch_unwind(AssertUnwindSafe(|| unsafe { invoke(request, output) })) {
        Ok(Ok(())) => 0,
        Ok(Err(error)) => error.code(),
        Err(_) => NativeError::InternalPanic.code(),
    }
}

unsafe fn invoke(request: *const LanRequest, output: *mut LanOutput) -> NativeResult {
    unsafe { invoke_with(request, output, dispatch) }
}

unsafe fn prepare(request: *const LanRequest, output: *mut LanOutput) -> NativeResult {
    if request.is_null() || output.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<LanRequest>())
        || !(output as usize).is_multiple_of(align_of::<LanOutput>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let request = unsafe { &*request };
    if request.size as usize != size_of::<LanRequest>()
        || request.version != 1
        || request.reserved != 0
        || (request.operation != 4
            && (request.idle_timeout_ms != 0 || request.total_timeout_ms != 0))
        || ((7..=9).contains(&request.operation) != (request.send_id != 0))
    {
        return Err(NativeError::InvalidParameter);
    }
    unsafe {
        output.write(LanOutput {
            size: size_of::<LanOutput>() as u32,
            version: 1,
            handle: 0,
            output_length: 0,
            queued: 0,
            seconds_remaining: 0,
            discovering: 0,
            matching_peers: 0,
            send_id: 0,
            bytes_transferred: 0,
            send_status: 0,
            send_phase: 0,
            send_error: 0,
            reserved: 0,
        });
    }
    Ok(())
}

pub(crate) unsafe fn invoke_with(
    request: *const LanRequest,
    output: *mut LanOutput,
    dispatch: impl FnOnce(&LanRequest, &mut LanOutput) -> NativeResult,
) -> NativeResult {
    unsafe {
        prepare(request, output)?;
    }
    dispatch(unsafe { &*request }, unsafe { &mut *output })
}

fn dispatch(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
    #[cfg(any(
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    ))]
    return unsafe { backend::dispatch(request, output) };
    #[cfg(not(any(
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    )))]
    Err(NativeError::Unavailable)
}

pub(crate) fn revoke() {
    super::direct_ffi::revoke();
    #[cfg(any(
        target_os = "windows",
        target_os = "android",
        target_os = "ios",
        target_os = "macos"
    ))]
    backend::revoke();
}

#[cfg(any(
    target_os = "windows",
    target_os = "android",
    target_os = "ios",
    target_os = "macos"
))]
pub(crate) mod backend {
    use super::super::{runtime_capabilities, runtime_contract};
    use super::*;
    use crate::handle_table::HandleTable;
    use cipher_vault_secure_comm_lan::{
        LanEndpoint, LanError, LanOffer, MAX_BYTES, MAX_OFFER_BYTES,
    };
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    static ENDPOINTS: Mutex<HandleTable<LanEndpoint>> = Mutex::new(HandleTable::new(4));

    #[cfg(test)]
    pub(super) fn register_test_endpoint(endpoint: Arc<LanEndpoint>) -> u64 {
        ENDPOINTS.lock().unwrap().insert(endpoint).unwrap()
    }

    pub(super) unsafe fn dispatch(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
        // Poll and cleanup must remain possible after foreground TTL or revocation.
        if (7..=9).contains(&request.operation) {
            return send_control(request, output);
        }
        if request.operation == 6 {
            let mut table = ENDPOINTS.lock().map_err(|_| NativeError::Unavailable)?;
            if let Ok(endpoint) = table.get(request.handle) {
                endpoint.close();
            }
            return table.destroy(request.handle);
        }
        let input = unsafe { read(request.input, request.input_length, MAX_BYTES)? };
        let peer = unsafe { read(request.peer, request.peer_length, MAX_OFFER_BYTES)? };
        if request.operation == 2 {
            let endpoint = ENDPOINTS
                .lock()
                .map_err(|_| NativeError::Unavailable)?
                .get(request.handle)?;
            let expected = if peer.is_empty() {
                None
            } else {
                Some(LanOffer::decode(peer).map_err(map_error)?)
            };
            let status = endpoint.status(expected.as_ref()).map_err(map_error)?;
            output.queued = status.queued as u32;
            output.seconds_remaining = status.seconds_remaining as u32;
            output.discovering = u32::from(status.discovering);
            output.matching_peers = status.matching_peers as u32;
            return Ok(());
        }
        // Status polling has no network side effects and checks revocation.
        // Starting new I/O always requires freshly proved strict core gates.
        let lease = runtime_capabilities::authorize(runtime_contract::STRICT_CORE)?;
        if request.operation == 1 {
            return unsafe { start(request, output, input, lease) };
        }
        let endpoint = ENDPOINTS
            .lock()
            .map_err(|_| NativeError::Unavailable)?
            .get(request.handle)?;
        match request.operation {
            3 => endpoint.discover().map_err(map_error)?,
            4 => {
                let peer = LanOffer::decode(peer).map_err(map_error)?;
                output.send_id = endpoint
                    .start_send(
                        &peer,
                        input,
                        Duration::from_millis(request.idle_timeout_ms as u64),
                        Duration::from_millis(request.total_timeout_ms as u64),
                    )
                    .map_err(map_error)?;
            }
            5 => {
                // Preflight capacity before consuming a queue entry.
                if request.output.is_null() || request.output_capacity < MAX_BYTES {
                    return Err(NativeError::BufferTooSmall);
                }
                if let Some(bytes) = endpoint.take().map_err(map_error)? {
                    unsafe {
                        write(request, output, &bytes)?;
                    }
                }
            }
            _ => return Err(NativeError::InvalidParameter),
        }
        // TTL refresh belongs to the foreground operation gate; an in-flight
        // ciphertext transfer survives TTL expiry but never a hard revocation.
        if lease.is_revoked() {
            endpoint.close();
            // Return the owned send ID even on a concurrent revocation so the
            // caller can observe cancellation and release this bounded slot.
            if request.operation != 4 {
                return Err(NativeError::Unavailable);
            }
        }
        Ok(())
    }

    fn send_control(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
        if request.input_length != 0 || request.peer_length != 0 {
            return Err(NativeError::InvalidParameter);
        }
        let endpoint = ENDPOINTS
            .lock()
            .map_err(|_| NativeError::Unavailable)?
            .get(request.handle)?;
        match request.operation {
            7 => {
                let snapshot = endpoint.poll_send(request.send_id).map_err(map_error)?;
                output.send_id = snapshot.id;
                output.send_phase = snapshot.phase as u32;
                output.bytes_transferred = snapshot.bytes_transferred as u64;
                output.send_status = match snapshot.result {
                    None => 1,
                    Some(Ok(())) => 2,
                    Some(Err(LanError::Cancelled)) => 4,
                    Some(Err(_)) => 3,
                };
                if let Some(Err(error)) = snapshot.result {
                    output.send_error = send_error(error);
                }
            }
            8 => endpoint.cancel_send(request.send_id).map_err(map_error)?,
            9 => endpoint.release_send(request.send_id).map_err(map_error)?,
            _ => return Err(NativeError::InvalidParameter),
        }
        Ok(())
    }

    pub(crate) fn send_error(error: LanError) -> u32 {
        match error {
            LanError::InvalidInput => 1,
            LanError::Expired => 2,
            LanError::Unavailable => 3,
            LanError::Connection => 4,
            LanError::Rejected => 5,
            LanError::Timeout => 6,
            LanError::Closed => 7,
            LanError::Busy => 8,
            LanError::Cancelled => 9,
            LanError::ConnectTimeout => 10,
            LanError::IdleTimeout => 11,
        }
    }

    unsafe fn start(
        request: &LanRequest,
        output: &mut LanOutput,
        input: &[u8],
        lease: runtime_capabilities::RuntimeLease,
    ) -> NativeResult {
        if request.handle != 0
            || input.len() > 128
            || request.output.is_null()
            || request.output_capacity < MAX_OFFER_BYTES
        {
            return Err(NativeError::InvalidParameter);
        }
        let address = std::str::from_utf8(input)
            .map_err(|_| NativeError::InvalidParameter)?
            .parse()
            .map_err(|_| NativeError::InvalidParameter)?;
        let endpoint = Arc::new(
            LanEndpoint::start(
                address,
                Duration::from_secs(120),
                Arc::new(move || lease.is_revoked()),
            )
            .map_err(map_error)?,
        );
        lease.revalidate()?;
        let bytes = endpoint
            .offer()
            .map_err(map_error)?
            .encode()
            .map_err(map_error)?;
        let mut table = ENDPOINTS.lock().map_err(|_| NativeError::Unavailable)?;
        let handle = table.insert(endpoint)?;
        unsafe {
            write(request, output, &bytes)?;
        }
        output.handle = handle;
        Ok(())
    }

    pub(crate) unsafe fn read<'a>(
        pointer: *const u8,
        length: usize,
        maximum: usize,
    ) -> NativeResult<&'a [u8]> {
        if length > maximum {
            return Err(NativeError::InvalidLength);
        }
        if length == 0 {
            return Ok(&[]);
        }
        if pointer.is_null() {
            return Err(NativeError::NullPointer);
        }
        Ok(unsafe { std::slice::from_raw_parts(pointer, length) })
    }

    pub(crate) unsafe fn write(
        request: &LanRequest,
        output: &mut LanOutput,
        bytes: &[u8],
    ) -> NativeResult {
        if request.output.is_null() || request.output_capacity < bytes.len() {
            return Err(NativeError::BufferTooSmall);
        }
        unsafe {
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), request.output, bytes.len());
        }
        output.output_length = bytes.len();
        Ok(())
    }

    pub(crate) fn map_error(error: LanError) -> NativeError {
        match error {
            LanError::InvalidInput => NativeError::InvalidParameter,
            LanError::Expired => NativeError::CommunicationExpired,
            LanError::Busy => NativeError::Conflict,
            LanError::Rejected => NativeError::AuthenticationFailed,
            _ => NativeError::Unavailable,
        }
    }

    pub(super) fn revoke() {
        if let Ok(table) = ENDPOINTS.lock() {
            for endpoint in table.values() {
                endpoint.close();
            }
        }
    }
}
