use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cipher_vault_secure_comm_lan::direct::{DirectAddressSources, DirectEndpoint};
use cipher_vault_secure_comm_lan::{LanError, MAX_BYTES, MAX_OFFER_BYTES};
use serde::Deserialize;

use super::*;
use crate::error::NativeError;
use crate::handle_table::HandleTable;
use crate::secure_communication::lan_ffi::backend::{map_error, read, send_error, write};
use crate::secure_communication::{durable_pairing_ffi, runtime_capabilities, runtime_contract};

#[path = "offer.rs"]
mod offer;
#[path = "rendezvous_binding.rs"]
mod rendezvous_binding;
#[path = "session.rs"]
mod session;
#[path = "start_job.rs"]
mod start_job;
use offer::SignedOffer;
use session::SessionBinding;

struct BoundEndpoint {
    transport: DirectEndpoint,
    binding: SessionBinding,
    runtime: runtime_capabilities::RuntimeLease,
}

static ENDPOINTS: Mutex<HandleTable<BoundEndpoint>> = Mutex::new(HandleTable::new(4));

pub(super) fn revoke() {
    if let Ok(table) = ENDPOINTS.lock() {
        for endpoint in table.values() {
            endpoint.transport.close();
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Start {
    generation: [u8; 16],
    listen: SocketAddr,
    advertised: Option<SocketAddr>,
    stun_servers: Vec<SocketAddr>,
    #[serde(default)]
    gateway: Option<std::net::Ipv4Addr>,
}

pub(super) unsafe fn dispatch(request: &LanRequest, output: &mut LanOutput) -> NativeResult {
    if request.operation == 1 {
        return Err(NativeError::InvalidParameter);
    }
    if matches!(request.operation, 11 | 12) {
        if request.input_length != 0 || request.peer_length != 0 {
            return Err(NativeError::InvalidParameter);
        }
        return if request.operation == 12 {
            start_job::release(request.handle)
        } else {
            unsafe { start_job::poll(request, output) }
        };
    }
    if request.operation == 6 {
        let mut table = ENDPOINTS.lock().map_err(|_| NativeError::Unavailable)?;
        if let Ok(endpoint) = table.get(request.handle) {
            endpoint.transport.close();
        }
        return table.destroy(request.handle);
    }
    if (7..=9).contains(&request.operation) {
        return send_control(request, output);
    }
    let runtime = runtime_capabilities::authorize(runtime_contract::STRICT_CORE)?;
    let input = unsafe { read(request.input, request.input_length, MAX_BYTES)? };
    let peer = unsafe { read(request.peer, request.peer_length, MAX_OFFER_BYTES)? };
    if request.operation == 13 {
        if request.handle == 0 || input.len() > 1024 || !peer.is_empty() {
            return Err(NativeError::InvalidParameter);
        }
        let spec: Start =
            serde_json::from_slice(input).map_err(|_| NativeError::InvalidParameter)?;
        if spec.generation == [0; 16] {
            return Err(NativeError::InvalidParameter);
        }
        output.handle = start_job::begin(request.handle, spec, runtime)?;
        return Ok(());
    }
    let endpoint = ENDPOINTS
        .lock()
        .map_err(|_| NativeError::Unavailable)?
        .get(request.handle)?;
    if endpoint.runtime.is_revoked() {
        endpoint.transport.close();
        return Err(NativeError::Unavailable);
    }
    let verified = endpoint.binding.verified(false, |identity, trusted| {
        runtime.revalidate()?;
        match request.operation {
            2 | 10 => {
                if !input.is_empty() || !peer.is_empty() {
                    return Err(NativeError::InvalidParameter);
                }
                let (queued, remaining) = endpoint.transport.status().map_err(map_error)?;
                output.queued = queued as u32;
                output.seconds_remaining = remaining.as_secs() as u32;
                if request.operation == 10 {
                    if request.output.is_null() || request.output_capacity < 32 {
                        return Err(NativeError::BufferTooSmall);
                    }
                    let digest = rendezvous_binding::derive(
                        &endpoint.binding.generation,
                        &identity.mls_leaf_public_key(),
                        &trusted.binding().leaf_signature_public_key(),
                    )?;
                    unsafe { write(request, output, &digest)? };
                }
            }
            3 | 4 => {
                let offer =
                    SignedOffer::verify(peer, &endpoint.binding.generation, &identity, &trusted)?;
                endpoint.transport.status().map_err(map_error)?;
                if request.operation == 3 {
                    if !input.is_empty() {
                        return Err(NativeError::InvalidParameter);
                    }
                    endpoint
                        .transport
                        .configure_peer(&offer)
                        .map_err(map_error)?;
                } else {
                    output.send_id = if input.is_empty() {
                        endpoint.transport.start_probe(&offer).map_err(map_error)?
                    } else {
                        endpoint
                            .transport
                            .start_send(
                                &offer,
                                input,
                                Duration::from_millis(request.idle_timeout_ms as u64),
                                Duration::from_millis(request.total_timeout_ms as u64),
                            )
                            .map_err(map_error)?
                    };
                }
            }
            5 => {
                if !input.is_empty() || !peer.is_empty() {
                    return Err(NativeError::InvalidParameter);
                }
                if request.output.is_null() || request.output_capacity < MAX_BYTES {
                    return Err(NativeError::BufferTooSmall);
                }
                if let Some(bytes) = endpoint.transport.take().map_err(map_error)? {
                    unsafe {
                        write(request, output, &bytes)?;
                    }
                }
            }
            _ => return Err(NativeError::InvalidParameter),
        }
        Ok(())
    });
    if verified.is_err() || runtime.is_revoked() {
        endpoint.transport.close();
    }
    verified?;
    if runtime.is_revoked() && request.operation != 4 {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}

fn open_endpoint(
    admission: u64,
    spec: Start,
    runtime: runtime_capabilities::RuntimeLease,
    cancelled: impl Fn() -> bool + Send + Sync + 'static,
) -> NativeResult<(BoundEndpoint, Vec<u8>)> {
    runtime.revalidate()?;
    if cancelled() {
        return Err(NativeError::Unavailable);
    }
    let sources = DirectAddressSources {
        configured: spec.advertised,
        stun_servers: spec.stun_servers,
        gateway: spec.gateway,
    };
    let binding = SessionBinding {
        admission: durable_pairing_ffi::acquire_admission_lease(
            admission,
            session::current_slot()?,
        )?,
        generation: spec.generation,
    };
    binding.verified(true, |_, _| Ok(()))?;
    let transport = DirectEndpoint::start(
        spec.listen,
        sources,
        Duration::from_secs(120),
        Arc::new(move || cancelled() || runtime.is_revoked()),
    )
    .map_err(map_error)?;
    let bytes = binding.verified(true, |identity, peer| {
        SignedOffer::sign(
            transport.offer().map_err(map_error)?.clone(),
            spec.generation,
            &identity,
            &peer,
        )
    })?;
    runtime.revalidate()?;
    if bytes.len() > MAX_OFFER_BYTES {
        return Err(NativeError::InvalidLength);
    }
    Ok((
        BoundEndpoint {
            transport,
            binding,
            runtime,
        },
        bytes,
    ))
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
            let snapshot = endpoint
                .transport
                .poll_send(request.send_id)
                .map_err(map_error)?;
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
        8 => endpoint
            .transport
            .cancel_send(request.send_id)
            .map_err(map_error)?,
        9 => endpoint
            .transport
            .release_send(request.send_id)
            .map_err(map_error)?,
        _ => return Err(NativeError::InvalidParameter),
    }
    Ok(())
}
