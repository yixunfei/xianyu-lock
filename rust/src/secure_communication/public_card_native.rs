use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use cipher_vault_secure_comm_core::secure_communication::online_contact_card::{
    OnlineCardService, OnlineContactCard,
};
use cipher_vault_secure_comm_durable::{
    DurableProviderError,
    public_cards::{PublicCardPublication, PublicCardPublishOptions},
};
use serde_json::json;
use std::path::{Component, PathBuf};

use super::durable_checkpoint_store::{
    initialize_native_durable_provider, recover_native_durable_provider,
};
use super::public_card_ffi::PublicCardRequest;
use super::{PublicCardBurnReason, PublicCardReservation};
use crate::error::{NativeError, NativeResult};

pub(super) struct Output {
    pub bytes: Vec<u8>,
    pub generation: u64,
    pub reservation: u32,
}

pub(super) fn execute(request: &PublicCardRequest) -> NativeResult<Output> {
    if matches!(request.operation, 1 | 3 | 5) {
        super::clock_guard::validate_slot(request.current_slot)?;
    }
    let bytes = unsafe { std::slice::from_raw_parts(request.path, request.path_len) };
    let path = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    if path.contains('\0') {
        return Err(NativeError::InvalidParameter);
    }
    let path = PathBuf::from(path);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::ParentDir | Component::CurDir))
    {
        return Err(NativeError::InvalidParameter);
    }
    let identity = super::durable_identity_ffi::acquire_durable_identity(request.identity)?;
    identity.with_verified_registry(|registry, identity| {
        if matches!(request.operation, 1 | 3 | 5) {
            registry
                .observe_time_slot(request.current_slot)
                .map_err(super::durable_identity_ffi::map_core_error)?;
        }
        verify_workflow_path(registry, &path)?;
        if request.operation != 2 {
            registry
                .verify_workflow_database_idle(path.to_str().ok_or(NativeError::InvalidParameter)?)
                .map_err(super::durable_identity_ffi::map_core_error)?;
        }
        let coordinator = if request.operation == 1 && !path.exists() {
            initialize_native_durable_provider(&path)
        } else {
            recover_native_durable_provider(&path)
        }
        .map_err(|_| NativeError::RecoveryRequired)?;
        // Bind this provider's current card to the held identity before any
        // reservation, erasure or rotation can mutate its one-time ledger.
        if request.operation != 1 {
            coordinator.read_public_card(&identity).map_err(map_error)?;
        }
        let mut reservation = 0;
        let publication = match request.operation {
            1 | 5 => {
                let mut id = [0; 16];
                getrandom::getrandom(&mut id).map_err(|_| NativeError::CryptoFailure)?;
                Some(
                    coordinator
                        .publish_public_card_with_service(
                            std::sync::Arc::clone(&identity),
                            PublicCardPublishOptions {
                                card_id: id,
                                current_slot: request.current_slot,
                                expires_slot: request.expires_slot,
                                entry_count: request.entry_count as usize,
                                rotate: request.operation == 5,
                                service: Some(read_service(request)?),
                            },
                        )
                        .map_err(map_error)?,
                )
            }
            2 => coordinator.read_public_card(&identity).map_err(map_error)?,
            3 => {
                let (result, _) = coordinator
                    .reserve_public_card_entry(
                        request.card_id,
                        request.entry_id,
                        request.current_slot,
                    )
                    .map_err(map_error)?;
                reservation = match result {
                    PublicCardReservation::Reserved => 1,
                    PublicCardReservation::AlreadyBurned => 2,
                    PublicCardReservation::CapacityExhausted => 3,
                };
                coordinator
                    .read_public_card(&identity)
                    .map_err(|_| NativeError::RecoveryRequired)?
            }
            4 => {
                coordinator
                    .reject_public_card_entry(
                        request.card_id,
                        request.entry_id,
                        PublicCardBurnReason::try_from(request.reason as u8)
                            .map_err(super::ffi::map_error)?,
                    )
                    .map_err(map_error)?;
                coordinator
                    .read_public_card(&identity)
                    .map_err(|_| NativeError::RecoveryRequired)?
            }
            _ => return Err(NativeError::InvalidParameter),
        };
        let online = coordinator.read_online_card(&identity).map_err(map_error)?;
        encode(publication, online, reservation)
    })
}

fn verify_workflow_path(
    registry: &mut super::durable_identity_store::NativeDurableIdentityRegistry,
    path: &std::path::Path,
) -> NativeResult {
    let database_scope = super::durable_checkpoint_store::database_scope;
    let scope = database_scope(path).map_err(|_| NativeError::Conflict)?;
    let generation = registry.generation();
    let mut index = 0;
    while let Some(entry) = registry
        .workflow_at(index, generation)
        .map_err(super::durable_identity_ffi::map_core_error)?
    {
        if database_scope(std::path::Path::new(&entry.database_path))
            .map_err(|_| NativeError::Conflict)?
            == scope
            && path.to_str() != Some(entry.database_path.as_str())
        {
            return Err(NativeError::Conflict);
        }
        index += 1;
    }
    Ok(())
}

fn encode(
    publication: Option<PublicCardPublication>,
    online: Option<(OnlineContactCard, zeroize::Zeroizing<Vec<u8>>)>,
    reservation: u32,
) -> NativeResult<Output> {
    let Some(publication) = publication else {
        return Ok(Output {
            bytes: b"{\"version\":1,\"present\":false}".to_vec(),
            generation: 0,
            reservation,
        });
    };
    let (online, receiver_token) = online.ok_or(NativeError::InvalidParameter)?;
    let card = publication.card;
    let state = publication.state;
    let mut entries = Vec::with_capacity(card.entries.len());
    for entry in &card.entries {
        let id = entry
            .entry_id(card.card_id)
            .map_err(super::ffi::map_error)?;
        let material = entry
            .bootstrap_material(card.card_id)
            .map_err(super::ffi::map_error)?;
        let status = state.status(id).map_err(super::ffi::map_error)?;
        entries.push(json!({ "id": URL_SAFE_NO_PAD.encode(id), "route": URL_SAFE_NO_PAD.encode(material.route_tag),
            "reference": URL_SAFE_NO_PAD.encode(entry.key_package_ref), "reason": status.reason.map_or(0, |reason| reason as u8) }));
    }
    let bytes = serde_json::to_vec(&json!({ "version":1, "present":true,
        "card": URL_SAFE_NO_PAD.encode(online.encode().map_err(super::ffi::map_error)?),
        "service": {"endpoint": online.service.endpoint, "certificate": String::from_utf8(online.service.certificate_pem).map_err(|_| NativeError::InvalidParameter)?},
        "receiverToken": URL_SAFE_NO_PAD.encode(receiver_token.as_slice()),
        "id": URL_SAFE_NO_PAD.encode(card.card_id), "created":card.created_slot, "expires":card.expires_slot,
        "generation":state.card_generation(), "entries":entries })).map_err(|_| NativeError::RecoveryRequired)?;
    Ok(Output {
        bytes,
        generation: publication.receipt.generation(),
        reservation,
    })
}

fn map_error(error: DurableProviderError) -> NativeError {
    match error {
        DurableProviderError::Conflict => NativeError::Conflict,
        DurableProviderError::InvalidInput => NativeError::InvalidParameter,
        DurableProviderError::LimitExceeded => NativeError::InvalidLength,
        DurableProviderError::CheckpointStoreUnavailable => NativeError::Unavailable,
        _ => NativeError::RecoveryRequired,
    }
}

fn read_service(request: &PublicCardRequest) -> NativeResult<OnlineCardService> {
    let bytes = unsafe { std::slice::from_raw_parts(request.service, request.service_len) };
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Descriptor {
        endpoint: String,
        certificate: String,
    }
    let value: Descriptor =
        serde_json::from_slice(bytes).map_err(|_| NativeError::InvalidParameter)?;
    let service = OnlineCardService {
        endpoint: value.endpoint,
        certificate_pem: value.certificate.into_bytes(),
    };
    service.validate().map_err(super::ffi::map_error)?;
    Ok(service)
}
