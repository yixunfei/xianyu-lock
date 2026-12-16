//! Local readiness uses real installation credentials and the platform-selected
//! SQLCipher probe store. It creates no invitation, trusted peer or MLS session.
use std::sync::Arc;

use super::DeviceIdentity;
use super::durable_checkpoint_store::{
    NativeDurableProviderCoordinator, recover_native_durable_provider,
};
use super::openmls_provider::{
    discard_local_key_package, publish_local_key_package, verify_local_key_package,
};
use crate::error::{NativeError, NativeResult};
use crate::protected_secret;
use crate::secure_memory::MemoryProtection;

pub(super) fn verify_provider(
    coordinator: NativeDurableProviderCoordinator,
    path: &std::path::Path,
    identities: &[Arc<DeviceIdentity>],
) -> NativeResult {
    let slot = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| NativeError::Unavailable)?
        .as_secs()
        / 60;
    let transaction = coordinator
        .begin_transaction()
        .map_err(|_| NativeError::Unavailable)?;
    transaction
        .discard_unbound_probe_key_packages()
        .map_err(|_| NativeError::StorageCorrupt)?;
    let mut packages = Vec::with_capacity(identities.len());
    for identity in identities {
        packages.push(
            publish_local_key_package(&transaction.openmls_provider(), Arc::clone(identity), slot)
                .map_err(super::ffi::map_error)?,
        );
    }
    let receipt = transaction
        .commit()
        .map_err(|_| NativeError::RecoveryRequired)?;
    drop(coordinator);
    let reopened = recover_native_durable_provider(path).map_err(|_| NativeError::Unavailable)?;
    if reopened.checkpoint().committed() != receipt {
        return Err(NativeError::StorageCorrupt);
    }
    let transaction = reopened
        .begin_transaction()
        .map_err(|_| NativeError::Unavailable)?;
    for (identity, (bytes, reference)) in identities.iter().zip(packages) {
        verify_local_key_package(
            &transaction.openmls_provider(),
            identity,
            slot,
            &bytes,
            &reference,
        )
        .map_err(super::ffi::map_error)?;
        discard_local_key_package(&transaction.openmls_provider(), &reference)
            .map_err(super::ffi::map_error)?;
    }
    transaction
        .commit()
        .map_err(|_| NativeError::RecoveryRequired)?;
    Ok(())
}

#[cfg(test)]
mod tests;

pub(super) fn verify_protected_io() -> NativeResult {
    let input = b"cvt native message readiness";
    let reservation = protected_secret::ReservedCredential::reserve(input.len())?;
    let (handle, protection) = reservation.commit(input)?;
    let verified = protection == MemoryProtection::Locked
        && protected_secret::with_credential_bytes(handle, |bytes| {
            if bytes == input {
                Ok(())
            } else {
                Err(NativeError::CryptoFailure)
            }
        })
        .is_ok();
    let destroyed = protected_secret::destroy(handle);
    if !verified
        || destroyed.is_err()
        || protected_secret::with_credential_bytes(handle, |_| Ok(())).is_ok()
    {
        return Err(NativeError::Unavailable);
    }
    Ok(())
}
