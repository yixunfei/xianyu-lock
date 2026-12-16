//! Authenticates a narrowly scoped exception to one-session provider paths.

use super::*;
use crate::secure_communication::PublicCardSessionCardState;
use crate::secure_communication::durable_checkpoint_store::recover_native_durable_provider;

pub(super) fn authenticate(
    registry: &mut NativeDurableIdentityRegistry,
    operation: &JobOperation,
) -> NativeResult<Option<PublicCardSessionCardState>> {
    if !operation.database_path.is_file() {
        return Ok(None);
    }
    let coordinator = recover_native_durable_provider(&operation.database_path)
        .map_err(|_| NativeError::RecoveryRequired)?;
    let Some(publication) = coordinator
        .read_public_card(registry.device())
        .map_err(|_| NativeError::AuthenticationFailed)?
    else {
        return Ok(None);
    };
    if operation.role.is_initiator() {
        return Err(NativeError::Conflict);
    }
    let certificate = registry
        .device()
        .certificate()
        .canonical_hash()
        .map_err(map_core_error)?;
    let transaction = coordinator
        .begin_transaction()
        .map_err(|_| NativeError::RecoveryRequired)?;
    let verify = |generation: &[u8; 16]| -> NativeResult {
        publication
            .state
            .status(*generation)
            .map_err(map_core_error)?;
        let stored = transaction
            .provider()
            .load_local_key_package(generation)
            .map_err(|_| NativeError::RecoveryRequired)?
            .ok_or(NativeError::Conflict)?;
        if stored.certificate_hash != certificate {
            return Err(NativeError::Conflict);
        }
        Ok(())
    };
    verify(&operation.conversation_generation)?;
    let database_scope = crate::secure_communication::durable_checkpoint_store::database_scope;
    let scope = database_scope(&operation.database_path).map_err(|_| NativeError::Conflict)?;
    let mut index = 0;
    let identity_generation = registry.generation();
    while let Some(entry) = registry
        .workflow_at(index, identity_generation)
        .map_err(map_core_error)?
    {
        if database_scope(std::path::Path::new(&entry.database_path))
            .map_err(|_| NativeError::Conflict)?
            == scope
        {
            if operation.database_path.to_str() != Some(entry.database_path.as_str()) {
                return Err(NativeError::Conflict);
            }
            verify(&entry.conversation_generation)?;
        }
        index += 1;
    }
    transaction
        .abort()
        .map_err(|_| NativeError::RecoveryRequired)?;
    Ok(Some(publication.state))
}
