use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{NativeError, NativeResult};
use crate::secure_communication as comm;
use comm::durable_identity_ffi::{NativeDurableAdmissionLease, map_core_error};
use comm::durable_session_job::{NativeDurableSessionContext, inspect_recovered_session};
use comm::openmls_provider::SessionRole;

pub(super) struct SessionBinding {
    pub admission: NativeDurableAdmissionLease,
    pub generation: [u8; 16],
}

impl SessionBinding {
    pub fn verified<T>(
        &self,
        require_active: bool,
        action: impl FnOnce(Arc<comm::DeviceIdentity>, comm::TrustedPeerContext) -> NativeResult<T>,
    ) -> NativeResult<T> {
        let current_slot = current_slot()?;
        self.admission.with_verified_registry(
            current_slot,
            |registry, identity, trusted, identity_generation| {
                let entry = registry
                    .workflow_for_session(&self.generation)
                    .map_err(map_core_error)?
                    .ok_or(NativeError::AuthenticationFailed)?;
                if entry.admission_id != trusted.binding().admission_id()
                    || entry.aborted
                    || !entry.completed
                {
                    return Err(NativeError::RecoveryRequired);
                }
                let role = match entry.role {
                    1 => SessionRole::Initiator,
                    2 => SessionRole::Recipient,
                    _ => return Err(NativeError::AuthenticationFailed),
                };
                let coordinator = comm::durable_checkpoint_store::recover_native_durable_provider(
                    Path::new(&entry.database_path),
                )
                .map_err(|_| NativeError::RecoveryRequired)?;
                let transaction = coordinator
                    .begin_transaction()
                    .map_err(|_| NativeError::RecoveryRequired)?;
                let result = transaction
                    .provider()
                    .load_command_result(&self.generation, &entry.command_id)
                    .map_err(|_| NativeError::RecoveryRequired)?;
                transaction
                    .abort()
                    .map_err(|_| NativeError::RecoveryRequired)?;
                if result.is_none_or(|value| value.request_digest != entry.request_digest) {
                    return Err(NativeError::RecoveryRequired);
                }
                let mut context = NativeDurableSessionContext::from_trusted_peer(
                    identity.clone(),
                    &trusted,
                    self.generation,
                    role,
                )
                .map_err(map_core_error)?;
                context
                    .bind_admission(&trusted, identity_generation)
                    .map_err(|_| NativeError::AuthenticationFailed)?;
                let recovered = inspect_recovered_session(&coordinator, &context, current_slot)
                    .map_err(|_| NativeError::RecoveryRequired)?;
                let phase = recovered.phase();
                let established = matches!(
                    phase,
                    comm::MlsSessionPhase::Active
                        | comm::MlsSessionPhase::CommitPending
                        | comm::MlsSessionPhase::CommitAwaitingAck
                );
                if !established || (require_active && phase != comm::MlsSessionPhase::Active) {
                    return Err(NativeError::Conflict);
                }
                action(identity, trusted)
            },
        )
    }
}

pub(super) fn current_slot() -> NativeResult<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_secs() / 60)
        .map_err(|_| NativeError::Unavailable)
}
