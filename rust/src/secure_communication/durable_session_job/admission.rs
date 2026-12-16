use super::*;
use crate::secure_communication::durable_checkpoint_store::NativeCheckpointStore;
use cipher_vault_secure_comm_durable::{
    CoordinatedDurableProviderTransaction, StoredSessionAdmission,
};

impl NativeDurableSessionContext {
    pub(crate) fn bind_admission(
        &mut self,
        trusted: &TrustedPeerContext,
        identity_generation: u64,
    ) -> Result<(), NativeDurableSessionJobError> {
        let binding = trusted.binding();
        self.admission = Some(StoredSessionAdmission {
            admission_id: binding.admission_id(),
            invitation_id: binding.invitation_id(),
            key_package_ref: binding.key_package_ref(),
            binding_digest: binding.binding_digest()?,
            local_certificate_hash: self.identity.certificate().canonical_hash()?,
            peer_certificate_hash: binding.certificate_hash()?,
            identity_generation,
        });
        Ok(())
    }

    pub(super) fn consume_admission(
        &self,
        transaction: &CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
    ) -> Result<(), NativeDurableSessionJobError> {
        if let Some(admission) = &self.admission {
            transaction.stage_session_admission(&self.conversation_generation, admission)?;
        }
        Ok(())
    }

    pub(crate) fn verify_admission(
        &self,
        transaction: &CoordinatedDurableProviderTransaction<'_, NativeCheckpointStore>,
    ) -> Result<(), NativeDurableSessionJobError> {
        if let Some(current) = &self.admission {
            let stored = transaction
                .provider()
                .load_session_admission(&self.conversation_generation)?
                .ok_or(NativeError::AuthenticationFailed)?;
            if !stored.matches_recovered(current) {
                return Err(NativeError::AuthenticationFailed.into());
            }
        }
        Ok(())
    }
}
