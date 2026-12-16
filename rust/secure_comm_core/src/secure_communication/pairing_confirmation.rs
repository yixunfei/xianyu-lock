#[cfg(feature = "openmls-provider")]
use super::crypto::constant_time_equal;
#[cfg(feature = "openmls-provider")]
use super::{DurableInvitationFacts, SecureCommunicationError, SecureResult};

/// Values explicitly confirmed through the trusted pairing ceremony. Merely
/// inspecting an invitation is not evidence that the peer root was verified.
#[derive(Clone)]
pub struct PairingConfirmation {
    pub identity_generation: u64,
    pub peer_root_public_key: [u8; 32],
    pub invitation_digest: [u8; 32],
}

#[cfg(feature = "openmls-provider")]
impl PairingConfirmation {
    pub(crate) fn verify(&self, generation: u64, facts: &DurableInvitationFacts) -> SecureResult {
        if self.identity_generation != generation {
            return Err(SecureCommunicationError::Conflict);
        }
        if !constant_time_equal(&self.peer_root_public_key, &facts.root_public_key())
            || !constant_time_equal(&self.invitation_digest, &facts.invitation_digest())
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }
}
