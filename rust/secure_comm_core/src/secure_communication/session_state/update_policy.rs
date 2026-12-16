//! Authenticated update scheduling, independent of transport and persistence.
use super::*;
use crate::secure_communication::control::{UpdateRequestReason, UpdateRequestV1};

impl<P: MlsSessionProvider> MlsTwoMemberOrchestrator<P> {
    /// A due or backwards clock blocks new plaintext before provider mutation.
    pub fn send_application_at(
        &mut self,
        plaintext: &[u8],
        slot: u64,
    ) -> SecureResult<MlsWireMessage> {
        if slot < self.state.snapshot().last_update_slot || self.state.update_due(slot) {
            return Err(SecureCommunicationError::Conflict);
        }
        self.send_application(plaintext)
    }

    pub fn prepare_update_request(&mut self) -> SecureResult<MlsWireMessage> {
        if self.state.phase() != MlsSessionPhase::Active || self.state.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let control = ControlMessageV1::UpdateRequest(UpdateRequestV1 {
            current_epoch: self.state.epoch(),
            transcript_hash: self.state.snapshot().transcript_hash(),
            request_nonce: nonce,
            reason: UpdateRequestReason::Scheduled,
        });
        let application = ApplicationMessageV1::new_control(
            self.state.conversation_generation(),
            control,
            RetentionPolicy::Ephemeral,
        )?;
        let plaintext = zeroize::Zeroizing::new(application.encode()?);
        let wire = self
            .provider
            .encrypt_application(&plaintext)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        if wire.as_bytes().is_empty() || wire.as_bytes().len() > MAX_MLS_WIRE_BYTES {
            return self.freeze_error(SecureCommunicationError::InvalidLength);
        }
        Ok(wire)
    }

    pub fn receive_update_request(&mut self, wire: &MlsWireMessage) -> SecureResult {
        if self.state.phase() != MlsSessionPhase::Active || !self.state.local_is_coordinator() {
            return Err(SecureCommunicationError::Conflict);
        }
        let plaintext = match self.provider.decrypt_application(wire) {
            Ok(value) => value,
            Err(error) if P::is_replay_error(&error) => {
                return Err(SecureCommunicationError::ReplayDetected);
            }
            Err(_) => return self.freeze_error(SecureCommunicationError::CryptoFailure),
        };
        let application = match ApplicationMessageV1::decode(&plaintext) {
            Ok(application) => application,
            Err(error) => return self.freeze_error(error),
        };
        let request = match application.decoded_control() {
            Ok(Some(ControlMessageV1::UpdateRequest(request))) => request,
            Ok(_) => return self.freeze_error(SecureCommunicationError::Conflict),
            Err(error) => return self.freeze_error(error),
        };
        if application.conversation_generation != self.state.conversation_generation()
            || request.current_epoch != self.state.epoch()
            || request.transcript_hash != self.state.snapshot().transcript_hash()
            || request.request_nonce == [0; 16]
        {
            return self.freeze_error(SecureCommunicationError::Conflict);
        }
        Ok(())
    }
}
