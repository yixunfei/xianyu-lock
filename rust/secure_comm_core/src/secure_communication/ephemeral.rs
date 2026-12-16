//! Memory-only pairing authority. No durable handle, snapshot or recovery API.
//!
//! Safety codes bind both signed invitations in order. The peer root becomes
//! trusted only after the independently communicated peer code is checked here.
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

use super::crypto::{constant_time_equal, sha256};
use super::openmls_provider::{
    OpenMlsSession, SessionRole, StrictOpenMlsProvider, publish_local_key_package,
    validate_pairing_invitation,
};
use super::{
    DeviceIdentity, PairingInvitationV1, RootTrustAnchor, SecureCommunicationError as Error,
    SecureResult, provision_first_device,
};

/// Wire operations are deliberately separate from the durable session ABI.
pub const INVITATION: u32 = 1;
pub const INSPECT_PEER: u32 = 2;
pub const CONFIRM_PEER: u32 = 3;
pub const WELCOME: u32 = 4;
pub const JOIN: u32 = 5;
pub const ACK_WRITTEN: u32 = 6;
pub const ACCEPT_ACK: u32 = 7;
pub const SEND: u32 = 8;
pub const RECEIVE: u32 = 9;
pub const UPDATE: u32 = 10;
pub const COMMIT_WRITTEN: u32 = 11;
pub const ACCEPT_COMMIT: u32 = 12;
pub const COMMIT_ACK_WRITTEN: u32 = 13;
pub const ACCEPT_COMMIT_ACK: u32 = 14;
pub const STATUS: u32 = 15;
pub const REQUEST_SEND: u32 = 17;
pub const REQUEST_RECEIVE: u32 = 18;

pub struct EphemeralEndpoint {
    identity: Arc<DeviceIdentity>,
    provider: Option<StrictOpenMlsProvider>,
    invitation: PairingInvitationV1,
    peer: Option<PairingInvitationV1>,
    session: Option<OpenMlsSession>,
    role: Option<SessionRole>,
    created: Instant,
    expires_slot: u64,
    highest_slot: u64,
    pending_write: Option<(u32, [u8; 32])>,
}

impl EphemeralEndpoint {
    pub fn create(slot: u64) -> SecureResult<Self> {
        let expires_slot = slot.checked_add(60).ok_or(Error::InvalidParameter)?;
        let (_, _, identity) = provision_first_device(slot, expires_slot)?;
        let identity = Arc::new(identity);
        let provider = StrictOpenMlsProvider::new();
        let (package, reference) = publish_local_key_package(&provider, identity.clone(), slot)?;
        let invitation =
            PairingInvitationV1::create(&identity, reference, &package, slot, slot + 3, 0, &[])?;
        Ok(Self {
            identity,
            provider: Some(provider),
            invitation,
            peer: None,
            session: None,
            role: None,
            created: Instant::now(),
            expires_slot,
            highest_slot: slot,
            pending_write: None,
        })
    }

    /// Caller destroys the endpoint on any error. No retry can revive a failed
    /// confirmation or a partially executed provider operation.
    pub fn execute(
        &mut self,
        operation: u32,
        slot: u64,
        input: &[u8],
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        if slot < self.highest_slot {
            return Err(Error::RollbackDetected);
        }
        self.highest_slot = slot;
        if slot >= self.expires_slot
            || self.created.elapsed() >= Duration::from_secs(3600)
            || (self.session.is_none() && self.created.elapsed() >= Duration::from_secs(120))
        {
            return Err(Error::Expired);
        }
        if !matches!(
            operation,
            INSPECT_PEER
                | CONFIRM_PEER
                | JOIN
                | ACCEPT_ACK
                | SEND
                | RECEIVE
                | ACCEPT_COMMIT
                | ACCEPT_COMMIT_ACK
                | REQUEST_RECEIVE
        ) && !input.is_empty()
        {
            return Err(Error::InvalidParameter);
        }
        let output = match operation {
            INVITATION if self.peer.is_none() => self.invitation.encode()?,
            INSPECT_PEER => self.inspect(input, slot)?,
            CONFIRM_PEER => self.confirm(input, slot)?,
            WELCOME => self.welcome()?,
            JOIN => {
                self.session()?.join_bootstrap(input)?;
                let (wire, digest, _) = self.session()?.prepare_bootstrap_ack()?;
                self.stage_write(ACK_WRITTEN, digest)?;
                wire
            }
            ACK_WRITTEN | COMMIT_WRITTEN | COMMIT_ACK_WRITTEN => {
                self.written(operation, slot)?;
                vec![]
            }
            ACCEPT_ACK => {
                self.session()?.receive_bootstrap_ack(input)?;
                vec![]
            }
            SEND => self.session()?.send_at(input, slot)?,
            RECEIVE => return self.session()?.receive(input),
            UPDATE => {
                let (wire, digest, _) = self.session()?.prepare_commit()?;
                self.stage_write(COMMIT_WRITTEN, digest)?;
                wire
            }
            REQUEST_SEND => self.session()?.prepare_update_request()?,
            REQUEST_RECEIVE => {
                self.session()?.receive_update_request(input)?;
                vec![]
            }
            ACCEPT_COMMIT => {
                if self.session()?.receive_commit(input)? != 1 {
                    return Err(Error::ReplayDetected);
                }
                let (wire, digest, _) = self.session()?.prepare_commit_ack()?;
                self.stage_write(COMMIT_ACK_WRITTEN, digest)?;
                wire
            }
            ACCEPT_COMMIT_ACK => {
                self.session()?.acknowledge_commit(input)?;
                vec![]
            }
            STATUS => self.status(slot),
            _ => return Err(Error::Conflict),
        };
        Ok(Zeroizing::new(output))
    }

    fn inspect(&mut self, input: &[u8], slot: u64) -> SecureResult<Vec<u8>> {
        if self.peer.is_some() || self.session.is_some() {
            return Err(Error::AlreadyConsumed);
        }
        let peer = PairingInvitationV1::decode(input)?;
        let certificate = peer.verify_at(slot)?;
        if certificate.root_public_key == self.identity.root_public_key()
            || peer.is_public_card_entry()
        {
            return Err(Error::AuthenticationFailed);
        }
        // This structural preview grants no trust and creates no MLS session.
        let code = pairing_code(&self.invitation, &peer)?;
        self.peer = Some(peer);
        Ok(code.to_vec())
    }

    fn confirm(&mut self, input: &[u8], slot: u64) -> SecureResult<Vec<u8>> {
        if self.session.is_some() {
            return Err(Error::AlreadyConsumed);
        }
        let peer = self.peer.as_ref().ok_or(Error::Conflict)?;
        if !constant_time_equal(input, &pairing_code(peer, &self.invitation)?) {
            return Err(Error::AuthenticationFailed);
        }
        self.invitation.verify_at(slot)?;
        let certificate = peer.verify_at(slot)?;
        let root = certificate.root_public_key;
        let admitted = validate_pairing_invitation(
            peer,
            slot,
            &RootTrustAnchor::from_trusted_public_key(root)?,
            None,
        )?;
        let local_digest = sha256(&self.invitation.encode()?);
        let peer_digest = sha256(&peer.encode()?);
        let initiator = local_digest < peer_digest;
        let role = if initiator {
            SessionRole::Initiator
        } else {
            SessionRole::Recipient
        };
        let mut transcript = b"cvt/software-ephemeral/generation/v1".to_vec();
        for digest in if initiator {
            [local_digest, peer_digest]
        } else {
            [peer_digest, local_digest]
        } {
            transcript.extend_from_slice(&digest);
        }
        let generation = sha256(&transcript)[..16]
            .try_into()
            .map_err(|_| Error::InvalidLength)?;
        let mut session = OpenMlsSession::create_with_provider_and_generation(
            self.provider.take().ok_or(Error::AlreadyConsumed)?,
            self.identity.clone(),
            &admitted.certificate_bytes,
            admitted.leaf_signature_public_key,
            root,
            None,
            generation,
            slot,
            1,
            role,
        )?;
        if !initiator {
            session.adopt_local_key_package(
                self.invitation.key_package(),
                &self.invitation.key_package_ref(),
            )?;
        }
        self.role = Some(role);
        self.session = Some(session);
        Ok(vec![if initiator { 1 } else { 2 }])
    }

    fn welcome(&mut self) -> SecureResult<Vec<u8>> {
        let peer = self.peer.as_ref().ok_or(Error::Conflict)?;
        let package = peer.key_package().to_vec();
        let id = peer.invitation_id();
        let reference = peer.key_package_ref();
        Ok(self
            .session()?
            .prepare_bootstrap(&package, id, reference)?
            .0)
    }

    fn stage_write(&mut self, operation: u32, digest: [u8; 32]) -> SecureResult {
        if self.pending_write.is_some() {
            return Err(Error::Conflict);
        }
        self.pending_write = Some((operation, digest));
        Ok(())
    }

    /// Ephemeral policy: transport flush admits this exact in-memory output.
    /// Reuse the provider's digest barrier without claiming durable enqueue or
    /// peer delivery. A failed write destroys the whole endpoint, never retries.
    fn written(&mut self, operation: u32, slot: u64) -> SecureResult {
        let (expected, digest) = self.pending_write.take().ok_or(Error::Conflict)?;
        if expected != operation {
            return Err(Error::Conflict);
        }
        match operation {
            ACK_WRITTEN => self.session()?.confirm_bootstrap_ack_enqueued(digest, slot),
            COMMIT_WRITTEN => self.session()?.confirm_commit_enqueued(digest, slot),
            COMMIT_ACK_WRITTEN => self.session()?.confirm_commit_ack_enqueued(digest, slot),
            _ => Err(Error::InvalidParameter),
        }
    }

    fn session(&mut self) -> SecureResult<&mut OpenMlsSession> {
        self.session.as_mut().ok_or(Error::Conflict)
    }

    fn status(&self, slot: u64) -> Vec<u8> {
        let mut output = vec![0; 11];
        if let Some(session) = &self.session {
            output[0] = session.phase() as u8;
            output[1] = u8::from(session.state().local_is_coordinator());
            output[2..10].copy_from_slice(&session.epoch().to_le_bytes());
            output[10] = u8::from(session.update_due(slot));
        }
        output
    }
}

fn pairing_code(local: &PairingInvitationV1, peer: &PairingInvitationV1) -> SecureResult<[u8; 16]> {
    let mut transcript = b"cvt/software-ephemeral/pairing-code/v1".to_vec();
    transcript.extend_from_slice(&sha256(&local.encode()?));
    transcript.extend_from_slice(&sha256(&peer.encode()?));
    sha256(&transcript)[..16]
        .try_into()
        .map_err(|_| Error::InvalidLength)
}

#[cfg(test)]
#[path = "ephemeral_tests.rs"]
mod tests;
