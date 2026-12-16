//! One pending invitation/public-card pairing, stored with the identity's authenticated
//! records. Native handles and invitation secrets are never part of the record.
use super::*;

const RECORD_ID: [u8; 16] = *b"cvt.pair.setup01";
const MAGIC: &[u8; 8] = b"CVTSET01";
pub const PAIRING_SETUP_BYTES: usize = 88;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingPairingSetup {
    pub revision: u64,
    pub generation: [u8; 16],
    pub role: u8,
    pub public_card_recipient: bool,
    pub public_card_sender: bool,
    pub local_invitation: [u8; 16],
    pub peer_invitation: [u8; 16],
    pub admission: [u8; 16],
}

impl PendingPairingSetup {
    pub fn encode(&self) -> SecureResult<[u8; PAIRING_SETUP_BYTES]> {
        self.validate()?;
        let mut bytes = [0; PAIRING_SETUP_BYTES];
        bytes[..8].copy_from_slice(MAGIC);
        bytes[8..16].copy_from_slice(&self.revision.to_be_bytes());
        bytes[16..32].copy_from_slice(&self.generation);
        bytes[32] = self.role;
        bytes[33] = if self.public_card_sender {
            2
        } else {
            u8::from(self.public_card_recipient)
        };
        bytes[40..56].copy_from_slice(&self.local_invitation);
        bytes[56..72].copy_from_slice(&self.peer_invitation);
        bytes[72..88].copy_from_slice(&self.admission);
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.len() != PAIRING_SETUP_BYTES
            || &bytes[..8] != MAGIC
            || bytes[33] > 2
            || bytes[34..40] != [0; 6]
        {
            return Err(SecureCommunicationError::NonCanonical);
        }
        let setup = Self {
            revision: u64::from_be_bytes(bytes[8..16].try_into().unwrap()),
            generation: bytes[16..32].try_into().unwrap(),
            role: bytes[32],
            public_card_recipient: bytes[33] == 1,
            public_card_sender: bytes[33] == 2,
            local_invitation: bytes[40..56].try_into().unwrap(),
            peer_invitation: bytes[56..72].try_into().unwrap(),
            admission: bytes[72..88].try_into().unwrap(),
        };
        setup.validate()?;
        Ok(setup)
    }

    fn validate(&self) -> SecureResult {
        if self.revision == 0
            || self.revision > i64::MAX as u64
            || self.generation == [0; 16]
            || !matches!(self.role, 1 | 2)
            || (self.public_card_sender
                && (self.role != 1
                    || self.public_card_recipient
                    || self.peer_invitation == [0; 16]
                    || self.peer_invitation != self.generation))
            || (self.public_card_recipient
                && (self.role != 2
                    || (self.local_invitation != [0; 16]
                        && self.local_invitation != self.generation)))
            || (self.admission != [0; 16]
                && (self.local_invitation == [0; 16] || self.peer_invitation == [0; 16]))
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

impl<A: RollbackAnchorStore, B: FileDurabilityBarrier> DurableIdentityRegistry<A, B> {
    pub fn clear_pairing_setup(&mut self, expected: &PendingPairingSetup) -> SecureResult {
        expected.validate()?;
        match self.read_pairing_setup()? {
            None => Ok(()),
            Some(current) if current == *expected => self
                .store
                .delete(RecordDomain::Contact, &RECORD_ID)
                .map(|_| ()),
            Some(_) => Err(SecureCommunicationError::Conflict),
        }
    }

    pub fn read_pairing_setup(&mut self) -> SecureResult<Option<PendingPairingSetup>> {
        match self.store.get(RecordDomain::Contact, &RECORD_ID) {
            Ok(bytes) => PendingPairingSetup::decode(&bytes).map(Some),
            Err(SecureCommunicationError::NotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    #[cfg(feature = "openmls-provider")]
    pub fn save_pairing_setup(&mut self, setup: &PendingPairingSetup, slot: u64) -> SecureResult {
        let bytes = setup.encode()?;
        let previous = self.read_pairing_setup()?;
        if previous.as_ref() == Some(setup) {
            return Ok(());
        }
        if let Some(previous) = previous {
            if setup.revision != previous.revision + 1
                || setup.generation != previous.generation
                || setup.role != previous.role
                || setup.public_card_recipient != previous.public_card_recipient
                || setup.public_card_sender != previous.public_card_sender
                || !extends(previous.local_invitation, setup.local_invitation)
                || !extends(previous.peer_invitation, setup.peer_invitation)
                || !extends(previous.admission, setup.admission)
            {
                return Err(SecureCommunicationError::Conflict);
            }
        } else if setup.revision != 1 {
            return Err(SecureCommunicationError::Conflict);
        }
        for (id, local) in [
            (setup.local_invitation, true),
            (setup.peer_invitation, false),
        ] {
            if id == [0; 16] {
                continue;
            }
            let encoded = self.recover_invitation(&id, slot)?;
            if ((local && setup.public_card_recipient) || (!local && setup.public_card_sender))
                && !super::super::invitation::PairingInvitationV1::decode(&encoded)?
                    .is_public_card_entry()
            {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
            let facts = DurableInvitationFacts::inspect(&encoded, slot)?;
            if (facts.root_public_key() == self.root_public_key()) != local {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
        }
        if setup.admission != [0; 16] {
            let context = self.trusted_peer_context(&setup.admission, slot)?;
            if context.binding().invitation_id() != setup.peer_invitation {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
        }
        self.store
            .put_or_replace(RecordDomain::Contact, RECORD_ID, &bytes)
    }
}

#[cfg(feature = "openmls-provider")]
fn extends(previous: [u8; 16], next: [u8; 16]) -> bool {
    previous == [0; 16] || previous == next
}
