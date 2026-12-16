//! Canonical pairing state stored beside the durable local identity.
//!
//! The whole registry is one encrypted record. Invitation admission and the
//! resulting peer credential therefore reach the external rollback anchor in
//! one publication, or neither value changes.

use std::collections::{BTreeMap, BTreeSet};

use zeroize::{Zeroize, Zeroizing};

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{constant_time_equal, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::identity::{DeviceCertificateV1, RootTrustAnchor};
use super::invitation::PairingInvitationV1;
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_DEVICE_CERTIFICATE_BYTES, MAX_INVITATION_BYTES, OBJECT_ID_BYTES,
    PUBLIC_KEY_BYTES,
};

pub const DURABLE_PAIRING_REGISTRY_RECORD_ID: [u8; OBJECT_ID_BYTES] = *b"cvt.pairing/v001";
pub const MAX_DURABLE_INVITATIONS: usize = 16;
pub const MAX_DURABLE_PEERS: usize = 8;

const PAIRING_MAGIC: [u8; 8] = *b"CVTPRG01";
const PAIRING_VERSION: u16 = 1;
const MAX_PAIRING_REGISTRY_BYTES: usize = 768 * 1024;
const MAX_PEER_BINDING_BYTES: usize = 2048;
const ADMISSION_ID_DOMAIN: &[u8] = b"cvt.secure-comm/peer-admission-id/v1";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum DurableInvitationDirection {
    Local = 1,
    Peer = 2,
}

impl TryFrom<u8> for DurableInvitationDirection {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Local),
            2 => Ok(Self::Peer),
            _ => Err(SecureCommunicationError::NonCanonical),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum PairingTrustMethod {
    QrFullMatch = 1,
    SafetyCodeConfirmed = 2,
}

impl TryFrom<u8> for PairingTrustMethod {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::QrFullMatch),
            2 => Ok(Self::SafetyCodeConfirmed),
            _ => Err(SecureCommunicationError::NonCanonical),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DurableInvitationFacts {
    invitation_digest: [u8; 32],
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    key_package_hash: [u8; 32],
    root_public_key: [u8; PUBLIC_KEY_BYTES],
    certificate_hash: [u8; 32],
    predecessor_hash: [u8; 32],
    leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    certificate_serial: u64,
    suite_id: u16,
}

impl DurableInvitationFacts {
    pub fn inspect(encoded: &[u8], current_slot: u64) -> SecureResult<Self> {
        let invitation = PairingInvitationV1::decode(encoded)?;
        let certificate = invitation.verify_at(current_slot)?;
        Self::from_verified_invitation(&invitation, certificate)
    }

    fn inspect_without_current_time(encoded: &[u8]) -> SecureResult<Self> {
        let invitation = PairingInvitationV1::decode(encoded)?;
        let certificate = invitation.verify()?;
        Self::from_verified_invitation(&invitation, certificate)
    }

    fn from_verified_invitation(
        invitation: &PairingInvitationV1,
        certificate: DeviceCertificateV1,
    ) -> SecureResult<Self> {
        Ok(Self {
            invitation_digest: sha256(&invitation.encode()?),
            invitation_id: invitation.invitation_id(),
            key_package_ref: invitation.key_package_ref(),
            key_package_hash: sha256(invitation.key_package()),
            root_public_key: certificate.root_public_key,
            certificate_hash: certificate.canonical_hash()?,
            predecessor_hash: certificate.predecessor_hash,
            leaf_signature_public_key: certificate.mls_leaf_signature_public_key,
            certificate_serial: certificate.serial,
            suite_id: certificate.suite_id,
        })
    }

    pub fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub fn invitation_digest(&self) -> [u8; 32] {
        self.invitation_digest
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn key_package_hash(&self) -> [u8; 32] {
        self.key_package_hash
    }

    pub fn root_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.root_public_key
    }

    pub fn certificate_hash(&self) -> [u8; 32] {
        self.certificate_hash
    }

    pub fn predecessor_hash(&self) -> [u8; 32] {
        self.predecessor_hash
    }

    pub fn leaf_signature_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.leaf_signature_public_key
    }

    pub fn certificate_serial(&self) -> u64 {
        self.certificate_serial
    }

    pub fn suite_id(&self) -> u16 {
        self.suite_id
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct TrustedPeerBinding {
    admission_id: [u8; 16],
    local_root_hash: [u8; 32],
    peer_root_public_key: [u8; PUBLIC_KEY_BYTES],
    certificate: Vec<u8>,
    predecessor_certificate: Option<Vec<u8>>,
    leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    invitation_id: [u8; 16],
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    key_package_hash: [u8; 32],
    trust_method: PairingTrustMethod,
    admitted_slot: u64,
}

impl Drop for TrustedPeerBinding {
    fn drop(&mut self) {
        self.certificate.zeroize();
        if let Some(predecessor) = &mut self.predecessor_certificate {
            predecessor.zeroize();
        }
    }
}

impl core::fmt::Debug for TrustedPeerBinding {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("TrustedPeerBinding")
            .field("certificate_bytes", &self.certificate.len())
            .field("has_predecessor", &self.predecessor_certificate.is_some())
            .field("trust_method", &self.trust_method)
            .field("admitted_slot", &self.admitted_slot)
            .finish_non_exhaustive()
    }
}

impl TrustedPeerBinding {
    #[cfg(feature = "openmls-provider")]
    fn from_admission(
        local_root: [u8; PUBLIC_KEY_BYTES],
        invitation_id: [u8; 16],
        trust_method: PairingTrustMethod,
        admitted_slot: u64,
        predecessor: Option<&DeviceCertificateV1>,
        admission: super::openmls_provider::ValidatedPairingAdmission,
    ) -> SecureResult<Self> {
        let local_root_hash = sha256(&local_root);
        let peer_root_public_key = admission.certificate.root_public_key;
        let value = Self {
            admission_id: derive_admission_id(&local_root_hash, &peer_root_public_key)?,
            local_root_hash,
            peer_root_public_key,
            certificate: admission.certificate_bytes,
            predecessor_certificate: predecessor.map(DeviceCertificateV1::encode).transpose()?,
            leaf_signature_public_key: admission.leaf_signature_public_key,
            invitation_id,
            key_package_ref: admission.key_package_ref,
            key_package_hash: admission.key_package_hash,
            trust_method,
            admitted_slot,
        };
        value.validate_shape()?;
        Ok(value)
    }

    pub fn admission_id(&self) -> [u8; 16] {
        self.admission_id
    }

    pub fn peer_root_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.peer_root_public_key
    }

    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    pub fn predecessor_certificate(&self) -> Option<&[u8]> {
        self.predecessor_certificate.as_deref()
    }

    pub fn leaf_signature_public_key(&self) -> [u8; PUBLIC_KEY_BYTES] {
        self.leaf_signature_public_key
    }

    pub fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub fn key_package_hash(&self) -> [u8; 32] {
        self.key_package_hash
    }

    pub fn trust_method(&self) -> PairingTrustMethod {
        self.trust_method
    }

    pub fn admitted_slot(&self) -> u64 {
        self.admitted_slot
    }

    pub fn certificate_hash(&self) -> SecureResult<[u8; 32]> {
        DeviceCertificateV1::decode(&self.certificate)?.canonical_hash()
    }

    pub fn binding_digest(&self) -> SecureResult<[u8; 32]> {
        Ok(sha256(&self.encode()?))
    }

    pub fn validate_at(&self, current_slot: u64) -> SecureResult {
        self.validate_shape()?;
        let certificate = DeviceCertificateV1::decode(&self.certificate)?;
        if !certificate.valid_at(current_slot) {
            return Err(SecureCommunicationError::Expired);
        }
        Ok(())
    }

    fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_PEER_BINDING_BYTES);
        writer.put_fixed(&self.admission_id)?;
        writer.put_fixed(&self.local_root_hash)?;
        writer.put_fixed(&self.peer_root_public_key)?;
        writer.put_vec(&self.certificate, MAX_DEVICE_CERTIFICATE_BYTES)?;
        match &self.predecessor_certificate {
            Some(value) => {
                writer.put_u8(1)?;
                writer.put_vec(value, MAX_DEVICE_CERTIFICATE_BYTES)?;
            }
            None => writer.put_u8(0)?,
        }
        writer.put_fixed(&self.leaf_signature_public_key)?;
        writer.put_fixed(&self.invitation_id)?;
        writer.put_fixed(&self.key_package_ref)?;
        writer.put_fixed(&self.key_package_hash)?;
        writer.put_u8(self.trust_method as u8)?;
        writer.put_u64(self.admitted_slot)?;
        Ok(writer.finish())
    }

    fn decode(encoded: &[u8]) -> SecureResult<Self> {
        if encoded.is_empty() || encoded.len() > MAX_PEER_BINDING_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(encoded);
        let value = Self {
            admission_id: reader.fixed()?,
            local_root_hash: reader.fixed()?,
            peer_root_public_key: reader.fixed()?,
            certificate: reader.vec(MAX_DEVICE_CERTIFICATE_BYTES)?,
            predecessor_certificate: match reader.u8()? {
                0 => None,
                1 => Some(reader.vec(MAX_DEVICE_CERTIFICATE_BYTES)?),
                _ => return Err(SecureCommunicationError::NonCanonical),
            },
            leaf_signature_public_key: reader.fixed()?,
            invitation_id: reader.fixed()?,
            key_package_ref: reader.fixed()?,
            key_package_hash: reader.fixed()?,
            trust_method: PairingTrustMethod::try_from(reader.u8()?)?,
            admitted_slot: reader.u64()?,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.admission_id)?;
        nonzero_id(&self.local_root_hash)?;
        nonzero_id(&self.invitation_id)?;
        nonzero_id(&self.key_package_ref)?;
        nonzero_id(&self.key_package_hash)?;
        let anchor = RootTrustAnchor::from_trusted_public_key(self.peer_root_public_key)?;
        let certificate = DeviceCertificateV1::decode(&self.certificate)?;
        if certificate.encode()? != self.certificate
            || certificate.root_public_key != self.peer_root_public_key
            || !constant_time_equal(
                &certificate.mls_leaf_signature_public_key,
                &self.leaf_signature_public_key,
            )
            || self.admission_id
                != derive_admission_id(&self.local_root_hash, &self.peer_root_public_key)?
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let predecessor = self
            .predecessor_certificate
            .as_deref()
            .map(DeviceCertificateV1::decode)
            .transpose()?;
        certificate.verify_trusted_at(&anchor, predecessor.as_ref(), self.admitted_slot)
    }
}

pub struct TrustedPeerContext {
    binding: TrustedPeerBinding,
    invitation: PairingInvitationV1,
}

impl TrustedPeerContext {
    pub fn binding(&self) -> &TrustedPeerBinding {
        &self.binding
    }

    pub fn key_package(&self) -> &[u8] {
        self.invitation.key_package()
    }

    /// Fresh bootstrap must still validate the invitation and KeyPackage
    /// lifetime. Established sessions rely on the authenticated admission.
    #[cfg(feature = "openmls-provider")]
    pub fn validate_bootstrap_at(&self, current_slot: u64) -> SecureResult {
        let root = RootTrustAnchor::from_trusted_public_key(self.binding.peer_root_public_key)?;
        let predecessor = self
            .binding
            .predecessor_certificate
            .as_deref()
            .map(DeviceCertificateV1::decode)
            .transpose()?;
        super::openmls_provider::validate_pairing_invitation(
            &self.invitation,
            current_slot,
            &root,
            predecessor.as_ref(),
        )?;
        Ok(())
    }
}

#[derive(Clone)]
struct StoredInvitation {
    direction: DurableInvitationDirection,
    encoded: Zeroizing<Vec<u8>>,
    admission_id: Option<[u8; 16]>,
}

#[derive(Clone)]
pub(crate) struct DurablePairingRegistryV1 {
    local_root_public_key: [u8; PUBLIC_KEY_BYTES],
    invitations: BTreeMap<[u8; 16], StoredInvitation>,
    peers: BTreeMap<[u8; 16], TrustedPeerBinding>,
}

impl DurablePairingRegistryV1 {
    pub(crate) fn new(local_root_public_key: [u8; PUBLIC_KEY_BYTES]) -> SecureResult<Self> {
        RootTrustAnchor::from_trusted_public_key(local_root_public_key)?;
        Ok(Self {
            local_root_public_key,
            invitations: BTreeMap::new(),
            peers: BTreeMap::new(),
        })
    }

    pub(crate) fn store_invitation(
        &mut self,
        encoded: &[u8],
        direction: DurableInvitationDirection,
        current_slot: u64,
    ) -> SecureResult<(DurableInvitationFacts, bool)> {
        let facts = DurableInvitationFacts::inspect(encoded, current_slot)?;
        self.validate_direction(&facts, direction)?;
        if let Some(existing) = self.invitations.get(&facts.invitation_id) {
            if existing.direction == direction && existing.encoded.as_slice() == encoded {
                return Ok((facts, false));
            }
            return Err(SecureCommunicationError::Conflict);
        }
        if self.invitations.len() >= MAX_DURABLE_INVITATIONS {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        self.invitations.insert(
            facts.invitation_id,
            StoredInvitation {
                direction,
                encoded: Zeroizing::new(encoded.to_vec()),
                admission_id: None,
            },
        );
        self.validate()?;
        Ok((facts, true))
    }

    pub(crate) fn invitation(&self, invitation_id: &[u8; 16]) -> SecureResult<Zeroizing<Vec<u8>>> {
        let entry = self
            .invitations
            .get(invitation_id)
            .ok_or(SecureCommunicationError::NotFound)?;
        Ok(Zeroizing::new(entry.encoded.to_vec()))
    }

    pub(crate) fn invitation_at(
        &self,
        invitation_id: &[u8; 16],
        current_slot: u64,
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        let encoded = self.invitation(invitation_id)?;
        DurableInvitationFacts::inspect(&encoded, current_slot)?;
        Ok(encoded)
    }

    #[cfg(feature = "openmls-provider")]
    pub(crate) fn admit_peer(
        &mut self,
        invitation_id: [u8; 16],
        current_slot: u64,
        trust_method: PairingTrustMethod,
    ) -> SecureResult<(TrustedPeerBinding, bool)> {
        let encoded = self.invitation(&invitation_id)?;
        let invitation = PairingInvitationV1::decode(&encoded)?;
        let certificate = invitation.verify_at(current_slot)?;
        if certificate.root_public_key == self.local_root_public_key {
            return Err(SecureCommunicationError::Conflict);
        }
        self.require_peer_direction(&invitation_id)?;

        let local_root_hash = sha256(&self.local_root_public_key);
        let admission_id = derive_admission_id(&local_root_hash, &certificate.root_public_key)?;
        if let Some(existing) = self.idempotent_admission(
            &invitation_id,
            &admission_id,
            &certificate,
            trust_method,
            current_slot,
        )? {
            return Ok((existing, false));
        }

        let existing = self.peers.get(&admission_id).cloned();
        let predecessor = select_predecessor(existing.as_ref(), &certificate)?;
        let root = existing
            .as_ref()
            .map(TrustedPeerBinding::peer_root_public_key)
            .unwrap_or(certificate.root_public_key);
        let trusted_root = RootTrustAnchor::from_trusted_public_key(root)?;
        let admission = super::openmls_provider::validate_pairing_invitation(
            &invitation,
            current_slot,
            &trusted_root,
            predecessor.as_ref(),
        )?;
        let binding = TrustedPeerBinding::from_admission(
            self.local_root_public_key,
            invitation_id,
            trust_method,
            current_slot,
            predecessor.as_ref(),
            admission,
        )?;
        if binding.admission_id != admission_id {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        if existing.is_none() && binding.certificate_hash()? != certificate.canonical_hash()? {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }

        for entry in self.invitations.values_mut() {
            if entry.admission_id == Some(admission_id) {
                entry.admission_id = None;
            }
        }
        self.invitations
            .get_mut(&invitation_id)
            .ok_or(SecureCommunicationError::NotFound)?
            .admission_id = Some(admission_id);
        if self.peers.len() >= MAX_DURABLE_PEERS && !self.peers.contains_key(&admission_id) {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        self.peers.insert(admission_id, binding.clone());
        self.validate()?;
        Ok((binding, true))
    }

    #[cfg(feature = "openmls-provider")]
    pub(crate) fn trusted_peer_context(
        &self,
        admission_id: &[u8; 16],
        current_slot: u64,
    ) -> SecureResult<TrustedPeerContext> {
        let binding = self
            .peers
            .get(admission_id)
            .ok_or(SecureCommunicationError::NotFound)?
            .clone();
        binding.validate_at(current_slot)?;
        let entry = self
            .invitations
            .get(&binding.invitation_id)
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        if entry.admission_id != Some(*admission_id)
            || entry.direction != DurableInvitationDirection::Peer
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        let invitation = PairingInvitationV1::decode(&entry.encoded)?;
        let trusted_root = RootTrustAnchor::from_trusted_public_key(binding.peer_root_public_key)?;
        let predecessor = binding
            .predecessor_certificate
            .as_deref()
            .map(DeviceCertificateV1::decode)
            .transpose()?;
        // Provider validation happened before this binding was durably
        // admitted. Revalidate its exact signed input at that admission time;
        // an expired invitation must not strand an established session.
        let certificate = invitation.verify_at_trusted(
            binding.admitted_slot,
            &trusted_root,
            predecessor.as_ref(),
        )?;
        if sha256(invitation.key_package()) != binding.key_package_hash
            || invitation.key_package_ref() != binding.key_package_ref
            || certificate.encode()? != binding.certificate
            || certificate.mls_leaf_signature_public_key != binding.leaf_signature_public_key
        {
            return Err(SecureCommunicationError::StorageCorrupt);
        }
        Ok(TrustedPeerContext {
            binding,
            invitation,
        })
    }

    pub(crate) fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate()?;
        let mut writer = Writer::new(MAX_PAIRING_REGISTRY_BYTES);
        writer.put_fixed(&PAIRING_MAGIC)?;
        writer.put_u16(PAIRING_VERSION)?;
        writer.put_fixed(&self.local_root_public_key)?;
        writer.put_u16(self.invitations.len() as u16)?;
        for (invitation_id, entry) in &self.invitations {
            writer.put_fixed(invitation_id)?;
            writer.put_u8(entry.direction as u8)?;
            writer.put_option_fixed(entry.admission_id.as_ref())?;
            writer.put_vec(&entry.encoded, MAX_INVITATION_BYTES)?;
        }
        writer.put_u16(self.peers.len() as u16)?;
        for (admission_id, binding) in &self.peers {
            writer.put_fixed(admission_id)?;
            writer.put_vec(&binding.encode()?, MAX_PEER_BINDING_BYTES)?;
        }
        Ok(writer.finish())
    }

    pub(crate) fn decode(
        encoded: &[u8],
        expected_local_root: [u8; PUBLIC_KEY_BYTES],
    ) -> SecureResult<Self> {
        if encoded.is_empty() || encoded.len() > MAX_PAIRING_REGISTRY_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(encoded);
        if reader.fixed::<8>()? != PAIRING_MAGIC || reader.u16()? != PAIRING_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let local_root_public_key = reader.fixed()?;
        if local_root_public_key != expected_local_root {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let invitations = decode_invitations(&mut reader)?;
        let peers = decode_peers(&mut reader)?;
        reader.finish()?;
        let value = Self {
            local_root_public_key,
            invitations,
            peers,
        };
        value.validate()?;
        Ok(value)
    }

    fn validate(&self) -> SecureResult {
        RootTrustAnchor::from_trusted_public_key(self.local_root_public_key)?;
        if self.invitations.len() > MAX_DURABLE_INVITATIONS || self.peers.len() > MAX_DURABLE_PEERS
        {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        let mut referenced = BTreeSet::new();
        for (id, entry) in &self.invitations {
            let facts = DurableInvitationFacts::inspect_without_current_time(&entry.encoded)?;
            if facts.invitation_id != *id {
                return Err(SecureCommunicationError::NonCanonical);
            }
            self.validate_direction(&facts, entry.direction)?;
            if let Some(admission_id) = entry.admission_id {
                let binding = self
                    .peers
                    .get(&admission_id)
                    .ok_or(SecureCommunicationError::StorageCorrupt)?;
                if entry.direction != DurableInvitationDirection::Peer
                    || binding.invitation_id != *id
                    || !binding_matches_facts(binding, &facts)?
                    || !referenced.insert(admission_id)
                {
                    return Err(SecureCommunicationError::StorageCorrupt);
                }
            }
        }
        for (id, binding) in &self.peers {
            binding.validate_shape()?;
            if binding.admission_id != *id
                || binding.local_root_hash != sha256(&self.local_root_public_key)
                || !referenced.contains(id)
            {
                return Err(SecureCommunicationError::StorageCorrupt);
            }
        }
        Ok(())
    }

    fn validate_direction(
        &self,
        facts: &DurableInvitationFacts,
        direction: DurableInvitationDirection,
    ) -> SecureResult {
        match direction {
            DurableInvitationDirection::Local
                if facts.root_public_key != self.local_root_public_key =>
            {
                Err(SecureCommunicationError::AuthenticationFailed)
            }
            DurableInvitationDirection::Peer
                if facts.root_public_key == self.local_root_public_key =>
            {
                Err(SecureCommunicationError::Conflict)
            }
            _ => Ok(()),
        }
    }

    #[cfg(feature = "openmls-provider")]
    fn require_peer_direction(&self, invitation_id: &[u8; 16]) -> SecureResult {
        let entry = self
            .invitations
            .get(invitation_id)
            .ok_or(SecureCommunicationError::NotFound)?;
        if entry.direction != DurableInvitationDirection::Peer {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    #[cfg(feature = "openmls-provider")]
    fn idempotent_admission(
        &self,
        invitation_id: &[u8; 16],
        admission_id: &[u8; 16],
        certificate: &DeviceCertificateV1,
        trust_method: PairingTrustMethod,
        current_slot: u64,
    ) -> SecureResult<Option<TrustedPeerBinding>> {
        let entry = self
            .invitations
            .get(invitation_id)
            .ok_or(SecureCommunicationError::NotFound)?;
        if entry.admission_id != Some(*admission_id) {
            return Ok(None);
        }
        let binding = self
            .peers
            .get(admission_id)
            .ok_or(SecureCommunicationError::StorageCorrupt)?;
        if binding.trust_method != trust_method
            || binding.certificate_hash()? != certificate.canonical_hash()?
        {
            return Err(SecureCommunicationError::Conflict);
        }
        binding.validate_at(current_slot)?;
        Ok(Some(binding.clone()))
    }
}

fn decode_invitations(
    reader: &mut Reader<'_>,
) -> SecureResult<BTreeMap<[u8; 16], StoredInvitation>> {
    let count = reader.u16()? as usize;
    if count > MAX_DURABLE_INVITATIONS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut values = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let id = reader.fixed()?;
        require_increasing(previous.as_ref(), &id)?;
        previous = Some(id);
        let entry = StoredInvitation {
            direction: DurableInvitationDirection::try_from(reader.u8()?)?,
            admission_id: reader.option_fixed()?,
            encoded: Zeroizing::new(reader.vec(MAX_INVITATION_BYTES)?),
        };
        if values.insert(id, entry).is_some() {
            return Err(SecureCommunicationError::NonCanonical);
        }
    }
    Ok(values)
}

fn decode_peers(reader: &mut Reader<'_>) -> SecureResult<BTreeMap<[u8; 16], TrustedPeerBinding>> {
    let count = reader.u16()? as usize;
    if count > MAX_DURABLE_PEERS {
        return Err(SecureCommunicationError::CapacityExceeded);
    }
    let mut values = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let id = reader.fixed()?;
        require_increasing(previous.as_ref(), &id)?;
        previous = Some(id);
        let binding = TrustedPeerBinding::decode(&reader.vec(MAX_PEER_BINDING_BYTES)?)?;
        if binding.admission_id != id || values.insert(id, binding).is_some() {
            return Err(SecureCommunicationError::NonCanonical);
        }
    }
    Ok(values)
}

#[cfg(feature = "openmls-provider")]
fn select_predecessor(
    existing: Option<&TrustedPeerBinding>,
    certificate: &DeviceCertificateV1,
) -> SecureResult<Option<DeviceCertificateV1>> {
    let Some(existing) = existing else {
        if certificate.serial != 1 || certificate.predecessor_hash != [0; 32] {
            return Err(SecureCommunicationError::Conflict);
        }
        return Ok(None);
    };
    let current = DeviceCertificateV1::decode(existing.certificate())?;
    if certificate.canonical_hash()? == current.canonical_hash()? {
        return existing
            .predecessor_certificate()
            .map(DeviceCertificateV1::decode)
            .transpose();
    }
    if certificate.serial <= current.serial {
        return Err(SecureCommunicationError::RollbackDetected);
    }
    certificate.validate_successor(&current)?;
    Ok(Some(current))
}

fn derive_admission_id(
    local_root_hash: &[u8; 32],
    peer_root_public_key: &[u8; PUBLIC_KEY_BYTES],
) -> SecureResult<[u8; 16]> {
    let mut input = Vec::with_capacity(
        ADMISSION_ID_DOMAIN.len() + local_root_hash.len() + peer_root_public_key.len(),
    );
    input.extend_from_slice(ADMISSION_ID_DOMAIN);
    input.extend_from_slice(local_root_hash);
    input.extend_from_slice(peer_root_public_key);
    let digest = sha256(&input);
    let mut output = [0_u8; 16];
    output.copy_from_slice(&digest[..16]);
    nonzero_id(&output)?;
    Ok(output)
}

fn binding_matches_facts(
    binding: &TrustedPeerBinding,
    facts: &DurableInvitationFacts,
) -> SecureResult<bool> {
    Ok(binding.invitation_id == facts.invitation_id
        && binding.peer_root_public_key == facts.root_public_key
        && binding.certificate_hash()? == facts.certificate_hash
        && binding.leaf_signature_public_key == facts.leaf_signature_public_key
        && binding.key_package_ref == facts.key_package_ref
        && binding.key_package_hash == facts.key_package_hash)
}

fn require_increasing<const N: usize>(previous: Option<&[u8; N]>, next: &[u8; N]) -> SecureResult {
    if previous.is_some_and(|value| value >= next) {
        return Err(SecureCommunicationError::NonCanonical);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[cfg(feature = "openmls-provider")]
    use std::sync::Arc;

    use super::super::identity::provision_fixed_first_device;
    #[cfg(feature = "openmls-provider")]
    use super::super::openmls_provider::{OpenMlsSession, SessionRole};
    use super::*;

    fn identities() -> (super::super::DeviceIdentity, super::super::DeviceIdentity) {
        let local = provision_fixed_first_device([1; 32], [2; 32], [3; 32], [4; 16], 10, 100)
            .unwrap()
            .2;
        let peer = provision_fixed_first_device([5; 32], [6; 32], [7; 32], [8; 16], 10, 100)
            .unwrap()
            .2;
        (local, peer)
    }

    #[cfg(feature = "openmls-provider")]
    fn peer_invitation(
        local: &super::super::DeviceIdentity,
        peer: &super::super::DeviceIdentity,
    ) -> Vec<u8> {
        let mut session = OpenMlsSession::create_with_generation(
            Arc::new(peer.clone()),
            &local.certificate().encode().unwrap(),
            local.mls_leaf_public_key(),
            local.root_public_key(),
            None,
            [9; 16],
            20,
            1,
            SessionRole::Recipient,
        )
        .unwrap();
        let (key_package, reference) = session.export_key_package().unwrap();
        assert_eq!(
            super::super::compute_key_package_ref(&key_package).unwrap(),
            reference
        );
        PairingInvitationV1::create(peer, reference, &key_package, 20, 80, 0, &[])
            .unwrap()
            .encode()
            .unwrap()
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn admission_round_trip_binds_real_key_package_and_is_idempotent() {
        let (local, peer) = identities();
        let encoded = peer_invitation(&local, &peer);
        let mut registry = DurablePairingRegistryV1::new(local.root_public_key()).unwrap();
        let (facts, changed) = registry
            .store_invitation(&encoded, DurableInvitationDirection::Peer, 20)
            .unwrap();
        assert!(changed);
        let (binding, changed) = registry
            .admit_peer(facts.invitation_id(), 20, PairingTrustMethod::QrFullMatch)
            .unwrap();
        assert!(changed);
        assert_eq!(binding.peer_root_public_key(), peer.root_public_key());
        assert_eq!(
            binding.leaf_signature_public_key(),
            peer.mls_leaf_public_key()
        );
        assert_eq!(
            registry
                .trusted_peer_context(&binding.admission_id(), 20)
                .unwrap()
                .key_package(),
            PairingInvitationV1::decode(&encoded).unwrap().key_package()
        );
        let (same, changed) = registry
            .admit_peer(facts.invitation_id(), 21, PairingTrustMethod::QrFullMatch)
            .unwrap();
        assert!(!changed);
        assert_eq!(same.admission_id(), binding.admission_id());

        let snapshot = registry.encode().unwrap();
        let reopened =
            DurablePairingRegistryV1::decode(&snapshot, local.root_public_key()).unwrap();
        assert_eq!(
            reopened
                .trusted_peer_context(&binding.admission_id(), 21)
                .unwrap()
                .binding(),
            &binding
        );
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn expired_invitation_keeps_durable_trust_but_cannot_start_a_new_session() {
        let (local, peer) = identities();
        let encoded = peer_invitation(&local, &peer);
        let mut registry = DurablePairingRegistryV1::new(local.root_public_key()).unwrap();
        let (facts, _) = registry
            .store_invitation(&encoded, DurableInvitationDirection::Peer, 20)
            .unwrap();
        let (binding, _) = registry
            .admit_peer(facts.invitation_id(), 20, PairingTrustMethod::QrFullMatch)
            .unwrap();
        let snapshot = registry.encode().unwrap();
        let reopened =
            DurablePairingRegistryV1::decode(&snapshot, local.root_public_key()).unwrap();
        let context = reopened
            .trusted_peer_context(&binding.admission_id(), 80)
            .unwrap();
        assert_eq!(context.binding(), &binding);
        context.validate_bootstrap_at(79).unwrap();
        assert_eq!(
            context.validate_bootstrap_at(80),
            Err(SecureCommunicationError::Expired)
        );
        assert!(matches!(
            reopened.trusted_peer_context(&binding.admission_id(), 100),
            Err(SecureCommunicationError::Expired)
        ));
        assert!(matches!(
            registry.admit_peer(facts.invitation_id(), 80, PairingTrustMethod::QrFullMatch),
            Err(SecureCommunicationError::Expired)
        ));
    }

    #[cfg(feature = "openmls-provider")]
    #[test]
    fn tampered_key_package_never_publishes_a_peer_binding() {
        let (local, peer) = identities();
        let mut encoded = peer_invitation(&local, &peer);
        let last = encoded.len() - 1;
        encoded[last] ^= 1;
        let mut registry = DurablePairingRegistryV1::new(local.root_public_key()).unwrap();
        assert!(
            registry
                .store_invitation(&encoded, DurableInvitationDirection::Peer, 20)
                .is_err()
        );
        assert!(registry.peers.is_empty());
    }

    #[test]
    fn decoder_rejects_wrong_local_identity_and_trailing_bytes() {
        let (local, _) = identities();
        let registry = DurablePairingRegistryV1::new(local.root_public_key()).unwrap();
        let mut snapshot = registry.encode().unwrap();
        assert!(matches!(
            DurablePairingRegistryV1::decode(&snapshot, [9; 32]),
            Err(SecureCommunicationError::AuthenticationFailed)
        ));
        snapshot.push(0);
        assert!(matches!(
            DurablePairingRegistryV1::decode(&snapshot, local.root_public_key()),
            Err(SecureCommunicationError::NonCanonical)
        ));
    }
}
