//! Product credential adapter for OpenMLS 0.9.
//!
//! The adapter deliberately keeps OpenMLS objects behind a Rust-owned
//! provider. Callers receive only bounded wire bytes and metadata. It is an
//! opt-in candidate until crash-durable storage and platform key binding are
//! approved.

use std::collections::{HashSet, VecDeque};
use std::sync::Arc;

use openmls::credentials::{BasicCredential, CredentialWithKey};
use openmls::prelude::{
    ContentType, GroupId, KeyPackage, KeyPackageBundle, KeyPackageIn, KeyPackageRef,
    LeafNodeParameters, MlsGroup, MlsGroupCreateConfig, MlsGroupJoinConfig, MlsMessageBodyIn,
    MlsMessageIn, MlsMessageOut, PURE_CIPHERTEXT_WIRE_FORMAT_POLICY, ProcessedMessageContent,
    ProtocolMessage, ProtocolVersion, Sender, StagedWelcome,
};
use openmls_traits::{
    OpenMlsProvider as OpenMlsProviderTrait, crypto::OpenMlsCrypto as _,
    storage::StorageProvider as _,
};
use tls_codec::{Deserialize as _, Serialize as _};
use zeroize::Zeroizing;

use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::identity::DeviceIdentity;
use crate::secure_communication::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_APPLICATION_BYTES, MAX_BOOTSTRAP_BUNDLE_BYTES,
    MAX_DEVICE_CERTIFICATE_BYTES, MAX_EXPORT_CONTEXT_BYTES, MAX_EXPORT_LABEL_BYTES,
    MAX_EXPORT_SECRET_BYTES, MAX_MLS_WIRE_BYTES, MLS_SUITE_ID, PUBLIC_KEY_BYTES,
};
use crate::secure_communication::mls_boundary::{
    MlsBootstrapJoinOutput, MlsBootstrapOutput, MlsCommitOutput, MlsCredentialBinding,
    MlsHandshakeMessage, MlsProvider, MlsSessionProvider, MlsWireMessage,
};
use crate::secure_communication::{
    BootstrapBundleV1, MlsSessionPhase, MlsSessionSnapshot, MlsSessionState,
    MlsTwoMemberOrchestrator,
};

use super::{MlsDeviceSigner, StrictOpenMlsProvider};

mod local_key_package;
mod persistence;
pub use local_key_package::{
    discard_local_key_package, publish_local_key_package, verify_local_key_package,
};

#[cfg(test)]
mod trust_tests;

/// RFC 9420 suite used by the product profile.
pub const REQUIRED_CIPHERSUITE: openmls::prelude::Ciphersuite =
    openmls::prelude::Ciphersuite::MLS_128_DHKEMX25519_CHACHA20POLY1305_SHA256_Ed25519;

/// Stable role value used by the native adapter.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionRole {
    Initiator,
    Recipient,
}

impl SessionRole {
    pub const fn is_initiator(self) -> bool {
        matches!(self, Self::Initiator)
    }

    pub const fn is_recipient(self) -> bool {
        matches!(self, Self::Recipient)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenMlsSessionError {
    InvalidCredential,
    UnsupportedCiphersuite,
    BoundedInput,
    WireRejected,
    MlsRejected,
    Conflict,
    Frozen,
}

impl From<OpenMlsSessionError> for SecureCommunicationError {
    fn from(value: OpenMlsSessionError) -> Self {
        match value {
            OpenMlsSessionError::InvalidCredential => Self::AuthenticationFailed,
            OpenMlsSessionError::UnsupportedCiphersuite => Self::UnsupportedSuite,
            OpenMlsSessionError::BoundedInput => Self::InvalidLength,
            OpenMlsSessionError::WireRejected => Self::NonCanonical,
            OpenMlsSessionError::MlsRejected => Self::CryptoFailure,
            OpenMlsSessionError::Conflict => Self::Conflict,
            OpenMlsSessionError::Frozen => Self::InvalidState,
        }
    }
}

/// Provider state for one local session. OpenMLS group state and private
/// KeyPackage material never cross this type's public boundary.
struct SessionProvider<P> {
    provider: P,
    signer: MlsDeviceSigner,
    local: MlsCredentialBinding,
    peer: MlsCredentialBinding,
    conversation_generation: [u8; 16],
    target_epoch: u64,
    role: SessionRole,
    group: Option<MlsGroup>,
    pending_commit: Option<Vec<u8>>,
    key_package_ref: Option<KeyPackageRef>,
    seen_application: VecDeque<[u8; 32]>,
    seen_application_set: HashSet<[u8; 32]>,
}

impl<P> core::fmt::Debug for SessionProvider<P> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("SessionProvider")
            .field("target_epoch", &self.target_epoch)
            .field("role", &self.role)
            .field("has_group", &self.group.is_some())
            .field("has_pending_commit", &self.pending_commit.is_some())
            .finish()
    }
}

impl<P: OpenMlsProviderTrait> SessionProvider<P> {
    fn new(
        provider: P,
        identity: Arc<DeviceIdentity>,
        peer: MlsCredentialBinding,
        local: MlsCredentialBinding,
        conversation_generation: [u8; 16],
        target_epoch: u64,
        role: SessionRole,
    ) -> SecureResult<Self> {
        if target_epoch == u64::MAX
            || local.certificate().suite_id != MLS_SUITE_ID
            || conversation_generation.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        provider
            .crypto()
            .supports(REQUIRED_CIPHERSUITE)
            .map_err(|_| SecureCommunicationError::UnsupportedSuite)?;
        Ok(Self {
            provider,
            signer: MlsDeviceSigner::new(identity),
            local,
            peer,
            conversation_generation,
            target_epoch,
            role,
            group: None,
            pending_commit: None,
            key_package_ref: None,
            seen_application: VecDeque::new(),
            seen_application_set: HashSet::new(),
        })
    }

    fn credential(&self, binding: &MlsCredentialBinding) -> CredentialWithKey {
        CredentialWithKey {
            credential: BasicCredential::new(binding.canonical_identity().to_vec()).into(),
            signature_key: binding.leaf_signature_public_key().to_vec().into(),
        }
    }

    fn ensure_local(&self, binding: &MlsCredentialBinding) -> SecureResult {
        if binding.certificate_hash()? != self.local.certificate_hash()?
            || binding.leaf_signature_public_key() != self.local.leaf_signature_public_key()
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    fn inspect_peer_key_package(
        &self,
        bytes: &[u8],
        expected_ref: Option<&[u8; KEY_PACKAGE_REF_BYTES]>,
    ) -> SecureResult<(KeyPackage, KeyPackageRef)> {
        if bytes.is_empty()
            || bytes.len() > crate::secure_communication::limits::MAX_KEY_PACKAGE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let incoming = KeyPackageIn::tls_deserialize_exact(bytes)
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        let package = incoming
            .validate(self.provider.crypto(), ProtocolVersion::Mls10)
            .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
        if package.ciphersuite() != REQUIRED_CIPHERSUITE {
            return Err(SecureCommunicationError::UnsupportedSuite);
        }
        let credential = BasicCredential::try_from(package.leaf_node().credential().clone())
            .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
        if credential.identity() != self.peer.canonical_identity()
            || package.leaf_node().signature_key().as_slice()
                != self.peer.leaf_signature_public_key().as_slice()
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let reference = package
            .hash_ref(self.provider.crypto())
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        if let Some(expected) = expected_ref
            && reference.as_slice() != expected
        {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok((package, reference))
    }

    fn group_config() -> MlsGroupCreateConfig {
        MlsGroupCreateConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .ciphersuite(REQUIRED_CIPHERSUITE)
            .use_ratchet_tree_extension(true)
            .build()
    }

    fn join_config() -> MlsGroupJoinConfig {
        MlsGroupJoinConfig::builder()
            .wire_format_policy(PURE_CIPHERTEXT_WIRE_FORMAT_POLICY)
            .use_ratchet_tree_extension(true)
            .build()
    }

    fn transcript_hash(group: &MlsGroup) -> SecureResult<[u8; 32]> {
        let encoded = group
            .confirmation_tag()
            .tls_serialize_detached()
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        // OpenMLS keeps the confirmation MAC opaque and its TLS encoding is a
        // length-prefixed vector. Bind the exact canonical representation to
        // the product's fixed 32-byte transcript field instead of truncating
        // or exposing provider-specific MAC internals.
        Ok(crate::secure_communication::crypto::sha256(&encoded))
    }

    fn validate_group_members(
        group: &MlsGroup,
        local: &MlsCredentialBinding,
        peer: &MlsCredentialBinding,
    ) -> SecureResult {
        if group.ciphersuite() != REQUIRED_CIPHERSUITE || group.members().count() != 2 {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let mut members = Vec::with_capacity(2);
        for member in group.members() {
            let credential = BasicCredential::try_from(member.credential.clone())
                .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
            members.push((
                credential.identity().to_vec(),
                member.signature_key.to_vec(),
            ));
        }
        let mut expected = vec![
            (
                local.canonical_identity().to_vec(),
                local.leaf_signature_public_key().to_vec(),
            ),
            (
                peer.canonical_identity().to_vec(),
                peer.leaf_signature_public_key().to_vec(),
            ),
        ];
        members.sort();
        expected.sort();
        if members != expected {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    fn validate_group(
        group: &MlsGroup,
        local: &MlsCredentialBinding,
        peer: &MlsCredentialBinding,
        target_epoch: u64,
    ) -> SecureResult {
        Self::validate_group_members(group, local, peer)?;
        if group.epoch().as_u64() != target_epoch {
            return Err(SecureCommunicationError::Conflict);
        }
        Ok(())
    }

    fn decode_protocol(bytes: &[u8]) -> SecureResult<ProtocolMessage> {
        if bytes.is_empty() || bytes.len() > MAX_MLS_WIRE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        MlsMessageIn::tls_deserialize_exact(bytes)
            .map_err(|_| SecureCommunicationError::NonCanonical)?
            .try_into_protocol_message()
            .map_err(|_| SecureCommunicationError::NonCanonical)
    }

    fn serialize_message(message: MlsMessageOut) -> SecureResult<Vec<u8>> {
        let bytes = message
            .to_bytes()
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        if bytes.is_empty() || bytes.len() > MAX_MLS_WIRE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(bytes)
    }

    fn validate_processed_sender(
        processed: &openmls::prelude::ProcessedMessage,
        group: &MlsGroup,
        peer: &MlsCredentialBinding,
    ) -> SecureResult {
        let sender_index = match processed.sender() {
            Sender::Member(index) => *index,
            _ => return Err(SecureCommunicationError::AuthenticationFailed),
        };
        let credential = BasicCredential::try_from(processed.credential().clone())
            .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
        let member = group
            .member_at(sender_index)
            .ok_or(SecureCommunicationError::AuthenticationFailed)?;
        let is_peer = credential.identity() == peer.canonical_identity()
            && member.signature_key.as_slice() == peer.leaf_signature_public_key();
        if !is_peer || member.credential != processed.credential().clone() {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    fn validate_staged_commit(
        staged: &openmls::prelude::StagedCommit,
        current_epoch: u64,
        peer: &MlsCredentialBinding,
    ) -> SecureResult {
        if staged.epoch().as_u64() != current_epoch + 1
            || staged.group_context().ciphersuite() != REQUIRED_CIPHERSUITE
        {
            return Err(SecureCommunicationError::Conflict);
        }
        for credential in staged.credentials_to_verify() {
            let credential = BasicCredential::try_from(credential.clone())
                .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
            if credential.identity() != peer.canonical_identity() {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
        }
        Ok(())
    }

    fn key_package_ref_bytes(
        reference: &KeyPackageRef,
    ) -> SecureResult<[u8; KEY_PACKAGE_REF_BYTES]> {
        reference
            .as_slice()
            .try_into()
            .map_err(|_| SecureCommunicationError::InvalidLength)
    }

    fn assert_key_package_consumed(&self, reference: &KeyPackageRef) -> SecureResult {
        let remaining = self
            .provider
            .storage()
            .key_package::<_, KeyPackageBundle>(reference)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        if remaining.is_some() {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }
}

impl<P: OpenMlsProviderTrait> MlsProvider for SessionProvider<P> {
    type Error = SecureCommunicationError;

    fn is_replay_error(error: &Self::Error) -> bool {
        matches!(error, SecureCommunicationError::ReplayDetected)
    }

    fn encrypt_application(&mut self, plaintext: &[u8]) -> SecureResult<MlsWireMessage> {
        if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let group = self
            .group
            .as_mut()
            .ok_or(SecureCommunicationError::Conflict)?;
        let message = group
            .create_message(&self.provider, &self.signer, plaintext)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let bytes = Self::serialize_message(message)?;
        MlsWireMessage::new(&bytes)
    }

    fn decrypt_application(
        &mut self,
        message: &MlsWireMessage,
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        let digest = crate::secure_communication::crypto::sha256(message.as_bytes());
        if self.seen_application_set.contains(&digest) {
            return Err(SecureCommunicationError::ReplayDetected);
        }
        let protocol = Self::decode_protocol(message.as_bytes())?;
        if protocol.content_type() != ContentType::Application {
            return Err(SecureCommunicationError::Conflict);
        }
        let group = self
            .group
            .as_mut()
            .ok_or(SecureCommunicationError::Conflict)?;
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        Self::validate_processed_sender(&processed, group, &self.peer)?;
        self.seen_application.push_back(digest);
        self.seen_application_set.insert(digest);
        if self.seen_application.len() > 2048 {
            if let Some(evicted) = self.seen_application.pop_front() {
                self.seen_application_set.remove(&evicted);
            }
        }
        match processed.into_content() {
            ProcessedMessageContent::ApplicationMessage(value) => {
                let plaintext = value.into_bytes();
                if plaintext.is_empty() || plaintext.len() > MAX_APPLICATION_BYTES {
                    return Err(SecureCommunicationError::InvalidLength);
                }
                Ok(Zeroizing::new(plaintext))
            }
            _ => Err(SecureCommunicationError::Conflict),
        }
    }
}

impl<P: OpenMlsProviderTrait> MlsSessionProvider for SessionProvider<P> {
    fn create_two_member_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        peer_key_package: &[u8],
    ) -> SecureResult<MlsBootstrapOutput> {
        if !self.role.is_initiator() || self.group.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.ensure_local(local)?;
        let (peer_package, reference) = self.inspect_peer_key_package(peer_key_package, None)?;
        let mut group = MlsGroup::new_with_group_id(
            &self.provider,
            &self.signer,
            &Self::group_config(),
            GroupId::from_slice(&self.conversation_generation),
            self.credential(&self.local),
        )
        .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let (_, welcome, _) = group
            .add_members(&self.provider, &self.signer, &[peer_package])
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        Self::validate_group(&group, &self.local, &self.peer, self.target_epoch)?;
        let welcome_bytes = welcome
            .to_bytes()
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        let transcript = Self::transcript_hash(&group)?;
        if group.epoch().as_u64() != self.target_epoch {
            return Err(SecureCommunicationError::Conflict);
        }
        self.group = Some(group);
        self.key_package_ref = Some(reference);
        MlsBootstrapOutput::new(
            MlsHandshakeMessage::new(&welcome_bytes)?,
            self.target_epoch,
            transcript,
        )
    }

    fn join_two_member_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        welcome: &MlsHandshakeMessage,
    ) -> SecureResult<MlsBootstrapJoinOutput> {
        if self.role.is_initiator() || self.group.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.ensure_local(local)?;
        let key_package_ref = self
            .key_package_ref
            .as_ref()
            .ok_or(SecureCommunicationError::Conflict)?
            .clone();
        let incoming = MlsMessageIn::tls_deserialize_exact(welcome.as_bytes())
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        let welcome = match incoming.extract() {
            MlsMessageBodyIn::Welcome(value) => value,
            _ => return Err(SecureCommunicationError::Conflict),
        };
        let staged =
            StagedWelcome::new_from_welcome(&self.provider, &Self::join_config(), welcome, None)
                .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let group = staged
            .into_group(&self.provider)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        // `StagedWelcome::new_from_welcome` performs the one-shot lookup and
        // deletes the matching private bundle before returning. This lookup
        // is only an invariant assertion; a second delete would make retries
        // ambiguous and must never be introduced here.
        self.assert_key_package_consumed(&key_package_ref)?;
        Self::validate_group(&group, &self.local, &self.peer, self.target_epoch)?;
        let transcript = Self::transcript_hash(&group)?;
        self.group = Some(group);
        MlsBootstrapJoinOutput::new(self.target_epoch, transcript)
    }

    fn prepare_self_update(&mut self) -> SecureResult<MlsHandshakeMessage> {
        if self.pending_commit.is_some() {
            return Err(SecureCommunicationError::Conflict);
        }
        let group = self
            .group
            .as_mut()
            .ok_or(SecureCommunicationError::Conflict)?;
        let leaf = group
            .own_leaf_node()
            .ok_or(SecureCommunicationError::InvalidState)?;
        let parameters = LeafNodeParameters::builder()
            .with_credential_with_key(CredentialWithKey::from(leaf))
            .with_capabilities(leaf.capabilities().clone())
            .with_extensions(leaf.extensions().clone())
            .build();
        let bundle = group
            .self_update(&self.provider, &self.signer, parameters)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let bytes = Self::serialize_message(bundle.into_commit())?;
        self.pending_commit = Some(bytes.clone());
        MlsHandshakeMessage::new(&bytes)
    }

    fn process_remote_commit(
        &mut self,
        commit: &MlsHandshakeMessage,
    ) -> SecureResult<MlsCommitOutput> {
        let protocol = Self::decode_protocol(commit.as_bytes())?;
        if protocol.content_type() != ContentType::Commit {
            return Err(SecureCommunicationError::Conflict);
        }
        let group = self
            .group
            .as_mut()
            .ok_or(SecureCommunicationError::Conflict)?;
        let current_epoch = group.epoch().as_u64();
        if protocol.epoch().as_u64() != current_epoch {
            return Err(SecureCommunicationError::Conflict);
        }
        let processed = group
            .process_message(&self.provider, protocol)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        Self::validate_processed_sender(&processed, group, &self.peer)?;
        let staged = match processed.into_content() {
            ProcessedMessageContent::StagedCommitMessage(value) => *value,
            _ => return Err(SecureCommunicationError::Conflict),
        };
        Self::validate_staged_commit(&staged, current_epoch, &self.peer)?;
        group
            .merge_staged_commit(&self.provider, staged)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        Self::validate_group(group, &self.local, &self.peer, group.epoch().as_u64())?;
        let next_epoch = group.epoch().as_u64();
        let transcript = Self::transcript_hash(group)?;
        MlsCommitOutput::new(next_epoch, transcript)
    }

    fn merge_local_commit(&mut self) -> SecureResult<MlsCommitOutput> {
        let pending = self
            .pending_commit
            .take()
            .ok_or(SecureCommunicationError::Conflict)?;
        let group = self
            .group
            .as_mut()
            .ok_or(SecureCommunicationError::Conflict)?;
        group
            .merge_pending_commit(&self.provider)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        Self::validate_group(group, &self.local, &self.peer, group.epoch().as_u64())?;
        let next_epoch = group.epoch().as_u64();
        let transcript = Self::transcript_hash(group)?;
        drop(pending);
        MlsCommitOutput::new(next_epoch, transcript)
    }

    fn export_epoch_secret(
        &mut self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> SecureResult<Zeroizing<Vec<u8>>> {
        if label.is_empty()
            || label.len() > MAX_EXPORT_LABEL_BYTES
            || context.len() > MAX_EXPORT_CONTEXT_BYTES
            || length == 0
            || length > MAX_EXPORT_SECRET_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let label =
            std::str::from_utf8(label).map_err(|_| SecureCommunicationError::InvalidParameter)?;
        let group = self
            .group
            .as_ref()
            .ok_or(SecureCommunicationError::Conflict)?;
        let secret = group
            .export_secret(self.provider.crypto(), label, context, length)
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        if secret.len() != length {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Zeroizing::new(secret))
    }
}

/// Product-facing OpenMLS session. The generic state machine owns lifecycle
/// transitions; this wrapper owns provider and credential admission.
pub struct OpenMlsSession<P: OpenMlsProviderTrait = StrictOpenMlsProvider> {
    orchestrator: MlsTwoMemberOrchestrator<SessionProvider<P>>,
    local_identity: Arc<DeviceIdentity>,
    role: SessionRole,
}

impl<P: OpenMlsProviderTrait> core::fmt::Debug for OpenMlsSession<P> {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("OpenMlsSession")
            .field("role", &self.role)
            .field("state", &self.orchestrator.state())
            .finish()
    }
}

impl OpenMlsSession<StrictOpenMlsProvider> {
    /// Creates an admitted session shell. The group is created by
    /// `prepare_bootstrap` or `join_bootstrap`.
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the fixed native session ABI fields"
    )]
    pub fn create_with_generation(
        identity: Arc<DeviceIdentity>,
        peer_certificate: &[u8],
        peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
        peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<&crate::secure_communication::DeviceCertificateV1>,
        conversation_generation: [u8; 16],
        current_slot: u64,
        initial_epoch: u64,
        role: SessionRole,
    ) -> SecureResult<Self> {
        Self::create_with_provider_and_generation(
            StrictOpenMlsProvider::new(),
            identity,
            peer_certificate,
            peer_leaf_signature_public_key,
            peer_trusted_root_public_key,
            predecessor,
            conversation_generation,
            current_slot,
            initial_epoch,
            role,
        )
    }
}

impl<P: OpenMlsProviderTrait> OpenMlsSession<P> {
    /// Creates a session over a caller-owned provider. Transactional providers
    /// must keep their transaction active for this session's entire lifetime.
    #[expect(
        clippy::too_many_arguments,
        reason = "the constructor mirrors the fixed native session ABI fields"
    )]
    pub fn create_with_provider_and_generation(
        provider: P,
        identity: Arc<DeviceIdentity>,
        peer_certificate: &[u8],
        peer_leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
        peer_trusted_root_public_key: [u8; PUBLIC_KEY_BYTES],
        predecessor: Option<&crate::secure_communication::DeviceCertificateV1>,
        conversation_generation: [u8; 16],
        current_slot: u64,
        initial_epoch: u64,
        role: SessionRole,
    ) -> SecureResult<Self> {
        if peer_certificate.is_empty() || peer_certificate.len() > MAX_DEVICE_CERTIFICATE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if conversation_generation.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let anchor = crate::secure_communication::RootTrustAnchor::from_trusted_public_key(
            peer_trusted_root_public_key,
        )?;
        let local = local_binding_for_identity(&identity, current_slot)?;
        let peer = MlsCredentialBinding::validate_peer(
            peer_certificate,
            &peer_leaf_signature_public_key,
            current_slot,
            &anchor,
            predecessor,
        )?;
        let provider = SessionProvider::new(
            provider,
            Arc::clone(&identity),
            peer.clone(),
            local.clone(),
            conversation_generation,
            initial_epoch,
            role,
        )?;
        let state = MlsSessionState::new(
            conversation_generation,
            local.certificate_hash()?,
            peer.certificate_hash()?,
            initial_epoch,
            current_slot,
        )?;
        Ok(Self {
            orchestrator: MlsTwoMemberOrchestrator::new(provider, state),
            local_identity: identity,
            role,
        })
    }

    pub fn state(&self) -> &MlsSessionState {
        self.orchestrator.state()
    }

    pub fn phase(&self) -> MlsSessionPhase {
        self.state().phase()
    }

    pub fn epoch(&self) -> u64 {
        self.state().epoch()
    }

    /// Number of authenticated MLS application ciphertext digests retained
    /// for replay preflight. This exposes only bounded accounting metadata.
    pub fn replay_window_len(&self) -> usize {
        self.orchestrator.provider().seen_application.len()
    }

    /// Permanently prevents further protocol use after a caller-side output
    /// boundary fails following a successful stateful provider operation.
    pub fn freeze_after_boundary_failure(&mut self) {
        self.orchestrator.freeze_after_boundary_failure();
    }

    pub fn export_key_package(&mut self) -> SecureResult<(Vec<u8>, [u8; KEY_PACKAGE_REF_BYTES])> {
        if self.role != SessionRole::Recipient
            || self.orchestrator.state().phase() != MlsSessionPhase::PendingBootstrap
        {
            return Err(SecureCommunicationError::Conflict);
        }
        let provider = self.orchestrator.provider_mut();
        if provider.key_package_ref.is_some() {
            return Err(SecureCommunicationError::AlreadyConsumed);
        }
        let bundle = KeyPackage::builder()
            .build(
                REQUIRED_CIPHERSUITE,
                &provider.provider,
                &provider.signer,
                provider.credential(&provider.local),
            )
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let reference = bundle
            .key_package()
            .hash_ref(provider.provider.crypto())
            .map_err(|_| SecureCommunicationError::CryptoFailure)?;
        let reference_bytes = SessionProvider::<P>::key_package_ref_bytes(&reference)?;
        let bytes = bundle
            .key_package()
            .tls_serialize_detached()
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        if bytes.is_empty()
            || bytes.len() > crate::secure_communication::limits::MAX_KEY_PACKAGE_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        provider.key_package_ref = Some(reference);
        Ok((bytes, reference_bytes))
    }

    pub fn prepare_bootstrap(
        &mut self,
        peer_key_package: &[u8],
        invitation_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    ) -> SecureResult<(Vec<u8>, [u8; 32], u64)> {
        let local =
            local_binding_for_identity(&self.local_identity, self.state().last_update_slot())?;
        self.orchestrator
            .provider_mut()
            .inspect_peer_key_package(peer_key_package, Some(&key_package_ref))?;
        let bundle = self.orchestrator.prepare_bootstrap(
            &local,
            peer_key_package,
            invitation_id,
            key_package_ref,
        )?;
        let digest = bundle.digest()?;
        Ok((bundle.encode()?, digest, self.epoch()))
    }

    pub fn join_bootstrap(&mut self, bundle_bytes: &[u8]) -> SecureResult {
        if bundle_bytes.is_empty() || bundle_bytes.len() > MAX_BOOTSTRAP_BUNDLE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let bundle = BootstrapBundleV1::decode(bundle_bytes)?;
        let expected_ref = self
            .orchestrator
            .provider_mut()
            .key_package_ref
            .as_ref()
            .ok_or(SecureCommunicationError::Conflict)?
            .clone();
        if bundle.key_package_ref() != SessionProvider::<P>::key_package_ref_bytes(&expected_ref)? {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let local =
            local_binding_for_identity(&self.local_identity, self.state().last_update_slot())?;
        self.orchestrator.join_bootstrap(&local, &bundle)
    }

    /// Prepares the recipient's exact encrypted BootstrapAck. The state is
    /// not activated until `confirm_bootstrap_ack_enqueued` succeeds.
    pub fn prepare_bootstrap_ack(&mut self) -> SecureResult<(Vec<u8>, [u8; 32], u64)> {
        if !self.role.is_recipient() {
            return Err(SecureCommunicationError::Conflict);
        }
        let ticket = self.orchestrator.prepare_bootstrap_ack()?;
        Ok((
            ticket.wire().as_bytes().to_vec(),
            ticket.wire_digest(),
            ticket.ack().epoch,
        ))
    }

    /// Confirms that the exact BootstrapAck returned by the previous prepare
    /// call has been durably enqueued. The digest is checked against the
    /// provider-owned ticket and cannot be replaced by a newly encrypted ACK.
    pub fn confirm_bootstrap_ack_enqueued(
        &mut self,
        wire_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        if !self.role.is_recipient() {
            return Err(SecureCommunicationError::Conflict);
        }
        let ticket = self.orchestrator.prepare_bootstrap_ack()?;
        if ticket.wire_digest() != wire_digest {
            return Err(SecureCommunicationError::Conflict);
        }
        self.orchestrator
            .confirm_bootstrap_ack_enqueued(&ticket, update_slot)
    }

    /// Receives and authenticates the initiator-facing BootstrapAck. A
    /// recipient cannot consume its own ACK through this entry point.
    pub fn receive_bootstrap_ack(&mut self, wire: &[u8]) -> SecureResult {
        if !self.role.is_initiator() {
            return Err(SecureCommunicationError::Conflict);
        }
        self.orchestrator
            .receive_bootstrap_ack(&MlsWireMessage::new(wire)?)
    }

    pub fn send_at(&mut self, plaintext: &[u8], slot: u64) -> SecureResult<Vec<u8>> {
        Ok(self
            .orchestrator
            .send_application_at(plaintext, slot)?
            .as_bytes()
            .to_vec())
    }

    pub fn update_due(&self, slot: u64) -> bool {
        self.state().update_due(slot)
    }

    pub fn prepare_update_request(&mut self) -> SecureResult<Vec<u8>> {
        Ok(self
            .orchestrator
            .prepare_update_request()?
            .as_bytes()
            .to_vec())
    }

    pub fn receive_update_request(&mut self, wire: &[u8]) -> SecureResult {
        self.orchestrator
            .receive_update_request(&MlsWireMessage::new(wire)?)
    }

    pub fn receive(&mut self, wire: &[u8]) -> SecureResult<Zeroizing<Vec<u8>>> {
        self.orchestrator
            .receive_application(&MlsWireMessage::new(wire)?)
    }

    pub fn prepare_commit(&mut self) -> SecureResult<(Vec<u8>, [u8; 32], u64)> {
        let ticket = self.orchestrator.prepare_update()?;
        let bytes = ticket.bytes().as_bytes().to_vec();
        let digest = ticket.digest();
        let epoch = ticket.epoch();
        Ok((bytes, digest, epoch))
    }

    /// Confirms that the exact Commit returned by [`Self::prepare_commit`]
    /// has been durably admitted to the outbox. The provider ratchet and
    /// metadata epoch advance only after this call succeeds.
    pub fn confirm_commit_enqueued(
        &mut self,
        commit_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        self.orchestrator
            .confirm_local_commit_enqueued(commit_digest, update_slot)
    }

    pub fn receive_commit(&mut self, commit: &[u8]) -> SecureResult<u8> {
        let message = MlsHandshakeMessage::new(commit)?;
        let disposition = self.orchestrator.process_remote_commit(&message)?;
        Ok(match disposition {
            crate::secure_communication::MlsCommitDisposition::Applied => 1,
            crate::secure_communication::MlsCommitDisposition::Duplicate => 2,
        })
    }

    pub fn prepare_commit_ack(&mut self) -> SecureResult<(Vec<u8>, [u8; 32], u64)> {
        let ticket = self.orchestrator.prepare_commit_ack()?;
        let wire = ticket.wire().as_bytes().to_vec();
        Ok((wire, ticket.wire_digest(), ticket.ack().epoch))
    }

    /// Confirms that the exact CommitAck returned by [`Self::prepare_commit_ack`]
    /// has been durably admitted to the outbox before activating the receiver.
    pub fn confirm_commit_ack_enqueued(
        &mut self,
        wire_digest: [u8; 32],
        update_slot: u64,
    ) -> SecureResult {
        let ticket = self.orchestrator.prepare_commit_ack()?;
        if ticket.wire_digest() != wire_digest {
            return Err(SecureCommunicationError::Conflict);
        }
        self.orchestrator
            .confirm_commit_ack_enqueued(&ticket, update_slot)
    }

    pub fn acknowledge_commit(&mut self, wire: &[u8]) -> SecureResult {
        self.orchestrator
            .receive_commit_ack(&MlsWireMessage::new(wire)?)
    }

    pub fn snapshot(&self) -> SecureResult<MlsSessionSnapshot> {
        Ok(self.state().snapshot())
    }
}

fn local_binding_for_identity(
    identity: &DeviceIdentity,
    current_slot: u64,
) -> SecureResult<MlsCredentialBinding> {
    MlsCredentialBinding::from_local_certificate(
        identity.certificate(),
        &identity.mls_leaf_public_key(),
        current_slot,
    )
}

#[cfg(all(test, feature = "openmls-provider"))]
mod tests {
    mod replay_window_tests;
    use super::*;
    use crate::secure_communication::identity::provision_first_device;
    use crate::secure_communication::limits::MAX_SESSION_SNAPSHOT_BYTES;
    use crate::secure_communication::{
        MemoryCommunicationStorage, MlsSessionState, StorageCommitReceipt, StorageRootKey,
    };

    fn endpoint_pair() -> (Arc<DeviceIdentity>, Arc<DeviceIdentity>) {
        let (_, _, initiator) = provision_first_device(1, 100).unwrap();
        let (_, _, recipient) = provision_first_device(1, 100).unwrap();
        (Arc::new(initiator), Arc::new(recipient))
    }

    fn active_endpoint_pair_with_identities() -> (
        Arc<DeviceIdentity>,
        Arc<DeviceIdentity>,
        OpenMlsSession,
        OpenMlsSession,
    ) {
        let (initiator_identity, recipient_identity) = endpoint_pair();
        let generation = [0x71; 16];
        let mut initiator = OpenMlsSession::create_with_generation(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Initiator,
        )
        .unwrap();
        let mut recipient = OpenMlsSession::create_with_generation(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Recipient,
        )
        .unwrap();
        let (key_package, key_package_ref) = recipient.export_key_package().unwrap();
        let (bundle, _, _) = initiator
            .prepare_bootstrap(&key_package, [0x72; 16], key_package_ref)
            .unwrap();
        recipient.join_bootstrap(&bundle).unwrap();
        let (ack, digest, _) = recipient.prepare_bootstrap_ack().unwrap();
        recipient
            .confirm_bootstrap_ack_enqueued(digest, 11)
            .unwrap();
        initiator.receive_bootstrap_ack(&ack).unwrap();
        (initiator_identity, recipient_identity, initiator, recipient)
    }

    fn active_endpoint_pair() -> (OpenMlsSession, OpenMlsSession) {
        let (_, _, initiator, recipient) = active_endpoint_pair_with_identities();
        (initiator, recipient)
    }

    #[test]
    fn real_openmls_two_member_round_trip_and_commit_barrier() {
        let (initiator_identity, recipient_identity) = endpoint_pair();
        let generation = [0x41; 16];
        let mut initiator = OpenMlsSession::create_with_generation(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Initiator,
        )
        .unwrap();
        let mut recipient = OpenMlsSession::create_with_generation(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Recipient,
        )
        .unwrap();

        let (key_package, key_package_ref) = recipient.export_key_package().unwrap();
        assert_eq!(
            recipient.export_key_package(),
            Err(SecureCommunicationError::AlreadyConsumed),
            "a KeyPackage private bundle is strictly one-shot"
        );
        let (bundle, _digest, epoch) = initiator
            .prepare_bootstrap(&key_package, [0x42; 16], key_package_ref)
            .unwrap();
        assert_eq!(epoch, 1);
        recipient.join_bootstrap(&bundle).unwrap();
        assert_eq!(
            recipient.join_bootstrap(&bundle),
            Err(SecureCommunicationError::Conflict),
            "a Welcome cannot be consumed twice by one session"
        );
        let (bootstrap_ack, bootstrap_ack_digest, ack_epoch) =
            recipient.prepare_bootstrap_ack().unwrap();
        assert_eq!(ack_epoch, 1);
        // The recipient activates only after its exact ACK is durably queued.
        recipient
            .confirm_bootstrap_ack_enqueued(bootstrap_ack_digest, 11)
            .unwrap();
        initiator.receive_bootstrap_ack(&bootstrap_ack).unwrap();
        assert_eq!(initiator.state().bootstrap_digest(), None);
        assert_eq!(recipient.state().bootstrap_digest(), None);

        let wire = initiator.send_at(b"hello over real mls", 11).unwrap();
        assert_eq!(&*recipient.receive(&wire).unwrap(), b"hello over real mls");

        let (coordinator, follower) = if initiator.state().local_is_coordinator() {
            (&mut initiator, &mut recipient)
        } else {
            (&mut recipient, &mut initiator)
        };
        let (commit, commit_digest, commit_epoch) = coordinator.prepare_commit().unwrap();
        assert_eq!(commit_epoch, 1);
        // Preparing does not advance the provider or metadata. The exact
        // bytes must be durably queued before the explicit confirmation.
        assert_eq!(coordinator.epoch(), 1);
        coordinator
            .confirm_commit_enqueued(commit_digest, 12)
            .unwrap();
        assert_eq!(follower.receive_commit(&commit).unwrap(), 1);
        let (ack, ack_digest, ack_epoch) = follower.prepare_commit_ack().unwrap();
        assert_eq!(ack_epoch, 2);
        assert_eq!(follower.epoch(), 2);
        let mut wrong_ack_digest = ack_digest;
        wrong_ack_digest[0] ^= 1;
        assert_eq!(
            follower.confirm_commit_ack_enqueued(wrong_ack_digest, 13),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(follower.phase(), MlsSessionPhase::CommitAwaitingAck);
        follower
            .confirm_commit_ack_enqueued(ack_digest, 13)
            .unwrap();
        coordinator.acknowledge_commit(&ack).unwrap();
        assert_eq!(coordinator.epoch(), 2);
        assert_eq!(follower.epoch(), 2);

        let next = coordinator.send_at(b"post-commit", 13).unwrap();
        assert_eq!(&*follower.receive(&next).unwrap(), b"post-commit");
    }

    #[test]
    fn bootstrap_ack_is_role_bound_and_exactly_retriable() {
        let (initiator_identity, recipient_identity) = endpoint_pair();
        let generation = [0x51; 16];
        let mut initiator = OpenMlsSession::create_with_generation(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Initiator,
        )
        .unwrap();
        let mut recipient = OpenMlsSession::create_with_generation(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Recipient,
        )
        .unwrap();

        assert_eq!(
            initiator.prepare_bootstrap_ack(),
            Err(SecureCommunicationError::Conflict),
            "the initiator cannot originate the recipient ACK"
        );
        assert_eq!(
            recipient.prepare_bootstrap_ack(),
            Err(SecureCommunicationError::Conflict),
            "an unjoined recipient cannot encrypt an ACK"
        );

        let (key_package, key_package_ref) = recipient.export_key_package().unwrap();
        let (bundle, _, _) = initiator
            .prepare_bootstrap(&key_package, [0x52; 16], key_package_ref)
            .unwrap();
        recipient.join_bootstrap(&bundle).unwrap();
        let first = recipient.prepare_bootstrap_ack().unwrap();
        let retry = recipient.prepare_bootstrap_ack().unwrap();
        assert_eq!(first.0, retry.0);
        assert_eq!(first.1, retry.1);
        assert_eq!(recipient.phase(), MlsSessionPhase::BootstrapAwaitingAck);

        let mut wrong_digest = first.1;
        wrong_digest[0] ^= 1;
        assert_eq!(
            recipient.confirm_bootstrap_ack_enqueued(wrong_digest, 11),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(recipient.phase(), MlsSessionPhase::BootstrapAwaitingAck);
        recipient
            .confirm_bootstrap_ack_enqueued(first.1, 11)
            .unwrap();
        initiator.receive_bootstrap_ack(&first.0).unwrap();
        assert_eq!(initiator.phase(), MlsSessionPhase::Active);
        assert_eq!(recipient.phase(), MlsSessionPhase::Active);
    }

    #[test]
    fn welcome_burns_the_private_key_package_before_group_activation() {
        let (initiator_identity, recipient_identity) = endpoint_pair();
        let generation = [0x73; 16];
        let mut initiator = OpenMlsSession::create_with_generation(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Initiator,
        )
        .unwrap();
        let mut recipient = OpenMlsSession::create_with_generation(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            generation,
            10,
            1,
            SessionRole::Recipient,
        )
        .unwrap();
        let (key_package, key_package_ref) = recipient.export_key_package().unwrap();
        let (bundle, _, _) = initiator
            .prepare_bootstrap(&key_package, [0x74; 16], key_package_ref)
            .unwrap();
        recipient.join_bootstrap(&bundle).unwrap();
        let reference = recipient
            .orchestrator
            .provider_mut()
            .key_package_ref
            .clone()
            .expect("recipient package reference");
        assert!(
            recipient
                .orchestrator
                .provider_mut()
                .provider
                .storage()
                .key_package::<_, KeyPackageBundle>(&reference)
                .unwrap()
                .is_none()
        );
        // Replaying the same Welcome against the same provider cannot recover
        // the deleted private bundle. This is independent of the wrapper's
        // `group.is_some()` guard.
        let bundle = BootstrapBundleV1::decode(&bundle).unwrap();
        let incoming = MlsMessageIn::tls_deserialize_exact(bundle.welcome().as_bytes()).unwrap();
        let welcome = match incoming.extract() {
            MlsMessageBodyIn::Welcome(value) => value,
            _ => panic!("bootstrap did not contain a Welcome"),
        };
        assert!(
            StagedWelcome::new_from_welcome(
                &recipient.orchestrator.provider_mut().provider,
                &SessionProvider::<StrictOpenMlsProvider>::join_config(),
                welcome,
                None,
            )
            .is_err()
        );
    }

    #[test]
    fn authenticated_application_failure_freezes_the_real_openmls_session() {
        let (mut initiator, mut recipient) = active_endpoint_pair();
        let mut valid = initiator.send_at(b"authenticated payload", 11).unwrap();
        let last = valid.len() - 1;
        valid[last] ^= 0x80;
        assert_eq!(
            recipient.receive(&valid),
            Err(SecureCommunicationError::CryptoFailure)
        );
        assert_eq!(recipient.phase(), MlsSessionPhase::Frozen);
        assert_eq!(
            recipient.send_at(b"must remain stopped", 11),
            Err(SecureCommunicationError::Conflict)
        );
        assert_eq!(
            recipient.receive(&initiator.send_at(b"second payload", 11).unwrap()),
            Err(SecureCommunicationError::Conflict)
        );
    }

    #[test]
    fn encrypted_provider_snapshot_round_trips_an_active_pair() {
        let (initiator_identity, recipient_identity, initiator, recipient) =
            active_endpoint_pair_with_identities();
        let initiator_receipt = trusted_receipt_for(&initiator, 0x41);
        let recipient_receipt = trusted_receipt_for(&recipient, 0x42);
        let initiator_snapshot = initiator
            .export_provider_snapshot(&initiator_receipt)
            .unwrap();
        let recipient_snapshot = recipient
            .export_provider_snapshot(&recipient_receipt)
            .unwrap();
        assert!(initiator_snapshot.len() > MAX_SESSION_SNAPSHOT_BYTES);
        let initiator_meta = initiator.snapshot().unwrap();
        let recipient_meta = recipient.snapshot().unwrap();
        let restored_initiator = OpenMlsSession::restore_provider_snapshot(
            Arc::clone(&initiator_identity),
            &recipient_identity.certificate().encode().unwrap(),
            recipient_identity.mls_leaf_public_key(),
            recipient_identity.root_public_key(),
            None,
            20,
            SessionRole::Initiator,
            &initiator_meta,
            &initiator_receipt,
            initiator_snapshot.as_bytes(),
        )
        .unwrap();
        let mut restored_recipient = OpenMlsSession::restore_provider_snapshot(
            Arc::clone(&recipient_identity),
            &initiator_identity.certificate().encode().unwrap(),
            initiator_identity.mls_leaf_public_key(),
            initiator_identity.root_public_key(),
            None,
            20,
            SessionRole::Recipient,
            &recipient_meta,
            &recipient_receipt,
            recipient_snapshot.as_bytes(),
        )
        .unwrap();
        let mut restored_initiator = restored_initiator;
        let wire = restored_initiator
            .send_at(b"after provider restore", 11)
            .unwrap();
        assert_eq!(
            &*restored_recipient.receive(&wire).unwrap(),
            b"after provider restore"
        );
    }

    fn trusted_receipt_for(session: &OpenMlsSession, root_byte: u8) -> StorageCommitReceipt {
        let state = MlsSessionState::from_snapshot(session.snapshot().unwrap()).unwrap();
        let storage = MemoryCommunicationStorage::new(
            StorageRootKey::from_bytes([root_byte; 32]).unwrap(),
            state,
        )
        .unwrap();
        storage.current_receipt().unwrap()
    }
}
