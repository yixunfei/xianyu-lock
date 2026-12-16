use super::crypto::constant_time_equal;
use super::error::{SecureCommunicationError, SecureResult};
use super::identity::{DeviceCertificateV1, RootTrustAnchor};
use super::limits::{
    MAX_DEVICE_CERTIFICATE_BYTES, MAX_MLS_WIRE_BYTES, MLS_SUITE_ID, PUBLIC_KEY_BYTES,
};
use zeroize::Zeroizing;

/// Opaque MLS wire bytes. Phase 1 deliberately does not implement a second
/// home-grown group protocol when the approved OpenMLS toolchain is not yet
/// available in the product graph.
#[derive(Clone, Eq, PartialEq)]
pub struct MlsWireMessage(Zeroizing<Vec<u8>>);

impl MlsWireMessage {
    pub fn new(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_MLS_WIRE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl core::fmt::Debug for MlsWireMessage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsWireMessage")
            .field("length", &self.0.len())
            .finish()
    }
}

/// Opaque serialized MLS handshake bytes.  Welcome and Commit messages use a
/// larger budget than application ciphertext, but retain the same
/// zeroizing/opaque boundary.  The bytes are never parsed by the product
/// crate until the approved OpenMLS provider is injected.
#[derive(Clone, Eq, PartialEq)]
pub struct MlsHandshakeMessage(Zeroizing<Vec<u8>>);

impl MlsHandshakeMessage {
    pub fn new(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_MLS_WIRE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        Ok(Self(Zeroizing::new(bytes.to_vec())))
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.0
    }
}

impl core::fmt::Debug for MlsHandshakeMessage {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsHandshakeMessage")
            .field("length", &self.0.len())
            .finish()
    }
}

/// A product credential that has passed both the canonical certificate
/// checks and the MLS leaf-signing-key binding check.  Constructing this type
/// is the admission boundary used by a future OpenMLS adapter.
#[derive(Clone, Eq, PartialEq)]
pub struct MlsCredentialBinding {
    certificate: DeviceCertificateV1,
    canonical_identity: Zeroizing<Vec<u8>>,
    leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
}

impl core::fmt::Debug for MlsCredentialBinding {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsCredentialBinding")
            .field("certificate", &self.certificate)
            .field("identity_length", &self.canonical_identity.len())
            .field("leaf_signature_public_key", &"<redacted>")
            .finish()
    }
}

impl MlsCredentialBinding {
    /// Validates an MLS `BasicCredential` identity against a locally trusted
    /// root and optional authenticated predecessor.  The identity bytes must
    /// be the exact canonical `DeviceCertificateV1` encoding; re-encoding a
    /// decoded value is not accepted as a substitute for byte equality.
    pub fn validate_peer(
        identity_bytes: &[u8],
        leaf_signature_public_key: &[u8; PUBLIC_KEY_BYTES],
        current_slot: u64,
        trusted_root: &RootTrustAnchor,
        predecessor: Option<&DeviceCertificateV1>,
    ) -> SecureResult<Self> {
        if identity_bytes.is_empty() || identity_bytes.len() > MAX_DEVICE_CERTIFICATE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let certificate = DeviceCertificateV1::decode(identity_bytes)?;
        let canonical = certificate.encode()?;
        if canonical != identity_bytes {
            return Err(SecureCommunicationError::NonCanonical);
        }
        if certificate.suite_id != MLS_SUITE_ID {
            return Err(SecureCommunicationError::UnsupportedSuite);
        }
        certificate.verify_trusted_at(trusted_root, predecessor, current_slot)?;
        if !constant_time_equal(
            &certificate.mls_leaf_signature_public_key,
            leaf_signature_public_key,
        ) {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(Self {
            certificate,
            canonical_identity: Zeroizing::new(identity_bytes.to_vec()),
            leaf_signature_public_key: *leaf_signature_public_key,
        })
    }

    /// Local credentials are already rooted in the device object.  This
    /// constructor still verifies canonical encoding and the leaf-key binding
    /// so local and remote admission have the same invariant.
    pub fn from_local_certificate(
        certificate: &DeviceCertificateV1,
        leaf_signature_public_key: &[u8; PUBLIC_KEY_BYTES],
        current_slot: u64,
    ) -> SecureResult<Self> {
        let canonical_identity = certificate.encode()?;
        certificate.verify()?;
        if !certificate.valid_at(current_slot) {
            return Err(SecureCommunicationError::Expired);
        }
        if certificate.suite_id != MLS_SUITE_ID {
            return Err(SecureCommunicationError::UnsupportedSuite);
        }
        if !constant_time_equal(
            &certificate.mls_leaf_signature_public_key,
            leaf_signature_public_key,
        ) {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(Self {
            certificate: certificate.clone(),
            canonical_identity: Zeroizing::new(canonical_identity),
            leaf_signature_public_key: *leaf_signature_public_key,
        })
    }

    pub fn certificate(&self) -> &DeviceCertificateV1 {
        &self.certificate
    }

    pub fn canonical_identity(&self) -> &[u8] {
        &self.canonical_identity
    }

    pub fn leaf_signature_public_key(&self) -> &[u8; PUBLIC_KEY_BYTES] {
        &self.leaf_signature_public_key
    }

    pub fn certificate_hash(&self) -> SecureResult<[u8; 32]> {
        self.certificate.canonical_hash()
    }
}

/// Adapter contract reserved for the OpenMLS integration phase. No default
/// implementation is provided, so an unavailable provider cannot silently
/// downgrade to unauthenticated application encryption.
pub trait MlsProvider {
    type Error;

    /// Identifies an authenticated application ciphertext that this provider
    /// has already admitted. Replay is non-fatal and must not be collapsed
    /// into a cryptographic failure that freezes the session.
    fn is_replay_error(error: &Self::Error) -> bool;

    fn encrypt_application(&mut self, plaintext: &[u8]) -> Result<MlsWireMessage, Self::Error>;
    fn decrypt_application(
        &mut self,
        message: &MlsWireMessage,
    ) -> Result<Zeroizing<Vec<u8>>, Self::Error>;
}

/// Provider-produced result for creating a two-member group.  The provider
/// is responsible for authenticating the bytes and computing the transcript
/// hash; the product state machine only admits the bounded, typed result.
#[derive(Clone, Eq, PartialEq)]
pub struct MlsBootstrapOutput {
    welcome: MlsHandshakeMessage,
    epoch: u64,
    transcript_hash: [u8; 32],
}

impl core::fmt::Debug for MlsBootstrapOutput {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("MlsBootstrapOutput")
            .field("welcome", &self.welcome)
            .field("epoch", &self.epoch)
            .field("transcript_hash", &"<redacted>")
            .finish()
    }
}

impl MlsBootstrapOutput {
    pub fn new(
        welcome: MlsHandshakeMessage,
        epoch: u64,
        transcript_hash: [u8; 32],
    ) -> SecureResult<Self> {
        if transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            welcome,
            epoch,
            transcript_hash,
        })
    }

    pub fn welcome(&self) -> &MlsHandshakeMessage {
        &self.welcome
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }

    pub(crate) fn validate(&self) -> SecureResult {
        if self.welcome.as_bytes().is_empty() || self.transcript_hash.iter().all(|byte| *byte == 0)
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(())
    }
}

/// Provider evidence returned after a recipient has consumed a Welcome and
/// its corresponding Commit.  Keeping the transcript fact separate from the
/// opaque wire bytes lets the product state machine bind the acknowledgement
/// barrier without parsing provider-specific MLS structures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlsBootstrapJoinOutput {
    epoch: u64,
    transcript_hash: [u8; 32],
}

impl MlsBootstrapJoinOutput {
    pub fn new(epoch: u64, transcript_hash: [u8; 32]) -> SecureResult<Self> {
        if transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            epoch,
            transcript_hash,
        })
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }
}

/// Provider-produced evidence after processing or merging a Commit.  The
/// `next_epoch` value must be exactly one greater than the state machine's
/// authenticated epoch before the transition is published.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MlsCommitOutput {
    next_epoch: u64,
    transcript_hash: [u8; 32],
}

impl MlsCommitOutput {
    pub fn new(next_epoch: u64, transcript_hash: [u8; 32]) -> SecureResult<Self> {
        if transcript_hash.iter().all(|byte| *byte == 0) {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(Self {
            next_epoch,
            transcript_hash,
        })
    }

    pub fn next_epoch(&self) -> u64 {
        self.next_epoch
    }

    pub fn transcript_hash(&self) -> [u8; 32] {
        self.transcript_hash
    }
}

/// The only production-facing integration point for OpenMLS.  No default
/// implementation exists: until a provider passes the toolchain, storage,
/// target and audit gates, the capability remains unavailable and callers
/// must not fall back to another protocol.
pub trait MlsSessionProvider: MlsProvider {
    fn create_two_member_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        peer_key_package: &[u8],
    ) -> SecureResult<MlsBootstrapOutput>;

    fn join_two_member_bootstrap(
        &mut self,
        local: &MlsCredentialBinding,
        welcome: &MlsHandshakeMessage,
    ) -> SecureResult<MlsBootstrapJoinOutput>;

    fn prepare_self_update(&mut self) -> SecureResult<MlsHandshakeMessage>;

    fn process_remote_commit(
        &mut self,
        commit: &MlsHandshakeMessage,
    ) -> SecureResult<MlsCommitOutput>;

    fn merge_local_commit(&mut self) -> SecureResult<MlsCommitOutput>;

    fn export_epoch_secret(
        &mut self,
        label: &[u8],
        context: &[u8],
        length: usize,
    ) -> SecureResult<Zeroizing<Vec<u8>>>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::identity::provision_fixed_first_device;

    #[test]
    fn handshake_bytes_have_a_separate_bounded_budget() {
        assert!(MlsHandshakeMessage::new(&[1]).is_ok());
        assert_eq!(
            MlsHandshakeMessage::new(&vec![0; MAX_MLS_WIRE_BYTES + 1]),
            Err(SecureCommunicationError::InvalidLength)
        );
        assert_eq!(
            MlsWireMessage::new(&vec![0; MAX_MLS_WIRE_BYTES + 1]),
            Err(SecureCommunicationError::InvalidLength)
        );
    }

    #[test]
    fn local_and_trusted_peer_credentials_require_the_same_leaf_binding() {
        let (_, _, device) =
            provision_fixed_first_device([71; 32], [72; 32], [73; 32], [74; 16], 1, 100).unwrap();
        let local = MlsCredentialBinding::from_local_certificate(
            device.certificate(),
            &device.mls_leaf_public_key(),
            10,
        )
        .unwrap();
        let anchor = RootTrustAnchor::new(device.root_public_key()).unwrap();
        let encoded = device.certificate().encode().unwrap();
        let peer = MlsCredentialBinding::validate_peer(
            &encoded,
            &device.mls_leaf_public_key(),
            10,
            &anchor,
            None,
        )
        .unwrap();
        assert_eq!(
            local.certificate_hash().unwrap(),
            peer.certificate_hash().unwrap()
        );
        assert_eq!(
            MlsCredentialBinding::from_local_certificate(
                device.certificate(),
                &device.mls_leaf_public_key(),
                100,
            ),
            Err(SecureCommunicationError::Expired)
        );
    }
}
