//! OpenMLS-backed validation for a private pairing invitation.

use openmls::credentials::BasicCredential;
use openmls::prelude::{KeyPackageIn, ProtocolVersion};
use openmls_traits::OpenMlsProvider as _;
use tls_codec::Deserialize as _;

use crate::secure_communication::crypto::{constant_time_equal, sha256};
use crate::secure_communication::error::{SecureCommunicationError, SecureResult};
use crate::secure_communication::identity::{DeviceCertificateV1, RootTrustAnchor};
use crate::secure_communication::invitation::PairingInvitationV1;
use crate::secure_communication::limits::{KEY_PACKAGE_REF_BYTES, PUBLIC_KEY_BYTES};

use super::{REQUIRED_CIPHERSUITE, StrictOpenMlsProvider};

pub(crate) struct ValidatedPairingAdmission {
    pub(crate) certificate: DeviceCertificateV1,
    pub(crate) certificate_bytes: Vec<u8>,
    pub(crate) leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES],
    pub(crate) key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    pub(crate) key_package_hash: [u8; 32],
}

/// Validates both trust lineage and the exact credential carried by the real
/// OpenMLS KeyPackage. A structurally valid invitation cannot manufacture the
/// MLS-leaf binding returned by this function.
pub(crate) fn validate_pairing_invitation(
    invitation: &PairingInvitationV1,
    current_slot: u64,
    trusted_root: &RootTrustAnchor,
    predecessor: Option<&DeviceCertificateV1>,
) -> SecureResult<ValidatedPairingAdmission> {
    let certificate = invitation.verify_at_trusted(current_slot, trusted_root, predecessor)?;
    let certificate_bytes = certificate.encode()?;
    if certificate_bytes != invitation.device_certificate_bytes() {
        return Err(SecureCommunicationError::NonCanonical);
    }

    let provider = StrictOpenMlsProvider::new();
    let incoming = KeyPackageIn::tls_deserialize_exact(invitation.key_package())
        .map_err(|_| SecureCommunicationError::NonCanonical)?;
    let package = incoming
        .validate(provider.crypto(), ProtocolVersion::Mls10)
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
    if package.ciphersuite() != REQUIRED_CIPHERSUITE {
        return Err(SecureCommunicationError::UnsupportedSuite);
    }
    let credential = BasicCredential::try_from(package.leaf_node().credential().clone())
        .map_err(|_| SecureCommunicationError::AuthenticationFailed)?;
    if credential.identity() != certificate_bytes {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let leaf_signature_public_key: [u8; PUBLIC_KEY_BYTES] = package
        .leaf_node()
        .signature_key()
        .as_slice()
        .try_into()
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    if !constant_time_equal(
        &leaf_signature_public_key,
        &certificate.mls_leaf_signature_public_key,
    ) {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }
    let key_package_ref: [u8; KEY_PACKAGE_REF_BYTES] = package
        .hash_ref(provider.crypto())
        .map_err(|_| SecureCommunicationError::CryptoFailure)?
        .as_slice()
        .try_into()
        .map_err(|_| SecureCommunicationError::InvalidLength)?;
    if !constant_time_equal(&key_package_ref, &invitation.key_package_ref()) {
        return Err(SecureCommunicationError::AuthenticationFailed);
    }

    Ok(ValidatedPairingAdmission {
        certificate,
        certificate_bytes,
        leaf_signature_public_key,
        key_package_ref,
        key_package_hash: sha256(invitation.key_package()),
    })
}
