//! Narrow secret-bearing bridge for the product native ABI.

use zeroize::Zeroizing;

use super::crypto::constant_time_equal;
use super::error::SecureResult;
use super::identity::{DeviceCertificateV1, DeviceIdentity, RootTrustAnchor};
use super::invitation::PairingInvitationV1;
use super::limits::KEY_PACKAGE_REF_BYTES;

pub struct NativeInvitationInspection {
    pub certificate: DeviceCertificateV1,
    pub invitation_id: [u8; 16],
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    pub key_package_hash: [u8; 32],
}

pub fn create_encoded_pairing_invitation(
    identity: &DeviceIdentity,
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    key_package: &[u8],
    created_slot: u64,
    expires_slot: u64,
    capabilities: u64,
    transport_offer: &[u8],
) -> SecureResult<Zeroizing<Vec<u8>>> {
    let invitation = PairingInvitationV1::create(
        identity,
        key_package_ref,
        key_package,
        created_slot,
        expires_slot,
        capabilities,
        transport_offer,
    )?;
    invitation.encode().map(Zeroizing::new)
}

pub fn inspect_encoded_pairing_invitation(
    encoded: &[u8],
    current_slot: u64,
) -> SecureResult<NativeInvitationInspection> {
    let invitation = PairingInvitationV1::decode(encoded)?;
    let certificate = invitation.verify_at(current_slot)?;
    Ok(NativeInvitationInspection {
        certificate,
        invitation_id: invitation.invitation_id(),
        key_package_ref: invitation.key_package_ref(),
        key_package_hash: invitation.key_package_hash(),
    })
}

/// Performs the explicit trusted admission needed before an invitation can
/// be used to bootstrap an MLS session. The root key must have come from the
/// caller's local trust store; bytes carried by the invitation are never
/// promoted into a trust anchor. The expected leaf key is supplied by the
/// provider boundary and must match the certificate exactly.
pub fn inspect_encoded_pairing_invitation_trusted(
    encoded: &[u8],
    current_slot: u64,
    trusted_root_public_key: [u8; 32],
    predecessor_certificate: Option<&[u8]>,
    expected_mls_leaf_signature_public_key: [u8; 32],
) -> SecureResult<NativeInvitationInspection> {
    let invitation = PairingInvitationV1::decode(encoded)?;
    let trusted_root = RootTrustAnchor::new(trusted_root_public_key)?;
    let predecessor = predecessor_certificate
        .map(DeviceCertificateV1::decode)
        .transpose()?;
    let certificate =
        invitation.verify_at_trusted(current_slot, &trusted_root, predecessor.as_ref())?;
    if !constant_time_equal(
        &certificate.mls_leaf_signature_public_key,
        &expected_mls_leaf_signature_public_key,
    ) {
        return Err(super::error::SecureCommunicationError::AuthenticationFailed);
    }
    Ok(NativeInvitationInspection {
        certificate,
        invitation_id: invitation.invitation_id(),
        key_package_ref: invitation.key_package_ref(),
        key_package_hash: invitation.key_package_hash(),
    })
}
