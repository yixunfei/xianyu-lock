// A one-time invitation may never outlive a seven-day exchange window.
const MAX_INVITATION_VALIDITY_SLOTS: u64 = 7 * 24 * 60;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use zeroize::{Zeroize, Zeroizing};

use super::capsule::BootstrapMaterial;
use super::codec::{Reader, Writer, nonzero_id};
#[cfg(any(test, feature = "native-adapter"))]
use super::crypto::random_array;
use super::crypto::{DOMAIN_INVITATION, compute_key_package_ref};
use super::error::{SecureCommunicationError, SecureResult};
#[cfg(any(test, feature = "native-adapter"))]
use super::identity::DeviceIdentity;
use super::identity::{DeviceCertificateV1, RootTrustAnchor};
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_DEVICE_CERTIFICATE_BYTES, MAX_INVITATION_BYTES,
    MAX_KEY_PACKAGE_BYTES, MAX_QR_INVITATION_BYTES, MAX_TRANSPORT_OFFER_BYTES, MLS_SUITE_ID,
    PROTOCOL_MAJOR, SIGNATURE_BYTES, WIRE_FORMAT_VERSION_U16,
};

const INVITATION_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const INVITATION_TYPE: u8 = 2;
const MAX_CERTIFICATE_BYTES: usize = MAX_DEVICE_CERTIFICATE_BYTES;
#[allow(dead_code)]
const TEXT_PREFIX: &str = "cvt1.";
// No invitation capability has passed the product's end-to-end review yet.
// Keeping this allow-list explicit prevents a signed but unsupported bit from
// being interpreted as permission by a later adapter.
const SUPPORTED_INVITATION_CAPABILITIES: u64 = 0;

#[path = "public_card_invitation.rs"]
mod public_card;

#[derive(Eq, PartialEq)]
pub struct PairingInvitationV1 {
    invitation_id: [u8; 16],
    created_slot: u64,
    expires_slot: u64,
    suite_id: u16,
    capabilities: u64,
    key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    bootstrap_inbox_secret: [u8; 32],
    key_package: Vec<u8>,
    transport_offer: Vec<u8>,
    device_certificate: Vec<u8>,
    signature: [u8; SIGNATURE_BYTES],
    public_card_proof: Option<Vec<u8>>,
}

impl Drop for PairingInvitationV1 {
    fn drop(&mut self) {
        self.bootstrap_inbox_secret.zeroize();
        // Key package and transport/certificate bytes can contain sensitive
        // metadata and are frequently copied during decode/verification.
        // Wipe their backing allocations before they are released as well.
        self.key_package.zeroize();
        self.transport_offer.zeroize();
        self.device_certificate.zeroize();
        if let Some(proof) = &mut self.public_card_proof {
            proof.zeroize();
        }
    }
}

impl core::fmt::Debug for PairingInvitationV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PairingInvitationV1")
            .field("created_slot", &self.created_slot)
            .field("expires_slot", &self.expires_slot)
            .field("suite_id", &self.suite_id)
            .field("key_package_bytes", &self.key_package.len())
            .field("transport_offer_bytes", &self.transport_offer.len())
            .field("certificate_bytes", &self.device_certificate.len())
            .finish_non_exhaustive()
    }
}

impl PairingInvitationV1 {
    #[allow(dead_code)]
    pub(crate) fn is_public_card_entry(&self) -> bool {
        self.public_card_proof.is_some()
    }

    #[cfg(any(test, feature = "native-adapter"))]
    pub(crate) fn create(
        identity: &DeviceIdentity,
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        key_package: &[u8],
        created_slot: u64,
        expires_slot: u64,
        capabilities: u64,
        transport_offer: &[u8],
    ) -> SecureResult<Self> {
        nonzero_id(&key_package_ref)?;
        if capabilities & !SUPPORTED_INVITATION_CAPABILITIES != 0 {
            return Err(SecureCommunicationError::UnsupportedValue);
        }
        if expires_slot <= created_slot
            || expires_slot - created_slot > MAX_INVITATION_VALIDITY_SLOTS
            || !identity.certificate().valid_at(created_slot)
            || !identity
                .certificate()
                .valid_at(expires_slot.saturating_sub(1))
            || key_package.is_empty()
            || key_package.len() > MAX_KEY_PACKAGE_BYTES
            || transport_offer.len() > MAX_TRANSPORT_OFFER_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if compute_key_package_ref(key_package)? != key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let mut value = Self {
            invitation_id: random_array()?,
            created_slot,
            expires_slot,
            suite_id: MLS_SUITE_ID,
            capabilities,
            key_package_ref,
            bootstrap_inbox_secret: random_array()?,
            key_package: key_package.to_vec(),
            transport_offer: transport_offer.to_vec(),
            device_certificate: identity.certificate().encode()?,
            signature: [0_u8; SIGNATURE_BYTES],
            public_card_proof: None,
        };
        let unsigned = Zeroizing::new(value.unsigned_bytes()?);
        value.signature = identity.sign_device(DOMAIN_INVITATION, INVITATION_TYPE, &unsigned);
        value.validate_shape()?;
        Ok(value)
    }

    pub(crate) fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        if let Some(proof) = &self.public_card_proof {
            return Ok(proof.clone());
        }
        let mut writer = Writer::new(MAX_INVITATION_BYTES);
        self.write_unsigned(&mut writer)?;
        writer.put_fixed(&self.signature)?;
        Ok(writer.finish())
    }

    /// Decodes an invitation for fuzzing and structural diagnostics. Product
    /// activation must keep the returned secret-bearing value inside this
    /// crate and use the authenticated FFI/use-case boundary.
    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_INVITATION_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if bytes.starts_with(public_card::MAGIC) {
            return Self::decode_public_card(bytes);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != INVITATION_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let value = Self {
            invitation_id: reader.fixed()?,
            created_slot: reader.u64()?,
            expires_slot: reader.u64()?,
            suite_id: reader.u16()?,
            capabilities: reader.u64()?,
            key_package_ref: reader.fixed()?,
            bootstrap_inbox_secret: reader.fixed()?,
            key_package: reader.vec(MAX_KEY_PACKAGE_BYTES)?,
            transport_offer: reader.vec(MAX_TRANSPORT_OFFER_BYTES)?,
            device_certificate: reader.vec(MAX_CERTIFICATE_BYTES)?,
            signature: reader.fixed()?,
            public_card_proof: None,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    pub(crate) fn verify(&self) -> SecureResult<DeviceCertificateV1> {
        self.validate_shape()?;
        if let Some(proof) = &self.public_card_proof {
            let reconstructed = Self::decode_public_card(proof)?;
            if *self != reconstructed {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
            return DeviceCertificateV1::decode(&self.device_certificate);
        }
        let certificate = DeviceCertificateV1::decode(&self.device_certificate)?;
        certificate.verify()?;
        if certificate.suite_id != self.suite_id {
            return Err(SecureCommunicationError::UnsupportedSuite);
        }
        let key = VerifyingKey::from_bytes(&certificate.device_signing_public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        let signature = Signature::from_bytes(&self.signature);
        let unsigned = Zeroizing::new(self.unsigned_bytes()?);
        let mut input = Vec::with_capacity(DOMAIN_INVITATION.len() + 5 + unsigned.len());
        input.extend_from_slice(DOMAIN_INVITATION);
        input.extend_from_slice(&PROTOCOL_MAJOR.to_be_bytes());
        input.push(INVITATION_TYPE);
        input.extend_from_slice(&unsigned);
        key.verify(&input, &signature)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        if !certificate.valid_at(self.created_slot)
            || !certificate.valid_at(self.expires_slot.saturating_sub(1))
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if compute_key_package_ref(&self.key_package)? != self.key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(certificate)
    }

    /// Verifies an invitation against a locally trusted root and, for a
    /// rotated device certificate, its authenticated predecessor.  The
    /// structural `verify_at` method intentionally remains available for
    /// untrusted preview/diagnostics, but it must not be used for activation.
    #[allow(dead_code)]
    pub(crate) fn verify_at_trusted(
        &self,
        current_slot: u64,
        trusted_root: &RootTrustAnchor,
        predecessor: Option<&DeviceCertificateV1>,
    ) -> SecureResult<DeviceCertificateV1> {
        let certificate = self.verify_at(current_slot)?;
        certificate.verify_trusted_at(trusted_root, predecessor, current_slot)?;
        Ok(certificate)
    }

    /// Verifies the signature chain and applies the caller's trusted coarse
    /// time policy. The clock only gates admission; it never authenticates the
    /// invitation.
    pub(crate) fn verify_at(&self, current_slot: u64) -> SecureResult<DeviceCertificateV1> {
        let certificate = self.verify()?;
        if self.is_expired(current_slot) || current_slot < self.created_slot {
            return Err(SecureCommunicationError::Expired);
        }
        Ok(certificate)
    }

    pub(crate) fn is_expired(&self, current_slot: u64) -> bool {
        current_slot >= self.expires_slot
    }

    #[allow(dead_code)]
    pub(crate) fn to_qr_text(&self) -> SecureResult<String> {
        let encoded = URL_SAFE_NO_PAD.encode(self.encode()?);
        let text = format!("{TEXT_PREFIX}{encoded}");
        if text.len() > MAX_QR_INVITATION_BYTES {
            return Err(SecureCommunicationError::CapacityExceeded);
        }
        Ok(text)
    }

    #[allow(dead_code)]
    pub(crate) fn from_qr_text(text: &str) -> SecureResult<Self> {
        let encoded = text
            .strip_prefix(TEXT_PREFIX)
            .ok_or(SecureCommunicationError::NonCanonical)?;
        // The limit applies to the complete textual carrier, including the
        // version prefix.  Keeping one definition avoids accepting values
        // that the encoder would reject.
        if encoded.is_empty()
            || encoded
                .len()
                .checked_add(TEXT_PREFIX.len())
                .ok_or(SecureCommunicationError::InvalidLength)?
                > MAX_QR_INVITATION_BYTES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let bytes = URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| SecureCommunicationError::NonCanonical)?;
        Self::decode(&bytes)
    }

    pub(crate) fn unsigned_bytes(&self) -> SecureResult<Vec<u8>> {
        let mut writer = Writer::new(MAX_INVITATION_BYTES);
        self.write_unsigned(&mut writer)?;
        Ok(writer.finish())
    }

    fn write_unsigned(&self, writer: &mut Writer) -> SecureResult {
        writer.put_u16(INVITATION_SCHEMA_VERSION)?;
        writer.put_fixed(&self.invitation_id)?;
        writer.put_u64(self.created_slot)?;
        writer.put_u64(self.expires_slot)?;
        writer.put_u16(self.suite_id)?;
        writer.put_u64(self.capabilities)?;
        writer.put_fixed(&self.key_package_ref)?;
        writer.put_fixed(&self.bootstrap_inbox_secret)?;
        writer.put_vec(&self.key_package, MAX_KEY_PACKAGE_BYTES)?;
        writer.put_vec(&self.transport_offer, MAX_TRANSPORT_OFFER_BYTES)?;
        writer.put_vec(&self.device_certificate, MAX_CERTIFICATE_BYTES)
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.invitation_id)?;
        nonzero_id(&self.key_package_ref)?;
        if self.bootstrap_inbox_secret.iter().all(|byte| *byte == 0)
            || self.created_slot >= self.expires_slot
            || self.expires_slot - self.created_slot > MAX_INVITATION_VALIDITY_SLOTS
            || self.suite_id != MLS_SUITE_ID
            || self.capabilities & !SUPPORTED_INVITATION_CAPABILITIES != 0
            || self.key_package.is_empty()
            || self.key_package.len() > MAX_KEY_PACKAGE_BYTES
            || self.transport_offer.len() > MAX_TRANSPORT_OFFER_BYTES
            || self.device_certificate.is_empty()
            || self.device_certificate.len() > MAX_CERTIFICATE_BYTES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if compute_key_package_ref(&self.key_package)? != self.key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(())
    }

    pub(crate) fn invitation_id(&self) -> [u8; 16] {
        self.invitation_id
    }

    pub(crate) fn key_package_ref(&self) -> [u8; KEY_PACKAGE_REF_BYTES] {
        self.key_package_ref
    }

    pub(crate) fn key_package(&self) -> &[u8] {
        &self.key_package
    }

    #[cfg(feature = "openmls-provider")]
    pub(crate) fn device_certificate_bytes(&self) -> &[u8] {
        &self.device_certificate
    }

    #[cfg(feature = "native-adapter")]
    pub(crate) fn key_package_hash(&self) -> [u8; 32] {
        super::crypto::sha256(&self.key_package)
    }

    /// Derives the one-time bootstrap capability without exposing the
    /// invitation secret to callers.  The returned capability remains bound
    /// to this invitation id and KeyPackage reference and is consumed by the
    /// atomic bootstrap enqueue operation.
    pub(crate) fn bootstrap_material(&self) -> SecureResult<BootstrapMaterial> {
        BootstrapMaterial::derive(
            &self.bootstrap_inbox_secret,
            &self.invitation_id,
            &self.key_package_ref,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::identity::provision_fixed_first_device;

    #[test]
    fn invitation_round_trip_and_qr_wrapper_are_canonical() {
        let identity = provision_fixed_first_device([1; 32], [2; 32], [3; 32], [4; 16], 10, 100)
            .unwrap()
            .2;
        let key_package = b"opaque-key-package";
        let invitation = PairingInvitationV1::create(
            &identity,
            compute_key_package_ref(key_package).unwrap(),
            key_package,
            20,
            40,
            0,
            b"offer",
        )
        .unwrap();
        invitation.verify().unwrap();
        let text = invitation.to_qr_text().unwrap();
        assert_eq!(
            PairingInvitationV1::from_qr_text(&text).unwrap(),
            invitation
        );
    }

    #[test]
    fn invitation_signature_and_trailing_bytes_are_rejected() {
        let identity = provision_fixed_first_device([11; 32], [12; 32], [13; 32], [14; 16], 1, 100)
            .unwrap()
            .2;
        let key_package = b"package";
        let invitation = PairingInvitationV1::create(
            &identity,
            compute_key_package_ref(key_package).unwrap(),
            key_package,
            2,
            3,
            0,
            &[],
        )
        .unwrap();
        let mut bytes = invitation.encode().unwrap();
        let signature_offset = bytes.len() - 1;
        bytes[signature_offset] ^= 1;
        assert_eq!(
            PairingInvitationV1::decode(&bytes).unwrap().verify(),
            Err(SecureCommunicationError::SignatureInvalid)
        );
        let mut with_trailing = invitation.encode().unwrap();
        with_trailing.push(0);
        assert_eq!(
            PairingInvitationV1::decode(&with_trailing),
            Err(SecureCommunicationError::NonCanonical)
        );
    }

    #[test]
    fn invitation_time_policy_and_certificate_window_fail_closed() {
        let identity = provision_fixed_first_device([21; 32], [22; 32], [23; 32], [24; 16], 10, 50)
            .unwrap()
            .2;
        let key_package = b"package";
        let invitation = PairingInvitationV1::create(
            &identity,
            compute_key_package_ref(key_package).unwrap(),
            key_package,
            20,
            40,
            0,
            &[],
        )
        .unwrap();
        invitation.verify_at(20).unwrap();
        assert_eq!(
            invitation.verify_at(40),
            Err(SecureCommunicationError::Expired)
        );
        assert_eq!(
            PairingInvitationV1::create(
                &identity,
                compute_key_package_ref(key_package).unwrap(),
                key_package,
                20,
                60,
                0,
                &[],
            ),
            Err(SecureCommunicationError::InvalidLength)
        );
    }

    #[test]
    fn key_package_reference_must_match_the_exact_package_bytes() {
        let identity = provision_fixed_first_device([51; 32], [52; 32], [53; 32], [54; 16], 1, 100)
            .unwrap()
            .2;
        assert_eq!(
            PairingInvitationV1::create(
                &identity,
                [9; KEY_PACKAGE_REF_BYTES],
                b"package",
                2,
                50,
                0,
                &[],
            ),
            Err(SecureCommunicationError::AuthenticationFailed)
        );
    }

    #[test]
    fn invitation_validity_bound_is_enforced_on_create_and_decode() {
        let end = 10 + MAX_INVITATION_VALIDITY_SLOTS;
        let identity = provision_fixed_first_device([61; 32], [62; 32], [63; 32], [64; 16], 1, end + 10)
            .unwrap().2;
        let package = b"package";
        let reference = compute_key_package_ref(package).unwrap();
        let invitation = PairingInvitationV1::create(&identity, reference, package, 10, end, 0, &[]).unwrap();
        let mut encoded = invitation.encode().unwrap();
        assert_eq!(PairingInvitationV1::decode(&encoded).unwrap(), invitation);
        assert!(PairingInvitationV1::create(&identity, reference, package, 10, end + 1, 0, &[]).is_err());
        // schema u16, invitation ID [16], created u64, expires u64.
        encoded[26..34].copy_from_slice(&(end + 1).to_be_bytes());
        assert!(PairingInvitationV1::decode(&encoded).is_err());
        encoded[26..34].copy_from_slice(&u64::MAX.to_be_bytes());
        assert!(PairingInvitationV1::decode(&encoded).is_err());
    }

    #[test]
    fn unsupported_capability_bits_fail_closed_before_signing() {
        let identity = provision_fixed_first_device([61; 32], [62; 32], [63; 32], [64; 16], 1, 100)
            .unwrap()
            .2;
        let key_package = b"package";
        assert_eq!(
            PairingInvitationV1::create(
                &identity,
                compute_key_package_ref(key_package).unwrap(),
                key_package,
                2,
                50,
                1,
                &[],
            ),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }
}
