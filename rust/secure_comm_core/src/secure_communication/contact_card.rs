use ed25519_dalek::{Signature, Verifier, VerifyingKey};

use super::codec::{Reader, Writer, nonzero_id};
use super::crypto::{DOMAIN_CONTACT_CARD, compute_key_package_ref, random_array, sha256};
use super::error::{SecureCommunicationError, SecureResult};
use super::identity::{DeviceCertificateV1, DeviceIdentity};
use super::limits::{
    KEY_PACKAGE_REF_BYTES, MAX_KEY_PACKAGE_BYTES, MLS_SUITE_ID, PROTOCOL_MAJOR, SIGNATURE_BYTES,
    WIRE_FORMAT_VERSION_U16,
};

const CARD_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;
const CARD_TYPE: u8 = 3;
const MAX_CARD_BYTES: usize = 128 * 1024;
const MAX_CARD_ENTRIES: usize = 8;
const MAX_CERTIFICATE_BYTES: usize = 512;

#[derive(Clone, Eq, PartialEq)]
pub struct PublicKeyPackageEntryV1 {
    pub key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
    pub bootstrap_inbox_secret: [u8; 32],
    pub key_package: Vec<u8>,
}

impl core::fmt::Debug for PublicKeyPackageEntryV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicKeyPackageEntryV1")
            .field("key_package_bytes", &self.key_package.len())
            .finish_non_exhaustive()
    }
}

impl PublicKeyPackageEntryV1 {
    /// Reconstructs the same public route seed after native recovery without
    /// retaining a second secret store. The signature preimage has its own
    /// domain and is never exported; the derived seed is public card data.
    pub fn for_local_card(
        identity: &DeviceIdentity,
        card_id: [u8; 16],
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        key_package: &[u8],
    ) -> SecureResult<Self> {
        nonzero_id(&card_id)?;
        if compute_key_package_ref(key_package)? != key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        let mut input = card_id.to_vec();
        input.extend_from_slice(&key_package_ref);
        let bootstrap_inbox_secret = sha256(&identity.sign_device(
            b"cvt.secure-comm/public-card-route-seed/v1",
            CARD_TYPE,
            &input,
        ));
        Ok(Self {
            key_package_ref,
            bootstrap_inbox_secret,
            key_package: key_package.to_vec(),
        })
    }

    /// Stable public entry identity used by the native one-time ledger.
    pub fn entry_id(&self, card_id: [u8; 16]) -> SecureResult<[u8; 16]> {
        nonzero_id(&card_id)?;
        let mut input = b"cvt.secure-comm/public-card-entry/v1".to_vec();
        input.extend_from_slice(&card_id);
        input.extend_from_slice(&self.key_package_ref);
        let mut result = [0; 16];
        result.copy_from_slice(&sha256(&input)[..16]);
        nonzero_id(&result)?;
        Ok(result)
    }

    pub fn bootstrap_material(&self, card_id: [u8; 16]) -> SecureResult<super::BootstrapMaterial> {
        super::BootstrapMaterial::derive(
            &self.bootstrap_inbox_secret,
            &self.entry_id(card_id)?,
            &self.key_package_ref,
        )
    }

    pub fn new(
        key_package_ref: [u8; KEY_PACKAGE_REF_BYTES],
        key_package: &[u8],
    ) -> SecureResult<Self> {
        nonzero_id(&key_package_ref)?;
        if key_package.is_empty() || key_package.len() > MAX_KEY_PACKAGE_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        if compute_key_package_ref(key_package)? != key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(Self {
            key_package_ref,
            bootstrap_inbox_secret: random_array()?,
            key_package: key_package.to_vec(),
        })
    }

    fn write(&self, writer: &mut Writer) -> SecureResult {
        writer.put_fixed(&self.key_package_ref)?;
        writer.put_fixed(&self.bootstrap_inbox_secret)?;
        writer.put_vec(&self.key_package, MAX_KEY_PACKAGE_BYTES)
    }

    fn read(reader: &mut Reader<'_>) -> SecureResult<Self> {
        let value = Self {
            key_package_ref: reader.fixed()?,
            bootstrap_inbox_secret: reader.fixed()?,
            key_package: reader.vec(MAX_KEY_PACKAGE_BYTES)?,
        };
        nonzero_id(&value.key_package_ref)?;
        if value.bootstrap_inbox_secret.iter().all(|byte| *byte == 0)
            || value.key_package.is_empty()
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        if compute_key_package_ref(&value.key_package)? != value.key_package_ref {
            return Err(SecureCommunicationError::AuthenticationFailed);
        }
        Ok(value)
    }
}

#[derive(Clone, Eq, PartialEq)]
pub struct PublicContactCardV1 {
    pub card_id: [u8; 16],
    pub created_slot: u64,
    pub expires_slot: u64,
    pub suite_id: u16,
    pub device_certificate: Vec<u8>,
    pub entries: Vec<PublicKeyPackageEntryV1>,
    pub signature: [u8; SIGNATURE_BYTES],
}

impl core::fmt::Debug for PublicContactCardV1 {
    fn fmt(&self, formatter: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        formatter
            .debug_struct("PublicContactCardV1")
            .field("created_slot", &self.created_slot)
            .field("expires_slot", &self.expires_slot)
            .field("suite_id", &self.suite_id)
            .field("entry_count", &self.entries.len())
            .finish_non_exhaustive()
    }
}

impl PublicContactCardV1 {
    /// Exact public-card proof for the native pairing confirmation pipeline.
    /// This signature check never promotes the card root into a trust anchor.
    pub fn pairing_entry_envelope(&self, entry_id: [u8; 16]) -> SecureResult<Vec<u8>> {
        super::invitation::PairingInvitationV1::from_public_card(self, entry_id)?.encode()
    }
    pub fn create(
        identity: &DeviceIdentity,
        created_slot: u64,
        expires_slot: u64,
        entries: Vec<PublicKeyPackageEntryV1>,
    ) -> SecureResult<Self> {
        Self::create_for_id(
            identity,
            random_array()?,
            created_slot,
            expires_slot,
            entries,
        )
    }

    /// Signs a publication under its persisted id. Native recovery can rebuild
    /// identical public bytes; the durable ledger rejects id/reference reuse.
    pub fn create_for_id(
        identity: &DeviceIdentity,
        card_id: [u8; 16],
        created_slot: u64,
        expires_slot: u64,
        entries: Vec<PublicKeyPackageEntryV1>,
    ) -> SecureResult<Self> {
        if created_slot >= expires_slot
            || !identity.certificate().valid_at(created_slot)
            || !identity
                .certificate()
                .valid_at(expires_slot.saturating_sub(1))
            || entries.is_empty()
            || entries.len() > MAX_CARD_ENTRIES
        {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut value = Self {
            card_id,
            created_slot,
            expires_slot,
            suite_id: MLS_SUITE_ID,
            device_certificate: identity.certificate().encode()?,
            entries,
            signature: [0_u8; SIGNATURE_BYTES],
        };
        value.validate_shape()?;
        value.signature =
            identity.sign_device(DOMAIN_CONTACT_CARD, CARD_TYPE, &value.unsigned_bytes()?);
        Ok(value)
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_CARD_BYTES);
        self.write_unsigned(&mut writer)?;
        writer.put_fixed(&self.signature)?;
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CARD_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != CARD_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let card_id = reader.fixed()?;
        let created_slot = reader.u64()?;
        let expires_slot = reader.u64()?;
        let suite_id = reader.u16()?;
        let device_certificate = reader.vec(MAX_CERTIFICATE_BYTES)?;
        let entry_count = reader.u8()? as usize;
        if entry_count == 0 || entry_count > MAX_CARD_ENTRIES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut entries = Vec::with_capacity(entry_count);
        for _ in 0..entry_count {
            entries.push(PublicKeyPackageEntryV1::read(&mut reader)?);
        }
        let value = Self {
            card_id,
            created_slot,
            expires_slot,
            suite_id,
            device_certificate,
            entries,
            signature: reader.fixed()?,
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    pub fn verify(&self) -> SecureResult<DeviceCertificateV1> {
        self.validate_shape()?;
        let certificate = DeviceCertificateV1::decode(&self.device_certificate)?;
        certificate.verify()?;
        if certificate.suite_id != self.suite_id {
            return Err(SecureCommunicationError::UnsupportedSuite);
        }
        let key = VerifyingKey::from_bytes(&certificate.device_signing_public_key)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        let signature = Signature::from_bytes(&self.signature);
        let unsigned = self.unsigned_bytes()?;
        let mut input = Vec::with_capacity(DOMAIN_CONTACT_CARD.len() + 5 + unsigned.len());
        input.extend_from_slice(DOMAIN_CONTACT_CARD);
        input.extend_from_slice(&PROTOCOL_MAJOR.to_be_bytes());
        input.push(CARD_TYPE);
        input.extend_from_slice(&unsigned);
        key.verify(&input, &signature)
            .map_err(|_| SecureCommunicationError::SignatureInvalid)?;
        if !certificate.valid_at(self.created_slot)
            || !certificate.valid_at(self.expires_slot.saturating_sub(1))
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        Ok(certificate)
    }

    pub fn verify_at(&self, current_slot: u64) -> SecureResult<DeviceCertificateV1> {
        let certificate = self.verify()?;
        if self.is_expired(current_slot) || current_slot < self.created_slot {
            return Err(SecureCommunicationError::Expired);
        }
        Ok(certificate)
    }

    pub fn is_expired(&self, current_slot: u64) -> bool {
        current_slot >= self.expires_slot
    }

    pub fn unsigned_bytes(&self) -> SecureResult<Vec<u8>> {
        let mut writer = Writer::new(MAX_CARD_BYTES);
        self.write_unsigned(&mut writer)?;
        Ok(writer.finish())
    }

    fn write_unsigned(&self, writer: &mut Writer) -> SecureResult {
        writer.put_u16(CARD_SCHEMA_VERSION)?;
        writer.put_fixed(&self.card_id)?;
        writer.put_u64(self.created_slot)?;
        writer.put_u64(self.expires_slot)?;
        writer.put_u16(self.suite_id)?;
        writer.put_vec(&self.device_certificate, MAX_CERTIFICATE_BYTES)?;
        writer.put_u8(self.entries.len() as u8)?;
        for entry in &self.entries {
            entry.write(writer)?;
        }
        Ok(())
    }

    fn validate_shape(&self) -> SecureResult {
        nonzero_id(&self.card_id)?;
        if self.created_slot >= self.expires_slot
            || self.suite_id != MLS_SUITE_ID
            || self.device_certificate.is_empty()
            || self.device_certificate.len() > MAX_CERTIFICATE_BYTES
            || self.entries.is_empty()
            || self.entries.len() > MAX_CARD_ENTRIES
        {
            return Err(SecureCommunicationError::InvalidParameter);
        }
        let mut previous = None;
        for entry in &self.entries {
            if let Some(previous) = previous
                && previous >= entry.key_package_ref
            {
                return Err(SecureCommunicationError::NonCanonical);
            }
            previous = Some(entry.key_package_ref);
            if entry.key_package.is_empty()
                || entry.key_package.len() > MAX_KEY_PACKAGE_BYTES
                || entry.bootstrap_inbox_secret.iter().all(|byte| *byte == 0)
            {
                return Err(SecureCommunicationError::InvalidParameter);
            }
            if compute_key_package_ref(&entry.key_package)? != entry.key_package_ref {
                return Err(SecureCommunicationError::AuthenticationFailed);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::identity::provision_fixed_first_device;

    #[test]
    fn native_publication_rebuilds_exact_signed_card_and_distinct_routes() {
        let identity = provision_fixed_first_device([11; 32], [12; 32], [13; 32], [14; 16], 1, 100)
            .unwrap()
            .2;
        let reference = compute_key_package_ref(b"package").unwrap();
        let first =
            PublicKeyPackageEntryV1::for_local_card(&identity, [1; 16], reference, b"package")
                .unwrap();
        let recovered =
            PublicKeyPackageEntryV1::for_local_card(&identity, [1; 16], reference, b"package")
                .unwrap();
        let rotated =
            PublicKeyPackageEntryV1::for_local_card(&identity, [2; 16], reference, b"package")
                .unwrap();
        assert_eq!(first, recovered);
        assert_ne!(
            first.entry_id([1; 16]).unwrap(),
            rotated.entry_id([2; 16]).unwrap()
        );
        assert_ne!(
            first.bootstrap_material([1; 16]).unwrap().route_tag,
            rotated.bootstrap_material([2; 16]).unwrap().route_tag
        );
        let card =
            PublicContactCardV1::create_for_id(&identity, [1; 16], 2, 50, vec![first]).unwrap();
        let recovered =
            PublicContactCardV1::create_for_id(&identity, [1; 16], 2, 50, vec![recovered]).unwrap();
        assert_eq!(card.encode().unwrap(), recovered.encode().unwrap());
        recovered.verify_at(3).unwrap();
    }

    #[test]
    fn public_card_requires_sorted_entries_and_verifies() {
        let identity = provision_fixed_first_device([21; 32], [22; 32], [23; 32], [24; 16], 1, 100)
            .unwrap()
            .2;
        let first =
            PublicKeyPackageEntryV1::new(compute_key_package_ref(b"a").unwrap(), b"a").unwrap();
        let second =
            PublicKeyPackageEntryV1::new(compute_key_package_ref(b"b").unwrap(), b"b").unwrap();
        let (sorted_first, sorted_second) = if first.key_package_ref < second.key_package_ref {
            (first.clone(), second.clone())
        } else {
            (second.clone(), first.clone())
        };
        let card = PublicContactCardV1::create(&identity, 2, 50, vec![sorted_first, sorted_second])
            .unwrap();
        card.verify().unwrap();
        let decoded = PublicContactCardV1::decode(&card.encode().unwrap()).unwrap();
        assert_eq!(decoded, card);
        let (unsorted_first, unsorted_second) = if first.key_package_ref < second.key_package_ref {
            (second, first)
        } else {
            (first, second)
        };
        assert_eq!(
            PublicContactCardV1::create(&identity, 2, 50, vec![unsorted_first, unsorted_second]),
            Err(SecureCommunicationError::NonCanonical)
        );
        assert_eq!(card.verify_at(50), Err(SecureCommunicationError::Expired));
    }
}
