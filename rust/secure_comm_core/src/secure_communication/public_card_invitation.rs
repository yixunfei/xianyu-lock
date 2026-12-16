//! A signed public-card entry is a distinct pairing proof. It reuses the
//! native confirmation/admission pipeline without pretending that its card
//! signature is a private invitation signature.

use super::*;
use crate::secure_communication::PublicContactCardV1;

pub(super) const MAGIC: &[u8; 8] = b"CVTPCP01";

impl PairingInvitationV1 {
    pub(crate) fn from_public_card(
        card: &PublicContactCardV1,
        entry_id: [u8; 16],
    ) -> SecureResult<Self> {
        card.verify()?;
        let entry = card
            .entries
            .iter()
            .find(|entry| entry.entry_id(card.card_id).ok() == Some(entry_id))
            .ok_or(SecureCommunicationError::NotFound)?;
        let mut writer = Writer::new(MAX_INVITATION_BYTES);
        writer.put_fixed(MAGIC)?;
        writer.put_fixed(&entry_id)?;
        writer.put_vec(&card.encode()?, MAX_INVITATION_BYTES - 28)?;
        let value = Self {
            invitation_id: entry_id,
            created_slot: card.created_slot,
            expires_slot: card.expires_slot,
            suite_id: card.suite_id,
            capabilities: 0,
            key_package_ref: entry.key_package_ref,
            bootstrap_inbox_secret: entry.bootstrap_inbox_secret,
            key_package: entry.key_package.clone(),
            transport_offer: Vec::new(),
            device_certificate: card.device_certificate.clone(),
            signature: card.signature,
            public_card_proof: Some(writer.finish()),
        };
        value.validate_shape()?;
        Ok(value)
    }

    pub(super) fn decode_public_card(bytes: &[u8]) -> SecureResult<Self> {
        let mut reader = Reader::new(bytes);
        if reader.fixed::<8>()? != *MAGIC {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let entry_id = reader.fixed()?;
        let card = PublicContactCardV1::decode(&reader.vec(MAX_INVITATION_BYTES - 28)?)?;
        reader.finish()?;
        let value = Self::from_public_card(&card, entry_id)?;
        if value.public_card_proof.as_deref() != Some(bytes) {
            return Err(SecureCommunicationError::NonCanonical);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::{PublicKeyPackageEntryV1, provision_first_device};

    #[test]
    fn public_card_proof_preserves_exact_entry_and_still_requires_trusted_root() {
        let identity = provision_first_device(1, 100).unwrap().2;
        let reference = compute_key_package_ref(b"package").unwrap();
        let entry =
            PublicKeyPackageEntryV1::for_local_card(&identity, [1; 16], reference, b"package")
                .unwrap();
        let id = entry.entry_id([1; 16]).unwrap();
        let card =
            PublicContactCardV1::create_for_id(&identity, [1; 16], 2, 40, vec![entry]).unwrap();
        let proof = PairingInvitationV1::from_public_card(&card, id).unwrap();
        let recovered = PairingInvitationV1::decode(&proof.encode().unwrap()).unwrap();
        assert_eq!(proof, recovered);
        assert_eq!(proof.invitation_id(), id);
        assert_eq!(proof.key_package_ref(), reference);
        let wrong = RootTrustAnchor::from_trusted_public_key([9; 32]).unwrap();
        assert!(proof.verify_at_trusted(3, &wrong, None).is_err());
        let trusted = RootTrustAnchor::from_trusted_public_key(identity.root_public_key()).unwrap();
        proof.verify_at_trusted(3, &trusted, None).unwrap();
        let mut tampered = proof.encode().unwrap();
        tampered[10] ^= 1;
        assert!(PairingInvitationV1::decode(&tampered).is_err());
    }
}
