use cipher_vault_secure_comm_lan::direct::DirectOffer;
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{NativeError, NativeResult};
use crate::secure_communication::lan_ffi::backend::map_error;
use crate::secure_communication::{DeviceIdentity, TrustedPeerContext};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SignedOffer {
    transport: DirectOffer,
    generation: [u8; 16],
    sender: [u8; 32],
    recipient: [u8; 32],
    signature: Vec<u8>,
}

impl SignedOffer {
    pub fn sign(
        transport: DirectOffer,
        generation: [u8; 16],
        identity: &DeviceIdentity,
        peer: &TrustedPeerContext,
    ) -> NativeResult<Vec<u8>> {
        let mut value = Self {
            transport,
            generation,
            sender: identity.mls_leaf_public_key(),
            recipient: peer.binding().leaf_signature_public_key(),
            signature: Vec::new(),
        };
        value.signature = identity.sign_mls(&value.signing_bytes()?).to_vec();
        serde_json::to_vec(&value).map_err(|_| NativeError::InvalidParameter)
    }

    pub fn verify(
        bytes: &[u8],
        generation: &[u8; 16],
        identity: &DeviceIdentity,
        peer: &TrustedPeerContext,
    ) -> NativeResult<DirectOffer> {
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| NativeError::InvalidParameter)?;
        value.verify_binding(
            generation,
            &identity.mls_leaf_public_key(),
            &peer.binding().leaf_signature_public_key(),
        )?;
        Ok(value.transport)
    }

    fn verify_binding(
        &self,
        generation: &[u8; 16],
        local: &[u8; 32],
        peer: &[u8; 32],
    ) -> NativeResult {
        if &self.generation != generation || &self.sender != peer || &self.recipient != local {
            return Err(NativeError::AuthenticationFailed);
        }
        let signature = Signature::from_slice(&self.signature)
            .map_err(|_| NativeError::AuthenticationFailed)?;
        VerifyingKey::from_bytes(peer)
            .map_err(|_| NativeError::AuthenticationFailed)?
            .verify_strict(&self.signing_bytes()?, &signature)
            .map_err(|_| NativeError::AuthenticationFailed)
    }

    fn signing_bytes(&self) -> NativeResult<Vec<u8>> {
        let mut bytes = b"cvt/communication/direct-offer/v1\0".to_vec();
        bytes.extend_from_slice(&self.generation);
        bytes.extend_from_slice(&self.sender);
        bytes.extend_from_slice(&self.recipient);
        bytes.extend_from_slice(&self.transport.encode().map_err(map_error)?);
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{Engine, engine::general_purpose::URL_SAFE};
    use cipher_vault_secure_comm_lan::direct::{
        CandidateKind, DirectCandidate, ice::IceCredentials,
    };
    use ed25519_dalek::{Signer, SigningKey};
    #[test]
    fn signed_offer_rejects_route_identity_and_session_substitution() {
        let key = SigningKey::from_bytes(&[17; 32]);
        let generation = [18; 16];
        let local = [19; 32];
        let peer = key.verifying_key().to_bytes();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut offer = SignedOffer {
            transport: DirectOffer {
                protocol: "cvt-direct-quic/1".into(),
                candidates: vec![
                    DirectCandidate {
                        kind: CandidateKind::Configured,
                        address: "8.8.8.8:4433".parse().unwrap(),
                    },
                    DirectCandidate {
                        kind: CandidateKind::ServerReflexive,
                        address: "1.1.1.1:4433".parse().unwrap(),
                    },
                ],
                ice: IceCredentials::new("peer-a", "password-for-peer-a").unwrap(),
                certificate: URL_SAFE.encode([1; 64]),
                expires: now + 60,
            },
            generation,
            sender: peer,
            recipient: local,
            signature: vec![],
        };
        offer.signature = key
            .sign(&offer.signing_bytes().unwrap())
            .to_bytes()
            .to_vec();
        assert!(offer.verify_binding(&generation, &local, &peer).is_ok());
        assert!(offer.verify_binding(&[20; 16], &local, &peer).is_err());
        assert!(offer.verify_binding(&generation, &[20; 32], &peer).is_err());
        assert!(
            offer
                .verify_binding(&generation, &local, &[20; 32])
                .is_err()
        );
        let candidate = offer.transport.candidates.pop().unwrap();
        assert!(offer.verify_binding(&generation, &local, &peer).is_err());
        offer.transport.candidates.push(candidate);
        assert!(offer.verify_binding(&generation, &local, &peer).is_ok());
        offer.transport.candidates[1].address = "9.9.9.9:4433".parse().unwrap();
        assert!(offer.verify_binding(&generation, &local, &peer).is_err());
    }
}
