use std::sync::Arc;

use openmls_traits::signatures::{Signer, SignerError};
use openmls_traits::types::SignatureScheme;

use crate::secure_communication::DeviceIdentity;

/// OpenMLS signer backed directly by the product-owned device identity.
///
/// Unlike the probe signer, this type never owns or serializes an MLS private
/// seed.  Every signature request is delegated to `DeviceIdentity`, whose
/// Rust-owned key boundary returns only the fixed-size signature.
#[derive(Clone)]
pub struct MlsDeviceSigner {
    identity: Arc<DeviceIdentity>,
    public: [u8; ed25519_dalek::PUBLIC_KEY_LENGTH],
}

impl MlsDeviceSigner {
    pub fn new(identity: Arc<DeviceIdentity>) -> Self {
        let public = identity.mls_leaf_public_key();
        Self { identity, public }
    }

    pub const fn public(&self) -> &[u8; ed25519_dalek::PUBLIC_KEY_LENGTH] {
        &self.public
    }
}

impl Signer for MlsDeviceSigner {
    fn sign(&self, payload: &[u8]) -> Result<Vec<u8>, SignerError> {
        Ok(self.identity.sign_mls(payload).to_vec())
    }

    fn signature_scheme(&self) -> SignatureScheme {
        SignatureScheme::ED25519
    }
}

impl std::fmt::Debug for MlsDeviceSigner {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("MlsDeviceSigner")
            .field("public", &self.public)
            .finish()
    }
}
