//! Opt-in OpenMLS provider and product credential adapter.
//!
//! This module is deliberately feature gated.  The default product graph has
//! no OpenMLS implementation and therefore cannot accidentally advertise a
//! session capability.  The provider below is an in-memory candidate: a
//! durable, platform-bound storage implementation remains a separate release
//! gate.

mod admission;
mod crypto;
mod hpke;
pub mod memory_storage;
mod random;
mod runtime_snapshot;
mod signer;
mod snapshot;

pub use crypto::{MAX_CRYPTO_INPUT_BYTES, MAX_HKDF_OUTPUT_BYTES, StrictCrypto};
pub use random::{EntropyError, EntropySource, MAX_RANDOM_BYTES, SystemEntropy};
pub use runtime_snapshot::{
    MAX_OPENMLS_RUNTIME_SNAPSHOT_BYTES, OpenMlsRuntimeSnapshot, OpenMlsSessionDurableState,
};
pub use signer::MlsDeviceSigner;
pub use snapshot::{MAX_PROVIDER_SNAPSHOT_BYTES, OpenMlsProviderSnapshot};

pub(crate) use admission::{ValidatedPairingAdmission, validate_pairing_invitation};

use memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;

/// OpenMLS provider with the fixed product ciphersuite and bounded crypto
/// primitives.  `MemoryStorage` is intentionally visible in the type so a
/// caller cannot mistake this candidate for crash-durable session state.
#[derive(Debug, Default)]
pub struct StrictOpenMlsProvider {
    crypto: StrictCrypto,
    storage: MemoryStorage,
}

impl StrictOpenMlsProvider {
    pub fn new() -> Self {
        Self::default()
    }

    /// Rehydrates a provider from a previously authenticated candidate
    /// snapshot. The storage remains an explicit `MemoryStorage`, so this
    /// constructor cannot be mistaken for a crash-durable backend.
    pub(crate) fn from_storage(storage: MemoryStorage) -> Self {
        Self {
            crypto: StrictCrypto::default(),
            storage,
        }
    }
}

impl OpenMlsProvider for StrictOpenMlsProvider {
    type CryptoProvider = StrictCrypto;
    type RandProvider = StrictCrypto;
    type StorageProvider = MemoryStorage;

    fn storage(&self) -> &Self::StorageProvider {
        &self.storage
    }

    fn crypto(&self) -> &Self::CryptoProvider {
        &self.crypto
    }

    fn rand(&self) -> &Self::RandProvider {
        &self.crypto
    }
}

mod session;
pub use session::{OpenMlsSession, OpenMlsSessionError, REQUIRED_CIPHERSUITE, SessionRole};
pub use session::{discard_local_key_package, publish_local_key_package, verify_local_key_package};
