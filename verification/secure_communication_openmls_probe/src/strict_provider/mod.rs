//! Fixed-suite cryptographic boundary for the isolated OpenMLS candidate.

mod crypto;
mod hpke;
mod random;
mod signer;

pub use crypto::{MAX_CRYPTO_INPUT_BYTES, MAX_HKDF_OUTPUT_BYTES, StrictCrypto};
pub use random::{EntropyError, EntropySource, MAX_RANDOM_BYTES, SystemEntropy};
pub use signer::StrictSigner;

use openmls_memory_storage::MemoryStorage;
use openmls_traits::OpenMlsProvider;

/// In-memory provider used by the protocol probe. Durable storage remains a
/// separate release gate.
#[derive(Debug, Default)]
pub struct StrictOpenMlsProvider {
    crypto: StrictCrypto,
    storage: MemoryStorage,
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
