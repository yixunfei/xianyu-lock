use openmls_traits::random::OpenMlsRand;
use thiserror::Error;
use zeroize::Zeroize;

use super::StrictCrypto;

/// Upper bound for one randomness request from OpenMLS.
pub const MAX_RANDOM_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum EntropyError {
    #[error("randomness request exceeds the provider limit")]
    RequestTooLarge,
    #[error("the operating system entropy source is unavailable")]
    Unavailable,
}

/// Injectable entropy boundary. Production construction uses only
/// [`SystemEntropy`]; injection exists so failure behavior can be verified.
pub trait EntropySource: std::fmt::Debug + Send + Sync {
    fn fill(&self, destination: &mut [u8]) -> Result<(), EntropyError>;
}

#[derive(Clone, Copy, Debug, Default)]
pub struct SystemEntropy;

impl EntropySource for SystemEntropy {
    fn fill(&self, destination: &mut [u8]) -> Result<(), EntropyError> {
        getrandom_mls::fill(destination).map_err(|_| EntropyError::Unavailable)
    }
}

pub(crate) fn fill_entropy(
    source: &impl EntropySource,
    destination: &mut [u8],
) -> Result<(), EntropyError> {
    if destination.len() > MAX_RANDOM_BYTES {
        destination.zeroize();
        return Err(EntropyError::RequestTooLarge);
    }
    if let Err(error) = source.fill(destination) {
        destination.zeroize();
        return Err(error);
    }
    Ok(())
}

impl<E: EntropySource> OpenMlsRand for StrictCrypto<E> {
    type Error = EntropyError;

    fn random_array<const N: usize>(&self) -> Result<[u8; N], Self::Error> {
        let mut output = [0u8; N];
        fill_entropy(self.entropy(), &mut output)?;
        Ok(output)
    }

    fn random_vec(&self, len: usize) -> Result<Vec<u8>, Self::Error> {
        if len > MAX_RANDOM_BYTES {
            return Err(EntropyError::RequestTooLarge);
        }
        let mut output = vec![0u8; len];
        fill_entropy(self.entropy(), &mut output)?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug)]
    struct FailingEntropy;

    impl EntropySource for FailingEntropy {
        fn fill(&self, destination: &mut [u8]) -> Result<(), EntropyError> {
            destination.fill(0xa5);
            Err(EntropyError::Unavailable)
        }
    }

    #[test]
    fn failed_entropy_is_zeroized_and_reported() {
        let mut destination = [0x5a; 32];
        let error = fill_entropy(&FailingEntropy, &mut destination).unwrap_err();
        assert_eq!(error, EntropyError::Unavailable);
        assert_eq!(destination, [0; 32]);
    }

    #[test]
    fn oversized_random_request_is_rejected_before_allocation() {
        let crypto = StrictCrypto::new(SystemEntropy);
        assert_eq!(
            crypto.random_vec(MAX_RANDOM_BYTES + 1),
            Err(EntropyError::RequestTooLarge)
        );
    }
}
