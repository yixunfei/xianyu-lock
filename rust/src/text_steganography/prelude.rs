//! Stable cover binding and the public seed prelude for authenticated sessions.
//!
//! The binding is derived from the canonical form of the complete carrier batch. Surface
//! variants therefore do not change it, while adding, removing, or changing a carrier does.
//! A fresh 200-bit seed is carried in five fixed-width 40-bit rank windows and is used to derive
//! the payload context. Its first 192 bits form the XChaCha20-Poly1305 nonce; the final byte keeps
//! the fifth rank uniform and is bound into `rho`. The public encoder is the only production path
//! that creates a seed; deterministic injection is kept crate-private for test vectors.

use std::fmt;

use getrandom::getrandom;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[cfg(test)]
use super::operation::NoopOperationControl;
use super::operation::{OperationControl, OperationPhase};
use super::resource::Resource;
use super::rewrite::{CarrierError, RewriteModel};
use super::session::{DocumentSamplingKey, MAX_CARRIERS_PER_BATCH};

pub(crate) const PRELUDE_WINDOW_CARRIERS: usize = 512;
pub(crate) const FRAME_NONCE_BYTES: usize = 24;
pub(crate) const PRELUDE_SEED_BYTES: usize = 25;
pub(crate) const RANK_BYTES: usize = 5;
pub(crate) const PRELUDE_BLOCKS: usize = PRELUDE_SEED_BYTES / RANK_BYTES;
pub(crate) const RANK_CANDIDATES: u64 = 1_u64 << (RANK_BYTES * 8);

const BINDING_DOMAIN: &[u8] = b"cvt/text-steganography/document-binding/v1\0";
const RHO_DOMAIN: &[u8] = b"cvt/text-steganography/rho/v1\0";
const PRELUDE_KEY_DOMAIN: &[u8] = b"cvt/text-steganography/prelude-key/v1\0";
const PAYLOAD_BINDING_DOMAIN: &[u8] = b"cvt/text-steganography/payload-binding/v1\0";

#[derive(Zeroize, ZeroizeOnDrop, PartialEq, Eq)]
pub(crate) struct DocumentContext {
    pub(crate) binding: [u8; 32],
    pub(crate) seed: [u8; PRELUDE_SEED_BYTES],
    pub(crate) rho: [u8; 32],
}

impl DocumentContext {
    pub(crate) fn frame_nonce(&self) -> &[u8; FRAME_NONCE_BYTES] {
        self.seed[..FRAME_NONCE_BYTES]
            .try_into()
            .expect("frame nonce length is fixed by the prelude constants")
    }
}

impl fmt::Debug for DocumentContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DocumentContext")
            .field("binding", &"[REDACTED]")
            .field("seed", &"[REDACTED]")
            .field("rho", &"[REDACTED]")
            .finish()
    }
}

#[cfg(test)]
pub(crate) fn derive_document_binding(
    resource: &Resource<'_>,
    carriers: &[String],
) -> Result<[u8; 32], PreludeError> {
    derive_document_binding_with_control(resource, carriers, &NoopOperationControl)
}

pub(crate) fn derive_document_binding_with_control(
    resource: &Resource<'_>,
    carriers: &[String],
    control: &dyn OperationControl,
) -> Result<[u8; 32], PreludeError> {
    if carriers.is_empty() || carriers.len() > MAX_CARRIERS_PER_BATCH {
        return Err(PreludeError::CarrierCount);
    }
    let model = RewriteModel::new(resource.clone());
    let mut digest = Sha256::new();
    digest.update(BINDING_DOMAIN);
    append_field(&mut digest, resource.profile_id().as_bytes());
    append_field(&mut digest, resource.policy_id().as_bytes());
    digest.update(resource.sha256());
    digest.update((carriers.len() as u64).to_le_bytes());
    for (index, carrier) in carriers.iter().enumerate() {
        control
            .checkpoint(OperationPhase::Binding, index, carriers.len())
            .map_err(|_| PreludeError::Cancelled)?;
        let parsed = model
            .parse(carrier)
            .map_err(|error| PreludeError::Carrier { index, error })?;
        append_field(&mut digest, parsed.canonical.as_bytes());
    }
    control
        .checkpoint(OperationPhase::Binding, carriers.len(), carriers.len())
        .map_err(|_| PreludeError::Cancelled)?;
    Ok(digest.finalize().into())
}

pub(crate) fn context_from_seed(
    binding: [u8; 32],
    seed: [u8; PRELUDE_SEED_BYTES],
) -> DocumentContext {
    let mut digest = Sha256::new();
    digest.update(RHO_DOMAIN);
    digest.update(binding);
    digest.update(seed);
    let rho: [u8; 32] = digest.finalize().into();
    DocumentContext { binding, seed, rho }
}

pub(crate) fn fresh_seed() -> Result<[u8; PRELUDE_SEED_BYTES], PreludeError> {
    let mut seed = [0_u8; PRELUDE_SEED_BYTES];
    getrandom(&mut seed).map_err(|_| PreludeError::Randomness)?;
    Ok(seed)
}

pub(crate) fn derive_prelude_key(
    master_key: &[u8; 32],
    resource: &Resource<'_>,
    binding: &[u8; 32],
) -> Result<DocumentSamplingKey, PreludeError> {
    let mut scoped_binding = [0_u8; 32];
    let mut digest = Sha256::new();
    digest.update(PRELUDE_KEY_DOMAIN);
    digest.update(binding);
    scoped_binding.copy_from_slice(&digest.finalize());
    DocumentSamplingKey::derive(master_key, &scoped_binding, resource)
        .map_err(|_| PreludeError::KeyDerivation)
}

pub(crate) fn derive_payload_key(
    master_key: &[u8; 32],
    resource: &Resource<'_>,
    context: &DocumentContext,
) -> Result<DocumentSamplingKey, PreludeError> {
    let binding = payload_binding(context);
    DocumentSamplingKey::derive(master_key, &binding, resource)
        .map_err(|_| PreludeError::KeyDerivation)
}

pub(crate) fn payload_binding(context: &DocumentContext) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(PAYLOAD_BINDING_DOMAIN);
    digest.update(context.binding);
    digest.update(context.rho);
    digest.finalize().into()
}

fn append_field(digest: &mut Sha256, value: &[u8]) {
    digest.update((value.len() as u32).to_le_bytes());
    digest.update(value);
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PreludeError {
    Cancelled,
    CarrierCount,
    Carrier { index: usize, error: CarrierError },
    KeyDerivation,
    Randomness,
    SessionInvariant,
}

impl fmt::Display for PreludeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Cancelled => formatter.write_str("prelude operation was cancelled"),
            Self::Carrier { index, error } => {
                write!(formatter, "carrier {index} is invalid: {error}")
            }
            Self::CarrierCount => formatter.write_str("carrier count is outside the session bound"),
            Self::KeyDerivation => formatter.write_str("prelude key derivation failed"),
            Self::Randomness => formatter.write_str("secure prelude seed generation failed"),
            Self::SessionInvariant => formatter.write_str("prelude session invariant failed"),
        }
    }
}

impl std::error::Error for PreludeError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn carriers() -> Vec<String> {
        (0..3)
            .map(|index| format!("fix(api): 修复 API边界第{index}项"))
            .collect()
    }

    #[test]
    fn binding_ignores_surface_variants_but_binds_batch_shape() {
        let resource = Resource::bundled().unwrap();
        let original = carriers();
        let mut surface = original.clone();
        surface[0] = "fix(api): 修复 API边界第0项。".to_owned();
        assert_eq!(
            derive_document_binding(&resource, &original).unwrap(),
            derive_document_binding(&resource, &surface).unwrap()
        );
        surface.push("fix(api): 修复 API边界第3项".to_owned());
        assert_ne!(
            derive_document_binding(&resource, &original).unwrap(),
            derive_document_binding(&resource, &surface).unwrap()
        );
    }

    #[test]
    fn context_changes_with_seed_and_is_architecture_neutral() {
        let seed = [0x22; PRELUDE_SEED_BYTES];
        let context = context_from_seed([0x11; 32], seed);
        assert_eq!(context, context_from_seed([0x11; 32], seed));
        let mut alternate_seed = seed;
        alternate_seed[PRELUDE_SEED_BYTES - 1] ^= 1;
        let alternate = context_from_seed([0x11; 32], alternate_seed);
        assert_eq!(context.frame_nonce(), alternate.frame_nonce());
        assert_ne!(context.rho, alternate.rho);
    }
}
