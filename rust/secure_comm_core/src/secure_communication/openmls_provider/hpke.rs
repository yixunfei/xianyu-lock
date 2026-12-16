use std::panic::{AssertUnwindSafe, catch_unwind, panic_any, resume_unwind};

use hpke_mls::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable,
    aead::{AeadCtxS, ChaCha20Poly1305},
    kdf::HkdfSha256,
    kem::X25519HkdfSha256,
    rand_core::{Infallible, TryCryptoRng, TryRng},
};
use openmls_traits::types::{
    CryptoError, ExporterSecret, HpkeAeadType, HpkeCiphertext, HpkeConfig, HpkeKdfType,
    HpkeKemType, HpkeKeyPair,
};
use zeroize::Zeroizing;

use super::{EntropySource, MAX_CRYPTO_INPUT_BYTES, random::fill_entropy};

type Kem = X25519HkdfSha256;
type Kdf = HkdfSha256;
type Aead = ChaCha20Poly1305;
type PublicKey = <Kem as KemTrait>::PublicKey;
type PrivateKey = <Kem as KemTrait>::PrivateKey;
type EncapsulatedKey = <Kem as KemTrait>::EncappedKey;
type SenderContext = AeadCtxS<Aead, Kdf, Kem>;

const HPKE_EPHEMERAL_ENTROPY_BYTES: usize = 32;
const MAX_HPKE_INFO_BYTES: usize = (u16::MAX as usize) - 5;
pub(crate) const MAX_HPKE_EXPORTER_BYTES: usize = 255 * 32;

pub(crate) fn seal(
    entropy: &impl EntropySource,
    config: HpkeConfig,
    public_key: &[u8],
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeCiphertext, CryptoError> {
    validate_config(&config)?;
    validate_info(info)?;
    validate_inputs(&[aad, plaintext])?;
    let public_key = parse_public_key(public_key)?;
    let (encapsulated_key, mut context) = setup_sender(entropy, &public_key, info)?;
    let ciphertext = context
        .seal(plaintext, aad)
        .map_err(|_| CryptoError::HpkeEncryptionError)?;
    Ok(HpkeCiphertext {
        kem_output: encapsulated_key.to_bytes().as_slice().into(),
        ciphertext: ciphertext.into(),
    })
}

pub(crate) fn open(
    config: HpkeConfig,
    input: &HpkeCiphertext,
    private_key: &[u8],
    info: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    validate_config(&config)?;
    validate_info(info)?;
    validate_inputs(&[aad, input.ciphertext.as_slice()])?;
    let private_key = parse_private_key(private_key)?;
    let encapsulated_key = parse_encapsulated_key(input.kem_output.as_slice())?;
    let mut context = hpke_mls::setup_receiver::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &private_key,
        &encapsulated_key,
        info,
    )
    .map_err(|_| CryptoError::ReceiverSetupError)?;
    context
        .open(input.ciphertext.as_slice(), aad)
        .map_err(|_| CryptoError::HpkeDecryptionError)
}

pub(crate) fn setup_sender_and_export(
    entropy: &impl EntropySource,
    config: HpkeConfig,
    public_key: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    exporter_length: usize,
) -> Result<(Vec<u8>, ExporterSecret), CryptoError> {
    validate_config(&config)?;
    validate_info(info)?;
    validate_export(exporter_context, exporter_length)?;
    let public_key = parse_public_key(public_key)?;
    let (encapsulated_key, context) = setup_sender(entropy, &public_key, info)?;
    let mut exported = Zeroizing::new(vec![0u8; exporter_length]);
    context
        .export(exporter_context, exported.as_mut_slice())
        .map_err(|_| CryptoError::ExporterError)?;
    Ok((
        encapsulated_key.to_bytes().as_slice().to_vec(),
        exported.to_vec().into(),
    ))
}

pub(crate) fn setup_receiver_and_export(
    config: HpkeConfig,
    encapsulated_key: &[u8],
    private_key: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    exporter_length: usize,
) -> Result<ExporterSecret, CryptoError> {
    validate_config(&config)?;
    validate_info(info)?;
    validate_export(exporter_context, exporter_length)?;
    let private_key = parse_private_key(private_key)?;
    let encapsulated_key = parse_encapsulated_key(encapsulated_key)?;
    let context = hpke_mls::setup_receiver::<Aead, Kdf, Kem>(
        &OpModeR::Base,
        &private_key,
        &encapsulated_key,
        info,
    )
    .map_err(|_| CryptoError::ReceiverSetupError)?;
    let mut exported = Zeroizing::new(vec![0u8; exporter_length]);
    context
        .export(exporter_context, exported.as_mut_slice())
        .map_err(|_| CryptoError::ExporterError)?;
    Ok(exported.to_vec().into())
}

pub(crate) fn derive_keypair(config: HpkeConfig, ikm: &[u8]) -> Result<HpkeKeyPair, CryptoError> {
    validate_config(&config)?;
    validate_inputs(&[ikm])?;
    if ikm.len() < HPKE_EPHEMERAL_ENTROPY_BYTES {
        return Err(CryptoError::InvalidLength);
    }
    let (private_key, public_key) = Kem::derive_keypair(ikm);
    Ok(HpkeKeyPair {
        private: private_key.to_bytes().as_slice().into(),
        public: public_key.to_bytes().as_slice().to_vec(),
    })
}

fn setup_sender(
    entropy: &impl EntropySource,
    public_key: &PublicKey,
    info: &[u8],
) -> Result<(EncapsulatedKey, SenderContext), CryptoError> {
    let mut random_bytes = Zeroizing::new([0u8; HPKE_EPHEMERAL_ENTROPY_BYTES]);
    fill_entropy(entropy, random_bytes.as_mut())
        .map_err(|_| CryptoError::InsufficientRandomness)?;
    let mut rng = FixedEntropyRng::new(&random_bytes);
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        hpke_mls::setup_sender_with_rng::<Aead, Kdf, Kem>(
            &OpModeS::Base,
            public_key,
            info,
            &mut rng,
        )
    }));
    let result = match outcome {
        Ok(result) => result.map_err(|_| CryptoError::SenderSetupError)?,
        Err(payload) if payload.downcast_ref::<EntropyExhausted>().is_some() => {
            return Err(CryptoError::InsufficientRandomness);
        }
        Err(payload) => resume_unwind(payload),
    };
    if rng.consumed() != HPKE_EPHEMERAL_ENTROPY_BYTES {
        return Err(CryptoError::InsufficientRandomness);
    }
    Ok(result)
}

fn validate_config(config: &HpkeConfig) -> Result<(), CryptoError> {
    if config.0 == HpkeKemType::DhKem25519
        && config.1 == HpkeKdfType::HkdfSha256
        && config.2 == HpkeAeadType::ChaCha20Poly1305
    {
        Ok(())
    } else {
        Err(CryptoError::UnsupportedCiphersuite)
    }
}

fn validate_info(info: &[u8]) -> Result<(), CryptoError> {
    if info.len() > MAX_HPKE_INFO_BYTES {
        Err(CryptoError::TooMuchData)
    } else {
        Ok(())
    }
}

fn validate_export(context: &[u8], length: usize) -> Result<(), CryptoError> {
    validate_inputs(&[context])?;
    if length > MAX_HPKE_EXPORTER_BYTES {
        Err(CryptoError::ExporterError)
    } else {
        Ok(())
    }
}

fn validate_inputs(inputs: &[&[u8]]) -> Result<(), CryptoError> {
    if inputs
        .iter()
        .any(|input| input.len() > MAX_CRYPTO_INPUT_BYTES)
    {
        Err(CryptoError::TooMuchData)
    } else {
        Ok(())
    }
}

fn parse_public_key(bytes: &[u8]) -> Result<PublicKey, CryptoError> {
    PublicKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidPublicKey)
}

fn parse_private_key(bytes: &[u8]) -> Result<PrivateKey, CryptoError> {
    PrivateKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidLength)
}

fn parse_encapsulated_key(bytes: &[u8]) -> Result<EncapsulatedKey, CryptoError> {
    EncapsulatedKey::from_bytes(bytes).map_err(|_| CryptoError::InvalidLength)
}

#[derive(Debug)]
struct EntropyExhausted;

struct FixedEntropyRng<'a> {
    bytes: &'a [u8; HPKE_EPHEMERAL_ENTROPY_BYTES],
    position: usize,
}

impl<'a> FixedEntropyRng<'a> {
    fn new(bytes: &'a [u8; HPKE_EPHEMERAL_ENTROPY_BYTES]) -> Self {
        Self { bytes, position: 0 }
    }

    const fn consumed(&self) -> usize {
        self.position
    }

    fn copy_into(&mut self, destination: &mut [u8]) {
        let Some(end) = self.position.checked_add(destination.len()) else {
            panic_any(EntropyExhausted);
        };
        if end > self.bytes.len() {
            panic_any(EntropyExhausted);
        }
        destination.copy_from_slice(&self.bytes[self.position..end]);
        self.position = end;
    }
}

impl TryRng for FixedEntropyRng<'_> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut bytes = [0u8; 4];
        self.copy_into(&mut bytes);
        Ok(u32::from_le_bytes(bytes))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut bytes = [0u8; 8];
        self.copy_into(&mut bytes);
        Ok(u64::from_le_bytes(bytes))
    }

    fn try_fill_bytes(&mut self, destination: &mut [u8]) -> Result<(), Self::Error> {
        self.copy_into(destination);
        Ok(())
    }
}

impl TryCryptoRng for FixedEntropyRng<'_> {}

#[cfg(test)]
mod tests {
    use openmls_traits::{
        crypto::OpenMlsCrypto,
        types::{HpkeAeadType, HpkeKdfType, HpkeKemType},
    };

    use super::*;
    use crate::secure_communication::openmls_provider::{EntropyError, StrictCrypto};

    #[derive(Clone, Copy, Debug)]
    struct FixedEntropy([u8; HPKE_EPHEMERAL_ENTROPY_BYTES]);

    impl EntropySource for FixedEntropy {
        fn fill(&self, destination: &mut [u8]) -> Result<(), EntropyError> {
            if destination.len() != self.0.len() {
                return Err(EntropyError::Unavailable);
            }
            destination.copy_from_slice(&self.0);
            Ok(())
        }
    }

    #[test]
    fn rfc_9180_x25519_chacha_vector_and_exporter_match() {
        let ikm_e = hex_array("909a9b35d3dc4713a5e72a4da274b55d3d3821a37e5d099e74a647db583a904b");
        let ikm_r = hex_vec("1ac01f181fdf9f352797655161c58b75c656a6cc2716dcb66372da835542e1df");
        let sender = StrictCrypto::new(FixedEntropy(ikm_e));
        let recipient = sender.derive_hpke_keypair(config(), &ikm_r).unwrap();
        assert_eq!(
            recipient.private.as_ref(),
            hex_vec("8057991eef8f1f1af18f4a9491d16a1ce333f695d4db8e38da75975c4478e0fb")
        );
        assert_eq!(
            recipient.public,
            hex_vec("4310ee97d88cc1f088a5576c77ab0cf5c3ac797f3d95139c6c84b5429c59662a")
        );
        let info = hex_vec("4f6465206f6e2061204772656369616e2055726e");
        let aad = hex_vec("436f756e742d30");
        let plaintext = hex_vec("4265617574792069732074727574682c20747275746820626561757479");
        let sealed = sender
            .hpke_seal(config(), &recipient.public, &info, &aad, &plaintext)
            .unwrap();
        assert_eq!(
            sealed.kem_output.as_slice(),
            hex_vec("1afa08d3dec047a643885163f1180476fa7ddb54c6a8029ea33f95796bf2ac4a")
        );
        assert_eq!(
            sealed.ciphertext.as_slice(),
            hex_vec(
                "1c5250d8034ec2b784ba2cfd69dbdb8af406cfe3ff938e131f0def8c8b60b4db21993c62ce81883d2dd1b51a28"
            )
        );
        assert_eq!(
            sender
                .hpke_open(config(), &sealed, &recipient.private, &info, &aad)
                .unwrap(),
            plaintext
        );
        let (encapsulated, exported) = sender
            .hpke_setup_sender_and_export(config(), &recipient.public, &info, &[], 32)
            .unwrap();
        assert_eq!(encapsulated, sealed.kem_output.as_slice());
        assert_eq!(
            exported.as_ref(),
            hex_vec("4bbd6243b8bb54cec311fac9df81841b6fd61f56538a775e7c80a9f40160606e")
        );
        let receiver_export = sender
            .hpke_setup_receiver_and_export(
                config(),
                &encapsulated,
                &recipient.private,
                &info,
                &[],
                32,
            )
            .unwrap();
        assert_eq!(&receiver_export[..], &exported[..]);
    }

    #[test]
    fn hpke_rejects_tampering_wrong_config_lengths_and_export_bound() {
        let crypto = StrictCrypto::new(FixedEntropy([7; 32]));
        let recipient = crypto.derive_hpke_keypair(config(), &[9; 32]).unwrap();
        let sealed = crypto
            .hpke_seal(config(), &recipient.public, b"info", b"aad", b"message")
            .unwrap();
        let mut ciphertext = sealed.ciphertext.as_slice().to_vec();
        ciphertext[0] ^= 0x80;
        let tampered = HpkeCiphertext {
            kem_output: sealed.kem_output.as_slice().into(),
            ciphertext: ciphertext.into(),
        };
        assert_eq!(
            crypto.hpke_open(config(), &tampered, &recipient.private, b"info", b"aad"),
            Err(CryptoError::HpkeDecryptionError)
        );
        let wrong = HpkeConfig(
            HpkeKemType::DhKemP256,
            HpkeKdfType::HkdfSha256,
            HpkeAeadType::ChaCha20Poly1305,
        );
        assert!(matches!(
            crypto.derive_hpke_keypair(wrong, &[9; 32]),
            Err(CryptoError::UnsupportedCiphersuite)
        ));
        assert_eq!(
            crypto.hpke_seal(config(), &[0; 31], b"", b"", b""),
            Err(CryptoError::InvalidPublicKey)
        );
        assert!(matches!(
            crypto.hpke_setup_sender_and_export(
                config(),
                &recipient.public,
                b"",
                b"",
                MAX_HPKE_EXPORTER_BYTES + 1,
            ),
            Err(CryptoError::ExporterError)
        ));
    }

    fn config() -> HpkeConfig {
        HpkeConfig(
            HpkeKemType::DhKem25519,
            HpkeKdfType::HkdfSha256,
            HpkeAeadType::ChaCha20Poly1305,
        )
    }

    fn hex_array(input: &str) -> [u8; HPKE_EPHEMERAL_ENTROPY_BYTES] {
        hex_vec(input).try_into().unwrap()
    }

    fn hex_vec(input: &str) -> Vec<u8> {
        assert_eq!(input.len() % 2, 0);
        input
            .as_bytes()
            .chunks(2)
            .map(|pair| (hex_nibble(pair[0]) << 4) | hex_nibble(pair[1]))
            .collect()
    }

    fn hex_nibble(value: u8) -> u8 {
        match value {
            b'0'..=b'9' => value - b'0',
            b'a'..=b'f' => value - b'a' + 10,
            _ => panic!("invalid test vector hex"),
        }
    }
}
