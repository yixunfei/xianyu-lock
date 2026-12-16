use ml_dsa::{Keypair, MlDsa65, SigningKey, VerifyingKey};
use p256::elliptic_curve::Generate;
use p256::pkcs8::{
    DecodePrivateKey as EcDecodePrivateKey, DecodePublicKey as EcDecodePublicKey,
    EncodePrivateKey as EcEncodePrivateKey, EncodePublicKey as EcEncodePublicKey,
};

use crate::error::{NativeError, NativeResult};

#[repr(u32)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AsymmetricAlgorithm {
    MlDsa65 = 5,
    P256 = 1,
    P384 = 2,
    P521 = 3,
    Sm2 = 4,
}

impl TryFrom<u32> for AsymmetricAlgorithm {
    type Error = NativeError;

    fn try_from(value: u32) -> Result<Self, Self::Error> {
        match value {
            5 => Ok(Self::MlDsa65),
            1 => Ok(Self::P256),
            2 => Ok(Self::P384),
            3 => Ok(Self::P521),
            4 => Ok(Self::Sm2),
            _ => Err(NativeError::UnsupportedAlgorithm),
        }
    }
}

pub enum AsymmetricKeyKind {
    MlDsa65 {
        public: Box<VerifyingKey<MlDsa65>>,
        private: Option<Box<SigningKey<MlDsa65>>>,
    },
    P256 {
        public: p256::PublicKey,
        private: Option<p256::SecretKey>,
    },
    P384 {
        public: p384::PublicKey,
        private: Option<p384::SecretKey>,
    },
    P521 {
        public: p521::PublicKey,
        private: Option<p521::SecretKey>,
    },
    Sm2 {
        public: sm2::PublicKey,
        private: Option<sm2::SecretKey>,
    },
}

pub struct AsymmetricKey {
    pub kind: AsymmetricKeyKind,
    pub source_was_encrypted: bool,
}

impl AsymmetricKey {
    pub fn generate(algorithm: AsymmetricAlgorithm, parameter: u32) -> NativeResult<Self> {
        let kind = match algorithm {
            AsymmetricAlgorithm::MlDsa65 => {
                require_zero_parameter(parameter)?;
                let mut seed = zeroize::Zeroizing::new(ml_dsa::Seed::default());
                crate::random::fill_slice(seed.as_mut_slice())?;
                let private = SigningKey::<MlDsa65>::from_seed(&seed);
                AsymmetricKeyKind::MlDsa65 {
                    public: Box::new(private.verifying_key()),
                    private: Some(Box::new(private)),
                }
            }
            AsymmetricAlgorithm::P256 => {
                require_zero_parameter(parameter)?;
                let private = p256::SecretKey::generate();
                let public = private.public_key();
                AsymmetricKeyKind::P256 {
                    public,
                    private: Some(private),
                }
            }
            AsymmetricAlgorithm::P384 => {
                require_zero_parameter(parameter)?;
                let private = p384::SecretKey::generate();
                let public = private.public_key();
                AsymmetricKeyKind::P384 {
                    public,
                    private: Some(private),
                }
            }
            AsymmetricAlgorithm::P521 => {
                require_zero_parameter(parameter)?;
                let private = p521::SecretKey::generate();
                let public = private.public_key();
                AsymmetricKeyKind::P521 {
                    public,
                    private: Some(private),
                }
            }
            AsymmetricAlgorithm::Sm2 => {
                require_zero_parameter(parameter)?;
                let private = sm2::SecretKey::generate();
                let public = private.public_key();
                AsymmetricKeyKind::Sm2 {
                    public,
                    private: Some(private),
                }
            }
        };
        Ok(Self {
            kind,
            source_was_encrypted: false,
        })
    }

    pub fn from_public_der(der: &[u8]) -> NativeResult<Self> {
        let kind = if let Ok(public) = VerifyingKey::<MlDsa65>::from_public_key_der(der) {
            AsymmetricKeyKind::MlDsa65 {
                public: Box::new(public),
                private: None,
            }
        } else if let Ok(public) = p256::PublicKey::from_public_key_der(der) {
            AsymmetricKeyKind::P256 {
                public,
                private: None,
            }
        } else if let Ok(public) = p384::PublicKey::from_public_key_der(der) {
            AsymmetricKeyKind::P384 {
                public,
                private: None,
            }
        } else if let Ok(public) = p521::PublicKey::from_public_key_der(der) {
            AsymmetricKeyKind::P521 {
                public,
                private: None,
            }
        } else if let Ok(public) = sm2::PublicKey::from_public_key_der(der) {
            AsymmetricKeyKind::Sm2 {
                public,
                private: None,
            }
        } else {
            return Err(NativeError::InvalidParameter);
        };
        Ok(Self {
            kind,
            source_was_encrypted: false,
        })
    }

    pub fn from_private_der(der: &[u8], source_was_encrypted: bool) -> NativeResult<Self> {
        let kind = if let Ok(private) = SigningKey::<MlDsa65>::from_pkcs8_der(der) {
            AsymmetricKeyKind::MlDsa65 {
                public: Box::new(private.verifying_key()),
                private: Some(Box::new(private)),
            }
        } else if let Ok(private) = p256::SecretKey::from_pkcs8_der(der) {
            let public = private.public_key();
            AsymmetricKeyKind::P256 {
                public,
                private: Some(private),
            }
        } else if let Ok(private) = p384::SecretKey::from_pkcs8_der(der) {
            let public = private.public_key();
            AsymmetricKeyKind::P384 {
                public,
                private: Some(private),
            }
        } else if let Ok(private) = p521::SecretKey::from_pkcs8_der(der) {
            let public = private.public_key();
            AsymmetricKeyKind::P521 {
                public,
                private: Some(private),
            }
        } else if let Ok(private) = sm2::SecretKey::from_pkcs8_der(der) {
            let public = private.public_key();
            AsymmetricKeyKind::Sm2 {
                public,
                private: Some(private),
            }
        } else {
            return Err(NativeError::InvalidParameter);
        };
        Ok(Self {
            kind,
            source_was_encrypted,
        })
    }

    pub fn algorithm(&self) -> AsymmetricAlgorithm {
        match self.kind {
            AsymmetricKeyKind::MlDsa65 { .. } => AsymmetricAlgorithm::MlDsa65,
            AsymmetricKeyKind::P256 { .. } => AsymmetricAlgorithm::P256,
            AsymmetricKeyKind::P384 { .. } => AsymmetricAlgorithm::P384,
            AsymmetricKeyKind::P521 { .. } => AsymmetricAlgorithm::P521,
            AsymmetricKeyKind::Sm2 { .. } => AsymmetricAlgorithm::Sm2,
        }
    }

    pub fn bits(&self) -> u32 {
        match &self.kind {
            AsymmetricKeyKind::MlDsa65 { .. } => 0, // Fixed parameter set, no modulus or curve size.
            AsymmetricKeyKind::P256 { .. } | AsymmetricKeyKind::Sm2 { .. } => 256,
            AsymmetricKeyKind::P384 { .. } => 384,
            AsymmetricKeyKind::P521 { .. } => 521,
        }
    }

    pub fn is_private(&self) -> bool {
        match &self.kind {
            AsymmetricKeyKind::MlDsa65 { private, .. } => private.is_some(),
            AsymmetricKeyKind::P256 { private, .. } => private.is_some(),
            AsymmetricKeyKind::P384 { private, .. } => private.is_some(),
            AsymmetricKeyKind::P521 { private, .. } => private.is_some(),
            AsymmetricKeyKind::Sm2 { private, .. } => private.is_some(),
        }
    }

    pub fn public_der(&self) -> NativeResult<Vec<u8>> {
        match &self.kind {
            AsymmetricKeyKind::MlDsa65 { public, .. } => public
                .to_public_key_der()
                .map(|document| document.as_bytes().to_vec())
                .map_err(|_| NativeError::CryptoFailure),
            AsymmetricKeyKind::P256 { public, .. } => encode_ec_public(public),
            AsymmetricKeyKind::P384 { public, .. } => encode_ec_public(public),
            AsymmetricKeyKind::P521 { public, .. } => encode_ec_public(public),
            AsymmetricKeyKind::Sm2 { public, .. } => encode_ec_public(public),
        }
    }

    pub fn private_der(&self) -> NativeResult<Vec<u8>> {
        match &self.kind {
            AsymmetricKeyKind::MlDsa65 {
                private: Some(private),
                ..
            } => private
                .to_pkcs8_der()
                .map(|document| document.as_bytes().to_vec())
                .map_err(|_| NativeError::CryptoFailure),
            AsymmetricKeyKind::P256 {
                private: Some(private),
                ..
            } => encode_ec_private(private),
            AsymmetricKeyKind::P384 {
                private: Some(private),
                ..
            } => encode_ec_private(private),
            AsymmetricKeyKind::P521 {
                private: Some(private),
                ..
            } => encode_ec_private(private),
            AsymmetricKeyKind::Sm2 {
                private: Some(private),
                ..
            } => encode_ec_private(private),
            _ => Err(NativeError::InvalidParameter),
        }
    }
}

fn require_zero_parameter(parameter: u32) -> NativeResult {
    if parameter == 0 {
        Ok(())
    } else {
        Err(NativeError::InvalidParameter)
    }
}

fn encode_ec_public<K>(key: &K) -> NativeResult<Vec<u8>>
where
    K: EcEncodePublicKey,
{
    key.to_public_key_der()
        .map(|document| document.as_bytes().to_vec())
        .map_err(|_| NativeError::CryptoFailure)
}

fn encode_ec_private<K>(key: &K) -> NativeResult<Vec<u8>>
where
    K: EcEncodePrivateKey,
{
    key.to_pkcs8_der()
        .map(|document| document.as_bytes().to_vec())
        .map_err(|_| NativeError::CryptoFailure)
}
