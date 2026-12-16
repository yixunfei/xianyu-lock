use std::collections::BTreeSet;
use std::fmt;
use std::sync::Mutex;

use super::super::authenticated_session::{
    AuthenticatedDecodeResult, AuthenticatedEncodeResult, AuthenticatedSessionError,
    Cvc1DecodeDelivery,
};
use super::super::frame::BucketId;
use super::super::operation::{OperationControl, OperationPhase};
use super::super::resource::Resource;
use super::transport::{Transport, TransportError};
use sha2::{Digest, Sha256};

const MAX_SESSION_DOCUMENTS: usize = 4 * 1024;
const REPLAY_ID_DOMAIN: &[u8] = b"cvt/text-steganography/cvc1/replay-id/v1\0";

pub(crate) struct Cvc1Session<'a> {
    transport: Transport<'a>,
    state: Mutex<SessionState>,
}

impl<'a> Cvc1Session<'a> {
    pub(crate) fn new(resource: Resource<'a>) -> Self {
        Self {
            transport: Transport::new(resource),
            state: Mutex::new(SessionState::default()),
        }
    }

    pub(crate) fn encode_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        payload: &[u8],
        bucket: BucketId,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedEncodeResult, AuthenticatedSessionError> {
        if payload.len() > super::frame::payload_limit(bucket) {
            return Err(AuthenticatedSessionError::PayloadTooLarge);
        }
        let required = Transport::minimum_carriers(payload.len()).map_err(map_encode_error)?;
        if carriers.len() < required {
            return Err(AuthenticatedSessionError::Capacity {
                required_carriers: required,
                available_carriers: carriers.len(),
            });
        }
        for (index, carrier) in carriers.iter().enumerate() {
            control
                .checkpoint(OperationPhase::Admission, index, carriers.len())
                .map_err(|_| AuthenticatedSessionError::Cancelled)?;
            if !self
                .transport
                .has_balanced_capacity(carrier)
                .map_err(|error| {
                    AuthenticatedSessionError::Rank(super::super::session::SessionError::Carrier {
                        index,
                        error,
                    })
                })?
            {
                return Err(AuthenticatedSessionError::ProbabilityCapacity {
                    window: index,
                    expected_q16: 0,
                    required_q16: 1 << 16,
                });
            }
        }
        control
            .checkpoint(OperationPhase::Admission, carriers.len(), carriers.len())
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        let binding = self
            .transport
            .binding(carriers, control)
            .map_err(AuthenticatedSessionError::Prelude)?;
        let selector = self
            .transport
            .selector_key(master_key, &binding)
            .map_err(AuthenticatedSessionError::Prelude)?;
        let mut seed = [0_u8; super::frame::SEED_BYTES];
        getrandom::getrandom(&mut seed)
            .map_err(|_| AuthenticatedSessionError::PreludeUniqueness)?;
        let (output, used, eligible) = self
            .transport
            .encode(
                carriers, master_key, &binding, &selector, payload, seed, bucket, control,
            )
            .map_err(map_encode_error)?;
        control
            .begin_commit()
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::SessionState)?;
        self.reserve_seed(&binding, seed, &mut state)?;
        Ok(AuthenticatedEncodeResult {
            carriers: output,
            bucket,
            required_carriers: used,
            eligible_carriers: eligible,
        })
    }

    pub(crate) fn decode_pending_with_control(
        &self,
        master_key: &[u8; 32],
        carriers: &[String],
        control: &dyn OperationControl,
    ) -> Result<Cvc1DecodeDelivery, AuthenticatedSessionError> {
        let binding = self
            .transport
            .binding(carriers, control)
            .map_err(map_decode_error_from_prelude)?;
        let selector = self
            .transport
            .selector_key(master_key, &binding)
            .map_err(|_| AuthenticatedSessionError::AuthenticationFailed)?;
        let decoded = self
            .transport
            .decode(carriers, master_key, &binding, &selector, control)
            .map_err(map_decode_error)?;
        Ok(Cvc1DecodeDelivery {
            result: AuthenticatedDecodeResult::from_cvc1(
                decoded.payload,
                decoded.bucket,
                decoded.used_carriers,
            ),
            replay_id: replay_identity(
                self.transport.resource(),
                &binding,
                &decoded.seed,
                decoded.bucket,
            ),
        })
    }

    fn reserve_seed(
        &self,
        binding: &[u8; 32],
        seed: [u8; super::frame::SEED_BYTES],
        state: &mut SessionState,
    ) -> Result<(), AuthenticatedSessionError> {
        let identity = encode_seed_identity(self.transport.resource(), binding, &seed);
        if state.encode_seeds.contains(&identity) {
            return Err(AuthenticatedSessionError::PreludeUniqueness);
        }
        if state.encode_seeds.len() >= MAX_SESSION_DOCUMENTS {
            return Err(AuthenticatedSessionError::SessionStateExhausted);
        }
        state.encode_seeds.insert(identity);
        Ok(())
    }

    pub(crate) fn preflight_decode_delivery(
        &self,
        delivery: &Cvc1DecodeDelivery,
    ) -> Result<(), AuthenticatedSessionError> {
        let state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::AuthenticationFailed)?;
        if state.decoded.contains(&delivery.replay_id)
            || state.decoded.len() >= MAX_SESSION_DOCUMENTS
        {
            return Err(AuthenticatedSessionError::AuthenticationFailed);
        }
        Ok(())
    }

    pub(crate) fn commit_decode(
        &self,
        delivery: Cvc1DecodeDelivery,
        control: &dyn OperationControl,
    ) -> Result<AuthenticatedDecodeResult, AuthenticatedSessionError> {
        control
            .begin_commit()
            .map_err(|_| AuthenticatedSessionError::Cancelled)?;
        let mut state = self
            .state
            .lock()
            .map_err(|_| AuthenticatedSessionError::SessionState)?;
        if state.decoded.contains(&delivery.replay_id)
            || state.decoded.len() >= MAX_SESSION_DOCUMENTS
        {
            return Err(AuthenticatedSessionError::AuthenticationFailed);
        }
        state.decoded.insert(delivery.replay_id);
        drop(state);
        Ok(delivery.result)
    }
}

impl fmt::Debug for Cvc1Session<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("Cvc1Session([REDACTED])")
    }
}

#[derive(Default)]
struct SessionState {
    encode_seeds: BTreeSet<[u8; 32]>,
    decoded: BTreeSet<[u8; 32]>,
}

fn encode_seed_identity(resource: &Resource<'_>, binding: &[u8; 32], seed: &[u8]) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(b"cvt/text-steganography/cvc1/encode-seed/v1\0");
    digest.update(resource.sha256());
    digest.update(binding);
    digest.update(seed);
    digest.finalize().into()
}

fn replay_identity(
    resource: &Resource<'_>,
    binding: &[u8; 32],
    seed: &[u8],
    bucket: BucketId,
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(REPLAY_ID_DOMAIN);
    digest.update(resource.sha256());
    digest.update(binding);
    digest.update(seed);
    digest.update([bucket.wire_id()]);
    digest.finalize().into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::text_steganography::resource::TextSteganographyProfileId;

    #[test]
    fn capacity_uses_payload_length_not_the_explicit_class_limit() {
        let resource = Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap();
        let session = Cvc1Session::new(resource);
        let input = (0..1000)
            .map(|index| format!("　这是用于容量验证的中文段落第{index}行。"))
            .collect::<Vec<_>>();
        let result = session
            .encode_with_control(
                &[0x42; 32],
                &input,
                b"class sized",
                BucketId::Large,
                &super::super::super::operation::NoopOperationControl,
            )
            .unwrap();
        assert_eq!(BucketId::Large, result.bucket);
        assert_eq!(768, result.required_carriers);
        assert_eq!(
            AuthenticatedSessionError::PayloadTooLarge,
            session
                .encode_with_control(
                    &[0x42; 32],
                    &input,
                    &[0x5a; 2049],
                    BucketId::Large,
                    &super::super::super::operation::NoopOperationControl
                )
                .err()
                .unwrap()
        );
        assert!(matches!(
            session.encode_with_control(
                &[0x42; 32],
                &input[..100],
                b"too few rows",
                BucketId::Small,
                &super::super::super::operation::NoopOperationControl
            ),
            Err(AuthenticatedSessionError::Capacity { .. })
        ));
        let invalid = vec!["plain text without balanced indentation".to_owned(); 1000];
        assert!(matches!(
            session.encode_with_control(
                &[0x42; 32],
                &invalid,
                b"invalid carriers",
                BucketId::Small,
                &super::super::super::operation::NoopOperationControl
            ),
            Err(AuthenticatedSessionError::Rank(_))
        ));
    }

    #[test]
    fn encode_seed_identity_rejects_reuse_across_buckets() {
        let resource = Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap();
        let session = Cvc1Session::new(resource);
        let mut state = SessionState::default();
        session
            .reserve_seed(&[0x51; 32], [0x33; 24], &mut state)
            .unwrap();
        assert!(matches!(
            session.reserve_seed(&[0x51; 32], [0x33; 24], &mut state),
            Err(AuthenticatedSessionError::PreludeUniqueness)
        ));
        session
            .reserve_seed(&[0x51; 32], [0x34; 24], &mut state)
            .unwrap();
    }

    #[test]
    fn encode_session_exhaustion_is_distinct_from_seed_collision() {
        let session = Cvc1Session::new(
            Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
        );
        let mut state = SessionState::default();
        state.encode_seeds = (0..MAX_SESSION_DOCUMENTS)
            .map(|index| {
                let mut identity = [0; 32];
                identity[..2].copy_from_slice(&(index as u16).to_le_bytes());
                identity
            })
            .collect();
        assert_eq!(
            AuthenticatedSessionError::SessionStateExhausted,
            session
                .reserve_seed(&[0x51; 32], [0x33; 24], &mut state)
                .unwrap_err()
        );
    }
}

fn map_encode_error(error: TransportError) -> AuthenticatedSessionError {
    match error {
        TransportError::PayloadTooLarge => AuthenticatedSessionError::PayloadTooLarge,
        TransportError::Capacity {
            required,
            available,
        } => AuthenticatedSessionError::Capacity {
            required_carriers: required,
            available_carriers: available,
        },
        TransportError::Rank(error) => AuthenticatedSessionError::Rank(error),
        TransportError::Cancelled => AuthenticatedSessionError::Cancelled,
        TransportError::Prelude(error) => AuthenticatedSessionError::Prelude(error),
        TransportError::AuthenticationFailed => AuthenticatedSessionError::AuthenticationFailed,
    }
}

fn map_decode_error(error: TransportError) -> AuthenticatedSessionError {
    match error {
        TransportError::Cancelled => AuthenticatedSessionError::Cancelled,
        _ => AuthenticatedSessionError::AuthenticationFailed,
    }
}

fn map_decode_error_from_prelude(
    error: super::super::prelude::PreludeError,
) -> AuthenticatedSessionError {
    if error == super::super::prelude::PreludeError::Cancelled {
        AuthenticatedSessionError::Cancelled
    } else {
        AuthenticatedSessionError::AuthenticationFailed
    }
}
