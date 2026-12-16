use super::codec::{Reader, Writer, nonzero_id};
use super::error::{SecureCommunicationError, SecureResult};
use super::limits::{MAX_CONTROL_BYTES, WIRE_FORMAT_VERSION_U16};
use super::transport::TransportOfferV1;

const CONTROL_SCHEMA_VERSION: u16 = WIRE_FORMAT_VERSION_U16;

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ControlKind {
    DeliveryAck = 1,
    BootstrapAck = 2,
    CommitAck = 3,
    UpdateRequest = 4,
    TransportOffer = 5,
    DeliveryChainRekey = 6,
    SessionClose = 7,
}

impl TryFrom<u8> for ControlKind {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::DeliveryAck),
            2 => Ok(Self::BootstrapAck),
            3 => Ok(Self::CommitAck),
            4 => Ok(Self::UpdateRequest),
            5 => Ok(Self::TransportOffer),
            6 => Ok(Self::DeliveryChainRekey),
            7 => Ok(Self::SessionClose),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UpdateRequestReason {
    Scheduled = 1,
    Manual = 2,
    Recovery = 3,
}

impl TryFrom<u8> for UpdateRequestReason {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::Scheduled),
            2 => Ok(Self::Manual),
            3 => Ok(Self::Recovery),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SessionCloseReason {
    UserRequested = 1,
    IdentityReplaced = 2,
    SecurityReset = 3,
}

impl TryFrom<u8> for SessionCloseReason {
    type Error = SecureCommunicationError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            1 => Ok(Self::UserRequested),
            2 => Ok(Self::IdentityReplaced),
            3 => Ok(Self::SecurityReset),
            _ => Err(SecureCommunicationError::UnsupportedValue),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryAckV1 {
    pub object_id: [u8; 16],
    pub capsule_digest: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct BootstrapAckV1 {
    pub epoch: u64,
    pub bundle_digest: [u8; 32],
    pub transcript_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitAckV1 {
    pub epoch: u64,
    pub commit_digest: [u8; 32],
    pub transcript_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UpdateRequestV1 {
    pub current_epoch: u64,
    pub transcript_hash: [u8; 32],
    pub request_nonce: [u8; 16],
    pub reason: UpdateRequestReason,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DeliveryChainRekeyV1 {
    pub epoch: u64,
    pub chain_generation: [u8; 16],
    pub exporter_context_hash: [u8; 32],
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SessionCloseV1 {
    pub epoch: u64,
    pub close_nonce: [u8; 16],
    pub reason: SessionCloseReason,
}

/// Canonical control payload carried inside one MLS application message.
///
/// The kind is repeated inside the encrypted body so a dispatcher cannot
/// reinterpret opaque bytes under a different outer `MessageKind`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ControlMessageV1 {
    DeliveryAck(DeliveryAckV1),
    BootstrapAck(BootstrapAckV1),
    CommitAck(CommitAckV1),
    UpdateRequest(UpdateRequestV1),
    TransportOffer(TransportOfferV1),
    DeliveryChainRekey(DeliveryChainRekeyV1),
    SessionClose(SessionCloseV1),
}

impl ControlMessageV1 {
    pub fn kind(&self) -> ControlKind {
        match self {
            Self::DeliveryAck(_) => ControlKind::DeliveryAck,
            Self::BootstrapAck(_) => ControlKind::BootstrapAck,
            Self::CommitAck(_) => ControlKind::CommitAck,
            Self::UpdateRequest(_) => ControlKind::UpdateRequest,
            Self::TransportOffer(_) => ControlKind::TransportOffer,
            Self::DeliveryChainRekey(_) => ControlKind::DeliveryChainRekey,
            Self::SessionClose(_) => ControlKind::SessionClose,
        }
    }

    /// ACK controls never request another delivery ACK. This prevents an
    /// authenticated but unbounded ACK-of-ACK exchange.
    pub fn requires_delivery_ack(&self) -> bool {
        !matches!(
            self,
            Self::DeliveryAck(_) | Self::BootstrapAck(_) | Self::CommitAck(_)
        )
    }

    pub fn encode(&self) -> SecureResult<Vec<u8>> {
        self.validate_shape()?;
        let mut writer = Writer::new(MAX_CONTROL_BYTES);
        writer.put_u16(CONTROL_SCHEMA_VERSION)?;
        writer.put_u8(self.kind() as u8)?;
        match self {
            Self::DeliveryAck(value) => {
                writer.put_fixed(&value.object_id)?;
                writer.put_fixed(&value.capsule_digest)?;
            }
            Self::BootstrapAck(value) => {
                writer.put_u64(value.epoch)?;
                writer.put_fixed(&value.bundle_digest)?;
                writer.put_fixed(&value.transcript_hash)?;
            }
            Self::CommitAck(value) => {
                writer.put_u64(value.epoch)?;
                writer.put_fixed(&value.commit_digest)?;
                writer.put_fixed(&value.transcript_hash)?;
            }
            Self::UpdateRequest(value) => {
                writer.put_u64(value.current_epoch)?;
                writer.put_fixed(&value.transcript_hash)?;
                writer.put_fixed(&value.request_nonce)?;
                writer.put_u8(value.reason as u8)?;
            }
            Self::TransportOffer(value) => {
                writer.put_vec(&value.encode()?, MAX_CONTROL_BYTES - 7)?;
            }
            Self::DeliveryChainRekey(value) => {
                writer.put_u64(value.epoch)?;
                writer.put_fixed(&value.chain_generation)?;
                writer.put_fixed(&value.exporter_context_hash)?;
            }
            Self::SessionClose(value) => {
                writer.put_u64(value.epoch)?;
                writer.put_fixed(&value.close_nonce)?;
                writer.put_u8(value.reason as u8)?;
            }
        }
        Ok(writer.finish())
    }

    pub fn decode(bytes: &[u8]) -> SecureResult<Self> {
        if bytes.is_empty() || bytes.len() > MAX_CONTROL_BYTES {
            return Err(SecureCommunicationError::InvalidLength);
        }
        let mut reader = Reader::new(bytes);
        if reader.u16()? != CONTROL_SCHEMA_VERSION {
            return Err(SecureCommunicationError::UnsupportedVersion);
        }
        let value = match ControlKind::try_from(reader.u8()?)? {
            ControlKind::DeliveryAck => Self::DeliveryAck(DeliveryAckV1 {
                object_id: reader.fixed()?,
                capsule_digest: reader.fixed()?,
            }),
            ControlKind::BootstrapAck => Self::BootstrapAck(BootstrapAckV1 {
                epoch: reader.u64()?,
                bundle_digest: reader.fixed()?,
                transcript_hash: reader.fixed()?,
            }),
            ControlKind::CommitAck => Self::CommitAck(CommitAckV1 {
                epoch: reader.u64()?,
                commit_digest: reader.fixed()?,
                transcript_hash: reader.fixed()?,
            }),
            ControlKind::UpdateRequest => Self::UpdateRequest(UpdateRequestV1 {
                current_epoch: reader.u64()?,
                transcript_hash: reader.fixed()?,
                request_nonce: reader.fixed()?,
                reason: UpdateRequestReason::try_from(reader.u8()?)?,
            }),
            ControlKind::TransportOffer => {
                let offer = reader.vec(MAX_CONTROL_BYTES - 7)?;
                Self::TransportOffer(TransportOfferV1::decode(&offer)?)
            }
            ControlKind::DeliveryChainRekey => Self::DeliveryChainRekey(DeliveryChainRekeyV1 {
                epoch: reader.u64()?,
                chain_generation: reader.fixed()?,
                exporter_context_hash: reader.fixed()?,
            }),
            ControlKind::SessionClose => Self::SessionClose(SessionCloseV1 {
                epoch: reader.u64()?,
                close_nonce: reader.fixed()?,
                reason: SessionCloseReason::try_from(reader.u8()?)?,
            }),
        };
        reader.finish()?;
        value.validate_shape()?;
        Ok(value)
    }

    fn validate_shape(&self) -> SecureResult {
        match self {
            Self::DeliveryAck(value) => {
                nonzero_id(&value.object_id)?;
                nonzero_id(&value.capsule_digest)
            }
            Self::BootstrapAck(value) => {
                nonzero_id(&value.bundle_digest)?;
                nonzero_id(&value.transcript_hash)
            }
            Self::CommitAck(value) => {
                nonzero_id(&value.commit_digest)?;
                nonzero_id(&value.transcript_hash)
            }
            Self::UpdateRequest(value) => {
                nonzero_id(&value.transcript_hash)?;
                nonzero_id(&value.request_nonce)
            }
            Self::TransportOffer(value) => value.encode().map(|_| ()),
            Self::DeliveryChainRekey(value) => {
                nonzero_id(&value.chain_generation)?;
                nonzero_id(&value.exporter_context_hash)
            }
            Self::SessionClose(value) => nonzero_id(&value.close_nonce),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure_communication::{TransportKind, TransportOfferV1};

    fn controls() -> Vec<ControlMessageV1> {
        vec![
            ControlMessageV1::DeliveryAck(DeliveryAckV1 {
                object_id: [1; 16],
                capsule_digest: [2; 32],
            }),
            ControlMessageV1::BootstrapAck(BootstrapAckV1 {
                epoch: 1,
                bundle_digest: [3; 32],
                transcript_hash: [4; 32],
            }),
            ControlMessageV1::CommitAck(CommitAckV1 {
                epoch: 2,
                commit_digest: [5; 32],
                transcript_hash: [6; 32],
            }),
            ControlMessageV1::UpdateRequest(UpdateRequestV1 {
                current_epoch: 2,
                transcript_hash: [7; 32],
                request_nonce: [8; 16],
                reason: UpdateRequestReason::Scheduled,
            }),
            ControlMessageV1::TransportOffer(TransportOfferV1 {
                kind: TransportKind::Lan,
                expires_slot: 10,
                nonce: [9; 16],
                endpoint: b"local-service".to_vec(),
            }),
            ControlMessageV1::DeliveryChainRekey(DeliveryChainRekeyV1 {
                epoch: 2,
                chain_generation: [10; 16],
                exporter_context_hash: [11; 32],
            }),
            ControlMessageV1::SessionClose(SessionCloseV1 {
                epoch: 2,
                close_nonce: [12; 16],
                reason: SessionCloseReason::UserRequested,
            }),
        ]
    }

    #[test]
    fn every_control_has_one_canonical_round_trip() {
        for control in controls() {
            let encoded = control.encode().unwrap();
            assert_eq!(ControlMessageV1::decode(&encoded).unwrap(), control);
            let mut trailing = encoded;
            trailing.push(0);
            assert_eq!(
                ControlMessageV1::decode(&trailing),
                Err(SecureCommunicationError::NonCanonical)
            );
        }
    }

    #[test]
    fn commit_ack_wire_order_and_endianness_are_frozen() {
        let encoded = ControlMessageV1::CommitAck(CommitAckV1 {
            epoch: 0x0102_0304_0506_0708,
            commit_digest: [0x11; 32],
            transcript_hash: [0x22; 32],
        })
        .encode()
        .unwrap();
        let mut expected = vec![
            0x00, 0x01, 0x03, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
        ];
        expected.extend_from_slice(&[0x11; 32]);
        expected.extend_from_slice(&[0x22; 32]);
        assert_eq!(encoded, expected);
    }

    #[test]
    fn decoder_rejects_unknown_values_and_zero_security_fields() {
        let mut unknown_kind = controls()[0].encode().unwrap();
        unknown_kind[2] = 0xff;
        assert_eq!(
            ControlMessageV1::decode(&unknown_kind),
            Err(SecureCommunicationError::UnsupportedValue)
        );

        let mut zero_object_id = controls()[0].encode().unwrap();
        zero_object_id[3..19].fill(0);
        assert_eq!(
            ControlMessageV1::decode(&zero_object_id),
            Err(SecureCommunicationError::InvalidParameter)
        );

        let mut unknown_reason = controls()[3].encode().unwrap();
        *unknown_reason.last_mut().unwrap() = 0xff;
        assert_eq!(
            ControlMessageV1::decode(&unknown_reason),
            Err(SecureCommunicationError::UnsupportedValue)
        );
    }

    #[test]
    fn acknowledgement_controls_do_not_form_ack_loops() {
        for control in controls() {
            let expected = !matches!(
                control,
                ControlMessageV1::DeliveryAck(_)
                    | ControlMessageV1::BootstrapAck(_)
                    | ControlMessageV1::CommitAck(_)
            );
            assert_eq!(control.requires_delivery_ack(), expected);
        }
    }
}
