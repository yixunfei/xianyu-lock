use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::frame::{BucketId, FrameError};
use super::super::operation::{OperationControl, OperationPhase};
use super::super::prelude::{PreludeError, RANK_BYTES, derive_document_binding_with_control};
use super::super::resource::Resource;
use super::super::session::{DocumentSamplingKey, RankCodec, SessionError, min_entropy_q16};
use super::frame::{
    BOOTSTRAP_BYTES, FRAME_HEADER_BYTES, FRAME_TAG_BYTES, Protection, SEED_BYTES, WIRE_MAGIC,
};

const KEY_DOMAIN: &[u8] = b"cvt/text-steganography/cvc1/sampling/v1\0";
const SURFACE_DOMAIN: &[u8] = b"cvt/text-steganography/cvc1/surface/v1\0";

pub(crate) struct DecodedTransport {
    pub(crate) payload: Zeroizing<Vec<u8>>,
    pub(crate) bucket: BucketId,
    pub(crate) used_carriers: usize,
    pub(crate) seed: [u8; SEED_BYTES],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Phase {
    Magic,
    Seed,
    Bootstrap,
    Frame,
    Tail,
}

impl Phase {
    const fn id(self) -> u8 {
        match self {
            Self::Magic => 0,
            Self::Seed => 1,
            Self::Bootstrap => 2,
            Self::Frame => 3,
            Self::Tail => 4,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum TransportError {
    PayloadTooLarge,
    Capacity { required: usize, available: usize },
    AuthenticationFailed,
    Rank(SessionError),
    Prelude(PreludeError),
    Cancelled,
}

pub(crate) struct Transport<'a> {
    codec: RankCodec<'a>,
}

impl<'a> Transport<'a> {
    pub(crate) const fn new(resource: Resource<'a>) -> Self {
        Self {
            codec: RankCodec::new(resource),
        }
    }

    pub(crate) fn resource(&self) -> &Resource<'a> {
        self.codec.resource()
    }

    pub(crate) fn has_balanced_capacity(
        &self,
        carrier: &str,
    ) -> Result<bool, super::super::rewrite::CarrierError> {
        Ok(
            super::super::rewrite::RewriteModel::new(self.codec.resource().clone())
                .capacity_weight(carrier)?
                .is_some_and(|weight| min_entropy_q16(weight) >= 65_536),
        )
    }

    pub(crate) fn binding(
        &self,
        carriers: &[String],
        control: &dyn OperationControl,
    ) -> Result<[u8; 32], PreludeError> {
        derive_document_binding_with_control(self.codec.resource(), carriers, control)
    }

    pub(crate) fn selector_key(
        &self,
        master_key: &[u8; 32],
        binding: &[u8; 32],
    ) -> Result<DocumentSamplingKey, PreludeError> {
        // Protocol sentinel, independent of the host pointer width.
        let scoped = scoped_binding(Phase::Magic, u64::MAX, binding, &[0; SEED_BYTES]);
        DocumentSamplingKey::derive(master_key, &scoped, self.codec.resource())
            .map_err(|_| PreludeError::KeyDerivation)
    }

    pub(crate) fn block_key(
        &self,
        master_key: &[u8; 32],
        binding: &[u8; 32],
        seed: &[u8; SEED_BYTES],
        phase: Phase,
        block: usize,
    ) -> Result<DocumentSamplingKey, PreludeError> {
        let scoped = scoped_binding(phase, block as u64, binding, seed);
        DocumentSamplingKey::derive(master_key, &scoped, self.codec.resource())
            .map_err(|_| PreludeError::KeyDerivation)
    }

    pub(crate) fn surface_digest(
        &self,
        carriers: &[String],
        selector_key: &DocumentSamplingKey,
        control: &dyn OperationControl,
    ) -> Result<[u8; 32], SessionError> {
        let mut digest = Sha256::new();
        digest.update(SURFACE_DOMAIN);
        digest.update(self.codec.resource().sha256());
        digest.update((carriers.len() as u64).to_le_bytes());
        for (index, carrier) in carriers.iter().enumerate() {
            control
                .checkpoint(OperationPhase::Fingerprint, index, carriers.len())
                .map_err(|_| SessionError::Cancelled)?;
            let fingerprint = self
                .codec
                .surface_fingerprint(carrier, selector_key, index)?;
            digest.update((index as u64).to_le_bytes());
            digest.update(fingerprint);
        }
        control
            .checkpoint(OperationPhase::Fingerprint, carriers.len(), carriers.len())
            .map_err(|_| SessionError::Cancelled)?;
        Ok(digest.finalize().into())
    }

    pub(crate) fn protection(
        &self,
        master_key: &[u8; 32],
        binding: &[u8; 32],
        seed: &[u8; SEED_BYTES],
        surface_digest: &[u8; 32],
    ) -> Result<Protection, FrameError> {
        Protection::new(
            self.codec.resource(),
            master_key,
            binding,
            seed,
            surface_digest,
        )
    }

    pub(crate) fn minimum_carriers(payload_len: usize) -> Result<usize, TransportError> {
        if payload_len > 2048 {
            return Err(TransportError::PayloadTooLarge);
        }
        [
            WIRE_MAGIC.len(),
            SEED_BYTES,
            BOOTSTRAP_BYTES,
            FRAME_HEADER_BYTES + payload_len + FRAME_TAG_BYTES,
        ]
        .into_iter()
        .try_fold(0_usize, |rows, length| {
            let full = length / RANK_BYTES;
            let remainder = length % RANK_BYTES;
            // The final rank symbol also completes convergence; no extra row.
            let tail = remainder * 8;
            rows.checked_add(full * 40 + tail)
                .ok_or(TransportError::PayloadTooLarge)
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn encode(
        &self,
        carriers: &[String],
        master_key: &[u8; 32],
        binding: &[u8; 32],
        selector_key: &DocumentSamplingKey,
        payload: &[u8],
        seed: [u8; SEED_BYTES],
        bucket: BucketId,
        control: &dyn OperationControl,
    ) -> Result<(Vec<String>, usize, usize), TransportError> {
        if payload.len() > super::frame::payload_limit(bucket) {
            return Err(TransportError::PayloadTooLarge);
        }
        let required = Self::minimum_carriers(payload.len())?;
        if carriers.len() < required {
            return Err(TransportError::Capacity {
                required,
                available: carriers.len(),
            });
        }
        let surface = self
            .surface_digest(carriers, selector_key, control)
            .map_err(map_rank)?;
        let protection = self
            .protection(master_key, binding, &seed, &surface)
            .map_err(TransportError::from)?;
        let bootstrap_bytes = protection
            .seal_bootstrap(bucket, payload.len())
            .map_err(TransportError::from)?;
        let bootstrap = protection
            .open_bootstrap(&bootstrap_bytes)
            .map_err(TransportError::from)?;
        let frame = protection
            .seal_frame(bootstrap, payload)
            .map_err(TransportError::from)?;
        let mut output = carriers.to_vec();
        let mut cursor = 0_usize;
        let mut eligible = 0_usize;
        for (phase, bytes) in [
            (Phase::Magic, WIRE_MAGIC.as_slice()),
            (Phase::Seed, seed.as_slice()),
            (Phase::Bootstrap, bootstrap_bytes.as_slice()),
            (Phase::Frame, frame.as_slice()),
        ] {
            for (block, chunk) in bytes.chunks(RANK_BYTES).enumerate() {
                let key_seed = if matches!(phase, Phase::Magic | Phase::Seed) {
                    &[0; SEED_BYTES]
                } else {
                    &seed
                };
                let key = self.block_key(master_key, binding, key_seed, phase, block)?;
                let bits = chunk.len() * 8;
                let candidates = 1_u64 << bits;
                let result = self
                    .codec
                    .encode_rank_prefix_with_control(
                        &output[cursor..],
                        &key,
                        candidates,
                        rank_from_bytes(chunk),
                        cursor,
                        control,
                    )
                    .map_err(map_rank)?;
                let used = result.payload_carriers;
                if used == 0 {
                    return Err(TransportError::AuthenticationFailed);
                }
                eligible += result.eligible_carriers;
                output[cursor..cursor + used].clone_from_slice(&result.carriers);
                cursor += used;
            }
        }
        let used = cursor;
        if used < output.len() {
            let tail_key = self.block_key(master_key, binding, &[0; SEED_BYTES], Phase::Tail, 0)?;
            let tail = self
                .codec
                .ordinary_rewrite_at_offset_with_control(&output[used..], &tail_key, used, control)
                .map_err(map_rank)?;
            output[used..].clone_from_slice(&tail.carriers);
            eligible += tail.eligible_carriers;
        }
        Ok((output, used, eligible))
    }

    pub(crate) fn decode(
        &self,
        carriers: &[String],
        master_key: &[u8; 32],
        binding: &[u8; 32],
        selector_key: &DocumentSamplingKey,
        control: &dyn OperationControl,
    ) -> Result<DecodedTransport, TransportError> {
        let mut cursor = 0_usize;
        let magic = self.decode_segment(
            carriers,
            master_key,
            binding,
            &[0; SEED_BYTES],
            Phase::Magic,
            WIRE_MAGIC.len(),
            &mut cursor,
            control,
        )?;
        if magic.as_slice() != WIRE_MAGIC {
            return Err(TransportError::AuthenticationFailed);
        }
        let seed_bytes = self.decode_segment(
            carriers,
            master_key,
            binding,
            &[0; SEED_BYTES],
            Phase::Seed,
            SEED_BYTES,
            &mut cursor,
            control,
        )?;
        let seed: [u8; SEED_BYTES] = seed_bytes.as_slice().try_into().unwrap();
        let surface = self
            .surface_digest(carriers, selector_key, control)
            .map_err(map_rank)?;
        let protection = self
            .protection(master_key, binding, &seed, &surface)
            .map_err(TransportError::from)?;
        let bootstrap_bytes = self.decode_segment(
            carriers,
            master_key,
            binding,
            &seed,
            Phase::Bootstrap,
            BOOTSTRAP_BYTES,
            &mut cursor,
            control,
        )?;
        let bootstrap = protection
            .open_bootstrap(&bootstrap_bytes)
            .map_err(TransportError::from)?;
        let frame_bytes = self.decode_segment(
            carriers,
            master_key,
            binding,
            &seed,
            Phase::Frame,
            FRAME_HEADER_BYTES + bootstrap.payload_len + FRAME_TAG_BYTES,
            &mut cursor,
            control,
        )?;
        if cursor < carriers.len() {
            let tail_key = self.block_key(master_key, binding, &[0; SEED_BYTES], Phase::Tail, 0)?;
            self.codec
                .verify_ordinary_tail_with_control(&carriers[cursor..], &tail_key, cursor, control)
                .map_err(map_rank)?;
        }
        let payload = protection
            .open_frame(bootstrap, &frame_bytes)
            .map_err(TransportError::from)?;
        Ok(DecodedTransport {
            payload,
            bucket: bootstrap.bucket,
            used_carriers: cursor,
            seed,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn decode_segment(
        &self,
        carriers: &[String],
        master_key: &[u8; 32],
        binding: &[u8; 32],
        seed: &[u8; SEED_BYTES],
        phase: Phase,
        length: usize,
        cursor: &mut usize,
        control: &dyn OperationControl,
    ) -> Result<Zeroizing<Vec<u8>>, TransportError> {
        let mut output = Zeroizing::new(Vec::with_capacity(length));
        for (block, _) in (0..length).step_by(RANK_BYTES).enumerate() {
            let chunk_len = (length - block * RANK_BYTES).min(RANK_BYTES);
            let key = self.block_key(master_key, binding, seed, phase, block)?;
            let result = self
                .codec
                .decode_rank_prefix_with_control(
                    &carriers[*cursor..],
                    &key,
                    1_u64 << (chunk_len * 8),
                    *cursor,
                    control,
                )
                .map_err(map_rank)?;
            if result.payload_carriers == 0 {
                return Err(TransportError::AuthenticationFailed);
            }
            *cursor += result.payload_carriers;
            output.extend_from_slice(&result.rank.to_le_bytes()[..chunk_len]);
        }
        Ok(output)
    }
}

fn scoped_binding(
    phase: Phase,
    block: u64,
    binding: &[u8; 32],
    seed: &[u8; SEED_BYTES],
) -> [u8; 32] {
    let mut digest = Sha256::new();
    digest.update(KEY_DOMAIN);
    digest.update([phase.id()]);
    digest.update(block.to_le_bytes());
    digest.update((binding.len() as u32).to_le_bytes());
    digest.update(binding);
    digest.update(seed);
    digest.finalize().into()
}

fn rank_from_bytes(bytes: &[u8]) -> u64 {
    let mut buffer = [0_u8; 8];
    buffer[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(buffer)
}

impl From<PreludeError> for TransportError {
    fn from(error: PreludeError) -> Self {
        if error == PreludeError::Cancelled {
            Self::Cancelled
        } else {
            Self::Prelude(error)
        }
    }
}

impl From<FrameError> for TransportError {
    fn from(error: FrameError) -> Self {
        match error {
            FrameError::PayloadTooLarge => Self::PayloadTooLarge,
            _ => Self::AuthenticationFailed,
        }
    }
}

fn map_rank(error: SessionError) -> TransportError {
    if error == SessionError::Cancelled {
        TransportError::Cancelled
    } else {
        TransportError::Rank(error)
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::operation::NoopOperationControl;
    use super::super::super::resource::TextSteganographyProfileId;
    use super::*;

    fn carriers(count: usize) -> Vec<String> {
        (0..count)
            .map(|index| format!("　这是用于容量验证的中文段落第{index}行。"))
            .collect()
    }

    #[test]
    fn selector_domain_uses_eight_ff_bytes_on_every_architecture() {
        let transport = Transport::new(
            Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
        );
        let binding = [0x51; 32];
        let mut reference = Sha256::new();
        reference.update(KEY_DOMAIN);
        reference.update([Phase::Magic.id()]);
        reference.update([0xff; 8]);
        reference.update(32_u32.to_le_bytes());
        reference.update(binding);
        reference.update([0; SEED_BYTES]);
        let expected = DocumentSamplingKey::derive(
            &[0x42; 32],
            &reference.finalize().into(),
            transport.resource(),
        )
        .unwrap();
        let actual = transport.selector_key(&[0x42; 32], &binding).unwrap();
        let input = carriers(100);
        assert_eq!(
            transport.codec.ordinary_rewrite(&input, &expected).unwrap(),
            transport.codec.ordinary_rewrite(&input, &actual).unwrap(),
        );
    }

    fn fixture(
        payload: &[u8],
        count: usize,
    ) -> (
        Vec<String>,
        Transport<'static>,
        [u8; 32],
        [u8; 32],
        DocumentSamplingKey,
        usize,
    ) {
        let transport = Transport::new(
            Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
        );
        let input = carriers(count);
        let binding = transport.binding(&input, &NoopOperationControl).unwrap();
        let selector = transport.selector_key(&[0x42; 32], &binding).unwrap();
        let (output, used, ..) = transport
            .encode(
                &input,
                &[0x42; 32],
                &binding,
                &selector,
                payload,
                [0x33; SEED_BYTES],
                super::super::frame::bucket_for_payload(payload.len()).unwrap(),
                &NoopOperationControl,
            )
            .unwrap();
        (output, transport, binding, [0x42; 32], selector, used)
    }

    #[test]
    fn balanced_longform_crosses_old_windows_without_empty_tail() {
        for &(payload_len, expected) in &[
            (0, 680),
            (1, 688),
            (18, 824),
            (19, 832),
            (68, 1224),
            (118, 1624),
            (256, 2728),
            (512, 4776),
            (2048, 17064),
        ] {
            let (output, transport, binding, key, selector, used) =
                fixture(&vec![0x5a; payload_len], 24 * 1024);
            let decoded = transport
                .decode(&output, &key, &binding, &selector, &NoopOperationControl)
                .unwrap();
            assert_eq!(vec![0x5a; payload_len], decoded.payload.as_slice());
            assert_eq!(expected, used);
            assert_eq!(expected, Transport::minimum_carriers(payload_len).unwrap());
            assert_eq!(used, decoded.used_carriers);
            let output_utf8_bytes = output.iter().map(|row| row.len() + 1).sum::<usize>() - 1;
            println!(
                "[CVC1-CAPACITY] payload={payload_len} used={used} output_utf8_bytes={output_utf8_bytes} density={:.9} doc_efficiency={:.12}",
                payload_len as f64 / used as f64,
                payload_len as f64 / output_utf8_bytes as f64
            );
        }
    }

    #[test]
    fn matched_input_cvf1_and_cvc1_capacity_measurements() {
        let input = carriers(24 * 1024);
        for &(payload_len, expected) in &[(18, 824), (68, 1224), (118, 1624)] {
            let payload = vec![0x5a; payload_len];
            let legacy = crate::text_steganography::AuthenticatedSession::new(
                Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
            )
            .encode(&[0x42; 32], &input, &payload)
            .unwrap();
            let (output, _transport, _binding, _key, _selector, used) =
                fixture(&payload, input.len());
            let bytes = |rows: &[String]| rows.iter().map(|row| row.len() + 1).sum::<usize>() - 1;
            println!(
                "[CVF-COMPARISON] payload={payload_len} cvf1_used={} cvc1_used={used} cvf1_utf8={} cvc1_utf8={} cvf1_density={:.9} cvc1_density={:.9} cvf1_doc={:.12} cvc1_doc={:.12}",
                legacy.required_carriers,
                bytes(&legacy.carriers),
                bytes(&output),
                payload_len as f64 / legacy.required_carriers as f64,
                payload_len as f64 / used as f64,
                payload_len as f64 / bytes(&legacy.carriers) as f64,
                payload_len as f64 / bytes(&output) as f64
            );
            assert_eq!(expected, used);
        }
    }

    #[test]
    fn surface_digest_is_unchanged_by_encoding() {
        let input = carriers(2300);
        let transport = Transport::new(
            Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
        );
        let binding = transport.binding(&input, &NoopOperationControl).unwrap();
        let selector = transport.selector_key(&[0x42; 32], &binding).unwrap();
        let before = transport
            .surface_digest(&input, &selector, &NoopOperationControl)
            .unwrap();
        let (output, ..) = transport
            .encode(
                &input,
                &[0x42; 32],
                &binding,
                &selector,
                b"surface",
                [0x33; SEED_BYTES],
                BucketId::Small,
                &NoopOperationControl,
            )
            .unwrap();
        let after = transport
            .surface_digest(&output, &selector, &NoopOperationControl)
            .unwrap();
        assert_eq!(before, after);
    }

    #[test]
    fn authenticated_bucket_and_exact_frame_lengths_round_trip() {
        let transport = Transport::new(
            Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap(),
        );
        let input = carriers(3000);
        let binding = transport.binding(&input, &NoopOperationControl).unwrap();
        let selector = transport.selector_key(&[0x42; 32], &binding).unwrap();
        let (output, used, ..) = transport
            .encode(
                &input,
                &[0x42; 32],
                &binding,
                &selector,
                b"large class",
                [0x33; SEED_BYTES],
                BucketId::Large,
                &NoopOperationControl,
            )
            .unwrap();
        let decoded = transport
            .decode(
                &output,
                &[0x42; 32],
                &binding,
                &selector,
                &NoopOperationControl,
            )
            .unwrap();
        assert_eq!(decoded.payload.as_slice(), b"large class");
        assert_eq!(decoded.bucket, BucketId::Large);
        assert_eq!(used, decoded.used_carriers);
        assert!(
            transport
                .encode(
                    &input[..100],
                    &[0x42; 32],
                    &transport
                        .binding(&input[..100], &NoopOperationControl)
                        .unwrap(),
                    &selector,
                    b"capacity",
                    [0x33; SEED_BYTES],
                    BucketId::Small,
                    &NoopOperationControl
                )
                .is_err()
        );
        let mut tampered = output;
        tampered[used - 1] = tampered[used - 1].replacen('　', "　　", 1);
        assert!(
            transport
                .decode(
                    &tampered,
                    &[0x42; 32],
                    &binding,
                    &selector,
                    &NoopOperationControl
                )
                .is_err()
        );
    }

    #[test]
    fn cvc1_wrong_key_truncation_and_surface_tamper_fail() {
        let (output, transport, binding, key, selector, ..) = fixture(b"capacity-v1", 3000);
        let wrong_key = [0x43; 32];
        let wrong_selector = transport.selector_key(&wrong_key, &binding).unwrap();
        assert!(
            transport
                .decode(
                    &output,
                    &wrong_key,
                    &binding,
                    &wrong_selector,
                    &NoopOperationControl
                )
                .is_err()
        );
        let mut wrong = binding;
        wrong[0] ^= 1;
        assert!(
            transport
                .decode(&output, &key, &wrong, &selector, &NoopOperationControl)
                .is_err()
        );
        let mut changed = output.clone();
        changed[2100] = changed[2100].replacen('　', "　　", 1);
        assert!(
            transport
                .decode(&changed, &key, &binding, &selector, &NoopOperationControl)
                .is_err()
        );
        let binding = transport
            .binding(&output[..2100], &NoopOperationControl)
            .unwrap();
        let selector = transport.selector_key(&key, &binding).unwrap();
        assert!(
            transport
                .decode(
                    &output[..2100],
                    &key,
                    &binding,
                    &selector,
                    &NoopOperationControl
                )
                .is_err()
        );
    }

    #[test]
    fn deterministic_cvc1_wire_is_stable() {
        let (output, ..) = fixture(b"deterministic-v1", 2300);
        let digest: [u8; 32] = Sha256::digest(output.join("\n").as_bytes()).into();
        assert_eq!(
            digest,
            [
                0x23, 0x60, 0xd0, 0xb4, 0x87, 0xe8, 0xf0, 0x9c, 0xc5, 0x2a, 0xbb, 0x7d, 0x93, 0x52,
                0x10, 0x06, 0xcf, 0xda, 0x58, 0xc6, 0x77, 0x68, 0x60, 0x71, 0x8b, 0x1b, 0xad, 0x3b,
                0x38, 0x6b, 0x1f, 0x66
            ],
        );
    }
}
