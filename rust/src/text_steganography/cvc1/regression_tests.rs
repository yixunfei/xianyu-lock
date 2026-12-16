use std::sync::Mutex;

use super::session::Cvc1Session;
use super::transport::Transport;
use crate::text_steganography::authenticated_session::AuthenticatedSessionError;
use crate::text_steganography::frame::BucketId;
use crate::text_steganography::operation::{
    NoopOperationControl, OperationCancelled, OperationControl, OperationPhase,
};
use crate::text_steganography::resource::{Resource, TextSteganographyProfileId};
use crate::text_steganography::session::RankCodec;

fn resource() -> Resource<'static> {
    Resource::bundled_for(TextSteganographyProfileId::ChineseLongform).unwrap()
}

fn carriers(count: usize) -> Vec<String> {
    (0..count)
        .map(|index| format!("　这是连续承载边界测试的第{index}行。"))
        .collect()
}

struct CancelDuringAdmission;

impl OperationControl for CancelDuringAdmission {
    fn checkpoint(
        &self,
        phase: OperationPhase,
        completed: usize,
        _total: usize,
    ) -> Result<(), OperationCancelled> {
        if phase == OperationPhase::Admission && completed == 1 {
            Err(OperationCancelled)
        } else {
            Ok(())
        }
    }
}

#[test]
fn admission_cancellation_precedes_parsing_the_next_row() {
    let session = Cvc1Session::new(resource());
    let mut input = carriers(1000);
    input[1] = "invalid row must not be parsed after cancellation".to_owned();
    let error = session
        .encode_with_control(
            &[0x42; 32],
            &input,
            b"cancel",
            BucketId::Small,
            &CancelDuringAdmission,
        )
        .unwrap_err();
    assert_eq!(AuthenticatedSessionError::Cancelled, error);
}

#[derive(Default)]
struct RankProgress(Mutex<Vec<usize>>);

impl OperationControl for RankProgress {
    fn checkpoint(
        &self,
        phase: OperationPhase,
        completed: usize,
        total: usize,
    ) -> Result<(), OperationCancelled> {
        assert!(completed <= total);
        if phase == OperationPhase::Rank {
            self.0.lock().unwrap().push(completed);
        }
        Ok(())
    }
}

#[test]
fn decoding_prefix_reports_only_the_consumed_carriers() {
    let codec = RankCodec::new(resource());
    let key = codec.derive_document_key(&[0x42; 32], &[0x51; 32]).unwrap();
    let input = carriers(512);
    let encoded = codec.encode_rank(&input, &key, 1 << 16, 12345).unwrap();
    let progress = RankProgress::default();
    let decoded = codec
        .decode_rank_prefix_with_control(&encoded.carriers, &key, 1 << 16, 0, &progress)
        .unwrap();
    assert_eq!(12345, decoded.rank);
    assert_eq!(16, decoded.payload_carriers);
    let samples = progress.0.lock().unwrap();
    assert_eq!(Some(&16), samples.last());
    assert!(samples.windows(2).all(|pair| pair[0] <= pair[1]));
}

#[test]
fn exact_capacity_frames_cover_empty_payload_and_every_final_rank_width() {
    for payload_len in 0..5 {
        let transport = Transport::new(resource());
        let input = carriers(Transport::minimum_carriers(payload_len).unwrap());
        let binding = transport.binding(&input, &NoopOperationControl).unwrap();
        let selector = transport.selector_key(&[0x42; 32], &binding).unwrap();
        let payload = vec![0x61; payload_len];
        let (output, used, _) = transport
            .encode(
                &input,
                &[0x42; 32],
                &binding,
                &selector,
                &payload,
                [0x33; 24],
                BucketId::Large,
                &NoopOperationControl,
            )
            .unwrap();
        assert_eq!(input.len(), used);
        let decoded = transport
            .decode(
                &output,
                &[0x42; 32],
                &binding,
                &selector,
                &NoopOperationControl,
            )
            .unwrap();
        assert_eq!(payload, *decoded.payload);
        // Keep the valid binding to exercise exhaustion inside each transport phase.
        for end in [0, 39, 231, 423, used - 1] {
            assert!(
                transport
                    .decode(
                        &output[..end],
                        &[0x42; 32],
                        &binding,
                        &selector,
                        &NoopOperationControl
                    )
                    .is_err()
            );
        }
    }
}
