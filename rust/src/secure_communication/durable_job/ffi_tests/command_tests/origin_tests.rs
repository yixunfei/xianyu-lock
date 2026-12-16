use super::*;
use crate::secure_communication::{send_catalog_policy as policy, send_origin};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde_json::json;
use sha2::{Digest, Sha256};

#[test]
fn real_committed_outbox_origin_binds_native_catalog_and_later_recovery() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("origin-catalog", [0xd1; 16]);
    let sent = send(&pair, [21; 16], b"catalog-bound message");
    assert_eq!(sent.code, 0);
    let origin = sent.origin.unwrap();
    let facts = send_origin::verify(&origin).unwrap();
    assert_eq!(facts.command, [21; 16]);
    assert_eq!(facts.identity, pair.initiator.facts.certificate_hash);
    assert!(facts.matches("message", &pair.generation, 1, 12, &sent.output));
    let first = catalog_record(&sent, &pair.generation, "first", 12);
    let catalog = |records| {
        serde_json::to_vec(&json!({
            "version": 1, "records": records, "checksum": "0".repeat(64),
        }))
        .unwrap()
    };
    policy::validate_replacement(&[], &catalog(vec![first.clone()])).unwrap();
    let cursor = 1_u64.to_be_bytes();
    let mut request = spec(&pair, false, OP_OUTBOX_READ, [0; 16]);
    request.input = Some(&cursor);
    request.current_slot = 13;
    let later = run(request);
    assert_eq!(later.code, 0);
    assert_eq!(later.output, sent.output);
    let later_facts = send_origin::verify(&later.origin.unwrap()).unwrap();
    assert_eq!(later_facts.operation, OP_APPLICATION_SEND);
    assert_eq!(later_facts.slot, 13);
    assert_eq!(later_facts.business_id(), facts.business_id());
    let second = catalog_record(&later, &pair.generation, "second", 13);
    policy::validate(&catalog(vec![second.clone()])).unwrap();
    assert!(
        policy::validate_replacement(&catalog(vec![first.clone()]), &catalog(vec![first, second]))
            .is_err()
    );
}

#[test]
fn historical_bootstrap_origin_keeps_its_business_type_after_message_send() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("origin-historical-type", [0xd2; 16]);
    assert_eq!(send(&pair, [22; 16], b"later message").code, 0);
    let cursor = 0_u64.to_be_bytes();
    let mut request = spec(&pair, false, OP_OUTBOX_READ, [0; 16]);
    request.input = Some(&cursor);
    let recovered = run(request);
    assert_eq!(recovered.code, 0);
    let facts = send_origin::verify(&recovered.origin.unwrap()).unwrap();
    assert!(facts.matches("bootstrap", &pair.generation, 1, 12, &recovered.output));
    assert!(!facts.matches("message", &pair.generation, 1, 12, &recovered.output));
}

fn catalog_record(job: &TakenJob, generation: &[u8; 16], id: &str, slot: u64) -> serde_json::Value {
    let capsule = serde_json::to_vec(&json!({"version": 1, "kind": "message",
        "generation": URL_SAFE.encode(generation), "senderRole": 1, "slot": slot,
        "ciphertext": URL_SAFE.encode(&job.output)}))
    .unwrap();
    json!({"version": 1, "logicalOperationId": id, "attemptId": id, "attemptNumber": 1,
        "transportOperationId": null, "selection": "mailbox", "explicitUserChoice": true,
        "capsule": URL_SAFE.encode(&capsule), "capsuleDigest": URL_SAFE.encode(Sha256::digest(&capsule)),
        "capsuleLength": capsule.len(), "status": "pending", "updatedAt": 1,
        "publicCarrier": null, "receipt": null, "nativeOrigin": URL_SAFE.encode(job.origin.unwrap()),
        "attempts": [{"attemptId": id, "attemptNumber": 1, "transportOperationId": null,
            "selection": "mailbox", "explicitUserChoice": true, "status": "pending", "updatedAt": 1}]})
}
