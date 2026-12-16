use super::*;
use base64::{Engine, engine::general_purpose::URL_SAFE};
use serde_json::Value;

fn page(pair: &NativePair, recipient: bool, before: u64) -> TakenJob {
    let cursor = before.to_be_bytes();
    let mut request = spec(pair, recipient, OP_OUTBOX_LIST, [0; 16]);
    request.input = Some(&cursor);
    let result = run(request);
    assert_eq!(result.code, 0);
    assert_eq!(
        result.result.result_flags,
        RESULT_HAS_RECEIPT | RESULT_HAS_OUTBOX_HISTORY
    );
    assert!(result.origin.is_none());
    assert_eq!(result.result.protected_message_handle, 0);
    result
}

#[test]
fn outbox_history_retains_first_time_exact_identity_and_receipt_after_restart() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let mut pair = command_pair("history-restart", [0xe1; 16]);
    let sent = send(
        &pair,
        [41; 16],
        b"history metadata never contains plaintext",
    );
    assert_eq!(sent.code, 0);
    let first = page(&pair, false, 0);
    assert_eq!(first.result.receipt, sent.result.receipt);
    let decoded: Value = serde_json::from_slice(&first.output).unwrap();
    let entries = decoded["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    let entry = &entries[0];
    assert_eq!(entry["sequence"], 1);
    assert_eq!(entry["operation"], OP_APPLICATION_SEND);
    assert_eq!(
        entry["objectId"],
        URL_SAFE.encode(sent.result.primary_object_id)
    );
    assert_eq!(entry["commandId"], URL_SAFE.encode([41; 16]));
    assert_eq!(entry["byteLength"], sent.output.len());
    assert!(entry["recordedAtMs"].as_u64().unwrap() > 1_700_000_000_000);
    assert_eq!(entries[1]["operation"], OP_INITIATOR_BOOTSTRAP);
    assert!(decoded["nextBefore"].is_null());
    recovery_tests::reopen_admission(&mut pair.initiator);
    assert_eq!(
        send(
            &pair,
            [41; 16],
            b"history metadata never contains plaintext"
        )
        .output,
        sent.output
    );
    let second = page(&pair, false, 0);
    assert_eq!(first.output, second.output);
    assert_eq!(first.result.receipt, second.result.receipt);
    let recipient = page(&pair, true, 0);
    let recipient: Value = serde_json::from_slice(&recipient.output).unwrap();
    assert_eq!(recipient["entries"].as_array().unwrap().len(), 1);
    assert_eq!(recipient["entries"][0]["operation"], OP_RECIPIENT_JOIN);
}

#[test]
fn outbox_history_sequence_cursor_is_bounded_and_stable_across_new_commands() {
    let _checkpoint = lock_test_host();
    let _device = device_key_test_support::lock_state();
    recovery_tests::configure();
    let pair = command_pair("history-pages", [0xe2; 16]);
    for id in 50..82 {
        assert_eq!(send(&pair, [id; 16], b"paged").code, 0);
    }
    let first = page(&pair, false, 0);
    let first: Value = serde_json::from_slice(&first.output).unwrap();
    assert_eq!(first["entries"].as_array().unwrap().len(), 32);
    assert_eq!(first["entries"][0]["sequence"], 32);
    assert_eq!(first["nextBefore"], 1);
    assert_eq!(send(&pair, [82; 16], b"new after page").code, 0);
    let older = page(&pair, false, 1);
    let older: Value = serde_json::from_slice(&older.output).unwrap();
    assert_eq!(older["entries"].as_array().unwrap().len(), 1);
    assert_eq!(older["entries"][0]["sequence"], 0);
    assert!(older["nextBefore"].is_null());
    let refreshed = page(&pair, false, 0);
    let refreshed: Value = serde_json::from_slice(&refreshed.output).unwrap();
    assert_eq!(refreshed["entries"][0]["sequence"], 33);
}
