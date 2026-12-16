use std::cell::RefCell;

use serde::{Serialize, ser::SerializeSeq};
use zeroize::Zeroizing;

use super::*;

thread_local! {
    static WIPES: RefCell<Option<Vec<usize>>> = const { RefCell::new(None) };
}

pub(super) fn record_wipe(bytes: &[u8]) {
    WIPES.with(|observations| {
        if let Some(lengths) = observations.borrow_mut().as_mut() {
            assert!(bytes.iter().all(|byte| *byte == 0));
            lengths.push(bytes.len());
        }
    });
}

fn observe_wipes(action: impl FnOnce()) -> Vec<usize> {
    WIPES.with(|observations| *observations.borrow_mut() = Some(Vec::new()));
    action();
    WIPES.with(|observations| observations.borrow_mut().take().unwrap())
}

fn bytes(value: &[u8]) -> SecretBytes {
    SecretBytes::from_secret(Zeroizing::new(value.to_vec()))
}

#[test]
fn replacement_removal_and_storage_drop_erase_owned_rows() {
    let store = MemoryStorage::default();
    store
        .write::<1>(b"test", b"id", bytes(b"first secret"))
        .unwrap();
    let replaced = observe_wipes(|| {
        store
            .write::<1>(b"test", b"id", bytes(b"replacement secret"))
            .unwrap();
    });
    assert!(replaced.contains(&b"first secret".len()));
    let removed = observe_wipes(|| store.delete::<1>(b"test", b"id").unwrap());
    assert!(removed.contains(&b"replacement secret".len()));
    assert!(store.values.read().unwrap().is_empty());
    store
        .write::<1>(b"test", b"id", bytes(b"final secret"))
        .unwrap();
    let dropped = observe_wipes(|| drop(store));
    assert!(dropped.contains(&b"final secret".len()));
    assert!(dropped.contains(&(b"test".len() + b"id".len() + 2)));
}

#[test]
fn list_edit_erases_removed_material_and_preserves_failed_rows() {
    let store = MemoryStorage::default();
    store.append::<1>(b"list", b"id", bytes(b"first")).unwrap();
    store.append::<1>(b"list", b"id", bytes(b"second")).unwrap();
    let wiped = observe_wipes(|| {
        store
            .remove_item::<1>(b"list", b"id", bytes(b"first"))
            .unwrap();
    });
    assert!(wiped.contains(&b"first".len()));
    let key = build_key_from_slice::<1>(b"list", b"id").unwrap();
    let rows = store.values.read().unwrap();
    let list: Vec<SecretBytes> = serde_json::from_slice(&rows[&key]).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(&*list[0], b"second");
    drop(rows);
    store
        .write::<1>(b"list", b"id", bytes(b"invalid JSON"))
        .unwrap();
    assert_eq!(
        store.append::<1>(b"list", b"id", bytes(b"candidate")),
        Err(MemoryStorageError::SerializationError)
    );
    assert_eq!(&*store.values.read().unwrap()[&key], b"invalid JSON");
}

#[test]
fn serialized_buffer_limit_and_partial_failure_fail_closed() {
    struct FailsAfterSecret;
    impl Serialize for FailsAfterSecret {
        fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            let mut sequence = serializer.serialize_seq(None)?;
            sequence.serialize_element(b"partial secret")?;
            Err(serde::ser::Error::custom("deliberate failure"))
        }
    }
    assert!(serialize(&FailsAfterSecret).is_err());
    assert!(SecretBytes::concat(&[&vec![1; bytes::MAX_SERIALIZED_BYTES + 1]]).is_err());
    assert!(serde_json::from_slice::<SecretBytes>(b"[1,256]").is_err());
}

#[test]
fn debug_never_discloses_row_material_and_poisoned_lock_returns_error() {
    let store = MemoryStorage::default();
    store
        .write::<1>(b"private key", b"id", bytes(b"sensitive row"))
        .unwrap();
    let debug = format!("{store:?}");
    assert!(!debug.contains("sensitive"));
    assert!(!debug.contains("private"));
    let _ = std::panic::catch_unwind(|| {
        let _guard = store.values.write().unwrap();
        panic!("poison storage lock");
    });
    assert_eq!(
        store.delete::<1>(b"private key", b"id"),
        Err(MemoryStorageError::LockPoisoned)
    );
}
