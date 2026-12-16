use super::{
    config::{Config, Kdf},
    engine, ffi, recovery, sampling,
};
use crate::error::NativeError;
use crate::{
    protected_secret,
    secure_memory::{self, SecureRegion},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

fn config() -> Config {
    Config {
        version: 1,
        salt: URL_SAFE_NO_PAD.encode([7u8; 32]),
        purpose: "example.com".into(),
        account: "alice".into(),
        revision: 1,
        length: 32,
        alphabet: "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%&*".into(),
        required_classes: 15,
        stages: vec![0, 2],
        use_master: false,
        use_biometric: false,
        kdf: Kdf {
            memory_kib: 65536,
            iterations: 3,
            parallelism: 4,
        },
    }
}

fn region(bytes: &[u8]) -> SecureRegion {
    secure_memory::set_unlocked_session_consent(true);
    let mut region = SecureRegion::allocate(bytes.len()).unwrap();
    region.replace(bytes).unwrap();
    region
}

struct Credential(u64);
impl Credential {
    fn new(bytes: &[u8]) -> Self {
        Self(
            protected_secret::insert_credential_region(region(bytes))
                .unwrap()
                .0,
        )
    }
}
impl Drop for Credential {
    fn drop(&mut self) {
        protected_secret::destroy(self.0).unwrap();
    }
}

#[test]
fn strict_config_and_resource_bounds() {
    let mut cfg = config();
    cfg.validate().unwrap();
    cfg.kdf.memory_kib = 1024;
    assert_eq!(cfg.validate(), Err(NativeError::InvalidParameter));
    cfg = config();
    cfg.stages = vec![0, 0];
    assert!(cfg.validate().is_err());
    cfg = config();
    cfg.alphabet = "aaaa".into();
    assert!(cfg.validate().is_err());
    cfg = config();
    cfg.alphabet = "abcd".into();
    assert!(cfg.validate().is_err());
    let mut value = serde_json::to_value(config()).unwrap();
    value["disableBaseLayer"] = true.into();
    assert!(Config::parse(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn mapping_v1_matches_independent_hkdf_and_argon2id_vectors() {
    use super::mapping::Mode;
    // Public fixtures checked with Node crypto.hkdfSync and crypto.argon2Sync.
    let factor = Credential::new(URL_SAFE_NO_PAD.encode([1; 32]).as_bytes());
    let pass = Credential::new(" 密码🔑 ".as_bytes());
    let salt = [7; 32];
    let raw = Mode::Raw.derive(&salt, 0, factor.0).unwrap();
    let combined = Mode::Combined.derive(&salt, pass.0, factor.0).unwrap();
    let hex = |key: &SecureRegion| {
        key.with_bytes(|b| b.iter().map(|v| format!("{v:02x}")).collect::<String>())
    };
    assert_eq!(
        hex(&raw),
        "a3105157f5fa4b1ec6ccf8bc9b91364d0b948c899260665b92273f83466ab85b"
    );
    assert_eq!(
        hex(&combined),
        "6677b738d6cae4caa2fbcbfbb5edbd1ff3643f41e2026464024dd805a22dcfcc"
    );
    assert_ne!(
        hex(&raw),
        hex(&Mode::Raw.derive(&[8; 32], 0, factor.0).unwrap())
    );
    assert!(Mode::Raw.derive(&salt, 0, pass.0).is_err());
    assert!(Mode::parse(2, 0, factor.0).is_err());
    assert!(Mode::parse(1, pass.0, factor.0).is_err());
    assert!(Mode::parse(1, 0, 0).is_err());
    assert!(Mode::parse(3, pass.0, factor.0).is_err());
}

#[test]
fn deterministic_items_domains_and_all_cipher_stages() {
    let root = region(&[42u8; 32]);
    let mut cfg = config();
    let seed = engine::item_seed(&root, &cfg, 0).unwrap();
    let one = sampling::password(&seed, &cfg).unwrap();
    let repeated = sampling::password(&engine::item_seed(&root, &cfg, 0).unwrap(), &cfg).unwrap();
    one.with_bytes(|a| repeated.with_bytes(|b| assert_eq!(a, b)));
    let other = sampling::password(&engine::item_seed(&root, &cfg, 1).unwrap(), &cfg).unwrap();
    one.with_bytes(|a| other.with_bytes(|b| assert_ne!(a, b)));
    let suites = [
        vec![0],
        vec![2],
        vec![3],
        vec![4],
        vec![5],
        vec![6],
        vec![7],
        vec![0, 2],
        vec![0, 4],
        vec![0, 3],
        vec![0, 4, 3],
        vec![0, 5, 6],
        vec![0, 4, 3, 5, 6],
        vec![0, 7],
        vec![7, 5, 6],
        vec![0, 4, 3, 5, 6, 7],
        vec![0, 2, 4, 3, 5, 6, 7],
    ];
    for stages in suites {
        cfg.stages = stages;
        let seed = engine::item_seed(&root, &cfg, 0).unwrap();
        let output = sampling::password(&seed, &cfg).unwrap();
        assert_eq!(output.len(), 32);
    }
    cfg = config();
    cfg.purpose = "different.example".into();
    let other = sampling::password(&engine::item_seed(&root, &cfg, 0).unwrap(), &cfg).unwrap();
    one.with_bytes(|a| other.with_bytes(|b| assert_ne!(a, b)));
}

#[test]
fn required_factors_never_silently_downgrade() {
    let short = Credential::new(b"short");
    let mut cfg = config();
    cfg.use_master = true;
    assert!(matches!(
        engine::derive_root(&cfg, short.0, 0, 0),
        Err(NativeError::InvalidParameter)
    ));
    cfg.use_master = false;
    cfg.use_biometric = true;
    assert!(matches!(
        engine::derive_root(&cfg, short.0, 0, 0),
        Err(NativeError::InvalidParameter)
    ));
    cfg.use_biometric = false;
    assert!(matches!(
        engine::derive_root(&cfg, 0, 0, 0),
        Err(NativeError::InvalidParameter)
    ));
}

#[test]
fn every_secret_factor_changes_the_root_and_framing_is_unambiguous() {
    let mut cfg = config();
    cfg.use_master = true;
    cfg.use_biometric = true;
    let short = Credential::new(b"ab");
    let master = Credential::new(b"c");
    let factor = Credential::new(URL_SAFE_NO_PAD.encode([1; 32]).as_bytes());
    let baseline = engine::derive_root(&cfg, short.0, master.0, factor.0).unwrap();
    let other_short = Credential::new(b"a");
    let other_master = Credential::new(b"bc");
    let other_factor = Credential::new(URL_SAFE_NO_PAD.encode([2; 32]).as_bytes());
    for (a, b, c) in [
        (other_short.0, master.0, factor.0),
        (short.0, other_master.0, factor.0),
        (short.0, master.0, other_factor.0),
        (other_short.0, other_master.0, factor.0),
    ] {
        let changed = engine::derive_root(&cfg, a, b, c).unwrap();
        baseline.with_bytes(|a| changed.with_bytes(|b| assert_ne!(a, b)));
    }
}

#[test]
fn configuration_fields_and_stage_order_separate_outputs() {
    let root = region(&[42; 32]);
    let baseline = engine::item_seed(&root, &config(), 0).unwrap();
    let changes = [
        ("purpose", serde_json::json!("another.site")),
        ("account", serde_json::json!("bob")),
        ("revision", serde_json::json!(2)),
        ("length", serde_json::json!(33)),
        ("alphabet", serde_json::json!("abcABC123!")),
        ("requiredClasses", serde_json::json!(7)),
        ("stages", serde_json::json!([2, 0])),
        ("useMaster", serde_json::json!(true)),
        ("useBiometric", serde_json::json!(true)),
        (
            "kdf",
            serde_json::json!({"memoryKib":131072,"iterations":4,"parallelism":4}),
        ),
    ];
    for (field, value) in changes {
        let mut cfg = serde_json::to_value(config()).unwrap();
        cfg[field] = value;
        let parsed = Config::parse(&serde_json::to_vec(&cfg).unwrap()).unwrap();
        let changed = engine::item_seed(&root, &parsed, 0).unwrap();
        baseline.with_bytes(|a| changed.with_bytes(|b| assert_ne!(a, b, "{field}")));
    }
}

#[test]
fn unicode_sampling_preserves_scalars_and_class_constraints() {
    let mut cfg = config();
    cfg.alphabet = "aA2🙂é".into();
    let root = region(&[43; 32]);
    for index in 0..20 {
        let seed = engine::item_seed(&root, &cfg, index).unwrap();
        let output = sampling::password(&seed, &cfg).unwrap();
        output.with_bytes(|bytes| {
            let text = std::str::from_utf8(bytes).unwrap();
            assert_eq!(text.chars().count(), cfg.length);
            assert!(text.chars().all(|c| cfg.alphabet.contains(c)));
            assert_eq!(
                text.chars()
                    .fold(0, |bits, c| bits | super::config::class(c)),
                15
            );
        });
    }
}

#[test]
fn restored_factor_reproduces_both_mapping_outputs_after_original_is_disposed() {
    use super::mapping::Mode;
    let profile = config();
    let salt = URL_SAFE_NO_PAD.decode(&profile.salt).unwrap();
    let derive = |factor: &Credential| {
        let pass = Credential::new(b"synthetic mapping input");
        [
            Mode::Raw.derive(&salt, 0, factor.0).unwrap(),
            Mode::Combined.derive(&salt, pass.0, factor.0).unwrap(),
        ]
    };
    let (before, backup, key) = {
        let original = Credential::new(URL_SAFE_NO_PAD.encode([17; 32]).as_bytes());
        let (backup, key) = recovery::export(original.0, &profile.salt).unwrap();
        (derive(&original), backup, key)
    };
    let key = Credential(protected_secret::insert_credential_region(key).unwrap().0);
    let recovered = recovery::restore(key.0, &profile.salt, &backup).unwrap();
    let fresh = Credential(protected_secret::insert_credential_region(recovered).unwrap().0);
    for (expected, actual) in before.iter().zip(derive(&fresh)) {
        assert!(expected.with_bytes(|a| actual.with_bytes(|b| a == b)));
    }
}

#[test]
fn encrypted_recovery_roundtrip_tampering_and_profile_binding() {
    let factor = Credential::new(&URL_SAFE_NO_PAD.encode([99u8; 32]).into_bytes());
    let salt = config().salt;
    let (backup, key) = recovery::export(factor.0, &salt).unwrap();
    let key = Credential(protected_secret::insert_credential_region(key).unwrap().0);
    let restored = recovery::restore(key.0, &salt, &backup).unwrap();
    protected_secret::with_credential_bytes(factor.0, |bytes| {
        restored.with_bytes(|restored| assert_eq!(bytes, restored));
        Ok(())
    })
    .unwrap();
    assert!(recovery::restore(key.0, &URL_SAFE_NO_PAD.encode([8u8; 32]), &backup).is_err());
    let wrong = Credential::new(URL_SAFE_NO_PAD.encode([2u8; 32]).as_bytes());
    assert!(recovery::restore(wrong.0, &salt, &backup).is_err());
    let mut tampered: serde_json::Value = serde_json::from_slice(&backup).unwrap();
    tampered["ciphertext"] = URL_SAFE_NO_PAD.encode([1u8; 59]).into();
    assert!(recovery::restore(key.0, &salt, &serde_json::to_vec(&tampered).unwrap()).is_err());
}

#[test]
fn native_generation_is_deterministic_and_batch_prefix_stable() {
    let _slot = super::jobs::test_job_slot();
    let short = Credential::new(b"remember me");
    let bytes = serde_json::to_vec(&config()).unwrap();
    let mut handles = [0u64; 3];
    let code = ffi::cvt_password_derivation_generate(
        bytes.as_ptr(),
        bytes.len(),
        short.0,
        0,
        0,
        3,
        handles.as_mut_ptr(),
        handles.len(),
    );
    assert_eq!(code, 0);
    let outputs: Vec<Credential> = handles.into_iter().map(Credential).collect();
    // Independently generated using Python cryptography Argon2id/HKDF/AESGCM
    // and PyCryptodome XChaCha20-Poly1305, with the documented wire encoding.
    for (output, expected) in outputs.iter().zip([
        "h6n2YvNGGoqSTscCO@%NjlJa%Gj!lWsA",
        "Yo!#q7jXql*pnZbA!rsyO9QoITBXeo95",
        "JCmzRIjD8y1TWwmoCQTJHleK$K5FoT#2",
    ]) {
        protected_secret::with_credential_bytes(output.0, |bytes| {
            assert_eq!(bytes, expected.as_bytes());
            Ok(())
        })
        .unwrap();
    }
    let mut repeat = 0;
    assert_eq!(
        ffi::cvt_password_derivation_generate(
            bytes.as_ptr(),
            bytes.len(),
            short.0,
            0,
            0,
            1,
            &mut repeat,
            1
        ),
        0
    );
    let repeat = Credential(repeat);
    protected_secret::with_credential_bytes(outputs[0].0, |a| {
        protected_secret::with_credential_bytes(repeat.0, |b| {
            assert_eq!(a, b);
            Ok(())
        })
    })
    .unwrap();
}

#[test]
fn native_job_owns_inputs_until_completion_and_delivers_once() {
    use super::jobs::*;
    let _slot = test_job_slot();
    let bytes = serde_json::to_vec(&config()).unwrap();
    let short = Credential::new(b"remember me");
    let mut job = 0;
    assert_eq!(
        cvt_password_derivation_job_start(bytes.as_ptr(), bytes.len(), short.0, 0, 0, 1, &mut job),
        0
    );
    drop(short); // UI ownership can be released immediately after start.
    let mut status = 0;
    // Even a completed password must never be copied into a key-file buffer.
    let mut key_bytes = [0; 32];
    let mut code = 0;
    for _ in 0..1500 {
        code = cvt_fingerprint_mapping_poll(job, &mut status, key_bytes.as_mut_ptr(), 32);
        assert_eq!(status, 0);
        assert_eq!(key_bytes, [0; 32]);
        if code != 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_eq!(code, NativeError::InvalidHandle.code());
    let mut handle = 0;
    let mut count = 0;
    assert_eq!(
        cvt_password_derivation_job_poll(job, &mut status, &mut handle, 1, &mut count),
        0
    );
    assert_eq!(status, 1);
    assert_eq!(count, 1);
    let output = Credential(handle);
    protected_secret::with_credential_bytes(output.0, |bytes| {
        assert_eq!(bytes, b"h6n2YvNGGoqSTscCO@%NjlJa%Gj!lWsA");
        Ok(())
    })
    .unwrap();
    assert_ne!(
        cvt_password_derivation_job_poll(job, &mut status, &mut handle, 1, &mut count),
        0
    );
    assert_eq!(cvt_password_derivation_job_destroy(job), 0);
}

#[test]
fn mapping_job_delivers_bytes_once_and_only_through_the_export_api() {
    use super::jobs::*;
    let _slot = test_job_slot();
    let salt = config().salt;
    let factor = Credential::new(URL_SAFE_NO_PAD.encode([1; 32]).as_bytes());
    let mut job = 0;
    assert_eq!(
        cvt_fingerprint_mapping_start(salt.as_ptr(), salt.len(), 1, 0, factor.0, &mut job),
        0
    );
    drop(factor);
    let (mut status, mut handle, mut count) = (0, 0, 0);
    let mut key = [0; 32];
    assert_ne!(
        cvt_fingerprint_mapping_poll(job, &mut status, key.as_mut_ptr(), 31),
        0
    );
    let mut code = 0;
    for _ in 0..1000 {
        code = cvt_password_derivation_job_poll(job, &mut status, &mut handle, 1, &mut count);
        assert_eq!((status, count, handle), (0, 0, 0));
        if code != 0 {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert_eq!(code, NativeError::InvalidHandle.code());
    assert_eq!(
        cvt_fingerprint_mapping_poll(job, &mut status, key.as_mut_ptr(), 32),
        0
    );
    assert_eq!(status, 1);
    assert_ne!(key, [0; 32]);
    key.fill(0);
    assert_ne!(
        cvt_fingerprint_mapping_poll(job, &mut status, key.as_mut_ptr(), 32),
        0
    );
    assert_eq!(key, [0; 32]);
    assert_eq!(cvt_password_derivation_job_destroy(job), 0);
}

#[test]
fn cancelled_job_cannot_deliver_or_restart_concurrently() {
    use super::jobs::*;
    let _slot = test_job_slot();
    let bytes = serde_json::to_vec(&config()).unwrap();
    let short = Credential::new(b"cancel this operation");
    let mut job = 0;
    assert_eq!(
        cvt_password_derivation_job_start(bytes.as_ptr(), bytes.len(), short.0, 0, 0, 20, &mut job),
        0
    );
    let mut second = 0;
    assert_eq!(
        cvt_password_derivation_job_start(
            bytes.as_ptr(),
            bytes.len(),
            short.0,
            0,
            0,
            1,
            &mut second
        ),
        NativeError::Conflict.code()
    );
    assert_eq!(cvt_password_derivation_job_destroy(job), 0);
    let mut status = 0;
    let mut handle = 0;
    let mut count = 0;
    assert_ne!(
        cvt_password_derivation_job_poll(job, &mut status, &mut handle, 1, &mut count),
        0
    );
    assert_eq!(handle, 0);
    // Ensure the cancelled worker has relinquished its one process-wide slot.
    for _ in 0..1000 {
        let code = cvt_password_derivation_job_start(
            bytes.as_ptr(),
            bytes.len(),
            short.0,
            0,
            0,
            1,
            &mut second,
        );
        if code == 0 {
            cvt_password_derivation_job_destroy(second);
            break;
        }
        assert_eq!(code, NativeError::Conflict.code());
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert_ne!(second, 0);
    std::thread::sleep(std::time::Duration::from_millis(100));
}
