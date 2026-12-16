// Synthetic interoperation fixtures only. This crate has no production target.
mod support;

use hpke::{
    Deserializable, Kem, OpModeS, Serializable, aead::AesGcm256, kdf::HkdfSha384, kem::XWing,
};
use sha2::{Digest, Sha256};
use std::io::Write;
use support::{MESSAGE, open, seal};
use x_wing::{Decapsulate, DecapsulationKey, Decapsulator, KeyExport};

#[test]
fn appendix_c_all_three_vectors() {
    let vectors = include_str!("../fixtures/xwing-11.txt");
    assert_eq!(vectors.lines().count(), 3);
    for row in vectors.lines() {
        let values: Vec<_> = row
            .split_whitespace()
            .map(|s| hex::decode(s).unwrap())
            .collect();
        let [seed, coins, public_hash, enc_hash, expected_ss] = values.as_slice() else {
            panic!("invalid vector")
        };
        let sk = DecapsulationKey::from(<[u8; 32]>::try_from(seed.as_slice()).unwrap());
        let pk = sk.encapsulation_key();
        assert_eq!(&Sha256::digest(pk.to_bytes())[..], public_hash);
        let (enc, ss) = pk.encapsulate_deterministic(coins.as_slice().try_into().unwrap());
        assert_eq!(&Sha256::digest(&enc)[..], enc_hash);
        assert_eq!(&ss[..], expected_ss);
        assert_eq!(sk.decapsulate(&enc), ss);
    }
}

#[test]
fn rust_writes_signed_file() {
    let object = seal(MESSAGE);
    assert_eq!(open(&object).unwrap(), MESSAGE);
    if let Some(path) = std::env::var_os("CVT_PQ_RUST_FIXTURE_OUT") {
        std::fs::File::create_new(path)
            .unwrap()
            .write_all(&object)
            .unwrap();
    }
}

#[test]
fn go_writes_rust_reads() {
    let wire = include_bytes!("../fixtures/go-signed.probe");
    assert_eq!(open(wire).unwrap(), MESSAGE);
    if let Some(path) = std::env::var_os("CVT_PQ_GO_FIXTURE_IN") {
        assert_eq!(open(&std::fs::read(path).unwrap()).unwrap(), MESSAGE);
    }
}

#[test]
fn derived_seed_differs_from_xwing_11_section_5_6() {
    // Python hashlib.shake_256(b"CVT probe derive").hexdigest(32).
    let draft_seed = "0e1fcb1077d76afd937c94547cbc9c8b54edc44ab0164794d1c09015c4f989b8";
    let (sk, _) = XWing::derive_keypair(b"CVT probe derive");
    assert_ne!(
        hex::encode(sk.to_bytes()),
        draft_seed,
        "repeat provider profile review"
    );
}

#[test]
fn empty_and_full_chunk_have_authenticated_end() {
    for len in [0, 1, 256 * 1024] {
        let input = vec![42; len];
        let wire = seal(&input);
        assert_eq!(open(&wire).unwrap(), input);
        assert!(open(&wire[..wire.len() - 3309]).is_err());
    }
}

#[test]
fn reject_modified_or_unsigned_delivery() {
    let wire = include_bytes!("../fixtures/go-signed.probe");
    for index in [
        0,
        8,
        9,
        10,
        12,
        28,
        60,
        61,
        93,
        94,
        1214,
        1262,
        1320,
        1410,
        wire.len() - 1,
    ] {
        let mut changed = wire.to_vec();
        changed[index] ^= 1;
        assert!(open(&changed).is_err(), "accepted modification at {index}");
    }
    for len in [0, 10, 94, 1262, wire.len() - 3309, wire.len() - 1] {
        assert!(open(&wire[..len]).is_err());
    }
    let mut extra = wire.to_vec();
    extra.push(0);
    assert!(open(&extra).is_err());
}

#[test]
fn candidate_noncontributory_behavior_differs_from_go() {
    let (_, pk) = XWing::gen_keypair();
    let mut bytes = pk.to_bytes();
    bytes[1184..].fill(0);
    let low = <XWing as Kem>::PublicKey::from_bytes(&bytes).unwrap();
    assert!(
        hpke::setup_sender::<AesGcm256, HkdfSha384, XWing>(&OpModeS::Base, &low, b"").is_ok(),
        "candidate behavior changed: repeat differential review"
    );
    bytes[..3].fill(0xff);
    assert!(<XWing as Kem>::PublicKey::from_bytes(&bytes).is_err());
}

#[test]
fn profile_rejects_low_order_public_components_and_invalid_seed_lengths() {
    let seed = [42; 32];
    let sk = support::import_recipient_seed(&seed).unwrap();
    let mut pk = XWing::sk_to_pk(&sk).to_bytes();
    assert!(support::import_recipient_public(&pk).is_ok());
    assert!(support::import_recipient_seed(&seed[..31]).is_err());
    assert!(support::import_recipient_seed(&[0; 33]).is_err());
    assert!(support::import_recipient_public(&pk[..1215]).is_err());
    for first in [0, 1] {
        for high in [0, 128] {
            pk[1184..].fill(0);
            pk[1184] = first;
            pk[1215] = high;
            assert!(support::import_recipient_public(&pk).is_err());
        }
    }
}
