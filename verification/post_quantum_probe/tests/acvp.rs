use ml_dsa::{Keypair, MlDsa65, SigningKey};
use ml_kem::{DecapsulationKey, KeyExport, MlKem768};
use sha2::{Digest, Sha256};

// ACVP keyGen tgId 2, tcId 26..=50. Compare SHA-256 of the full
// standard encodings so that expanded test secrets need not be stored.
fn check_cases(vectors: &str, generate: impl Fn(&[u8]) -> (Vec<u8>, Vec<u8>)) {
    assert_eq!(vectors.lines().count(), 25);
    for (index, row) in vectors.lines().enumerate() {
        let values: Vec<_> = row.split_whitespace().collect();
        let [id, seed, pk, sk] = values.as_slice() else {
            panic!("malformed test vector")
        };
        assert_eq!(id.parse::<usize>().unwrap(), index + 26);
        let (public, private) = generate(&hex::decode(seed).unwrap());
        assert_eq!(hex::encode(Sha256::digest(public)), *pk, "public tcId {id}");
        assert_eq!(
            hex::encode(Sha256::digest(private)),
            *sk,
            "private tcId {id}"
        );
    }
}

#[test]
#[allow(deprecated)] // ACVP tests expanded encodings.
fn acvp_ml_kem_768_keygen() {
    use ml_kem::ExpandedKeyEncoding;
    check_cases(include_str!("../fixtures/mlkem-keygen.txt"), |seed| {
        let key = DecapsulationKey::<MlKem768>::from_seed(seed.try_into().unwrap());
        (
            key.encapsulation_key().to_bytes().to_vec(),
            key.to_expanded_bytes().to_vec(),
        )
    });
}

#[test]
#[allow(deprecated)] // ACVP tests expanded encodings.
fn acvp_ml_dsa_65_keygen() {
    check_cases(include_str!("../fixtures/mldsa-keygen.txt"), |seed| {
        let key = SigningKey::<MlDsa65>::from_seed(seed.try_into().unwrap());
        (
            key.verifying_key().encode().to_vec(),
            key.expanded_key().to_expanded().to_vec(),
        )
    });
}

#[test]
fn acvp_pure_ml_dsa_65_external_signatures() {
    let fixtures = include_str!("../fixtures/mldsa-signatures.txt");
    assert_eq!(fixtures.lines().count(), 2);
    for (row, (group, case)) in fixtures.lines().zip([("3", "32"), ("15", "213")]) {
        let parts: Vec<_> = row.split_whitespace().collect();
        let [tg, tc, pk, message, context, sig] = parts.as_slice() else {
            panic!("invalid signature fixture")
        };
        assert_eq!((*tg, *tc), (group, case));
        assert!(verify_hex(pk, message, context, sig));
        assert!(!verify_hex(pk, message, "", sig));
    }
}

fn verify_hex(pk: &str, message: &str, context: &str, sig: &str) -> bool {
    use ml_dsa::{Signature, VerifyingKey};
    let pk = hex::decode(pk).unwrap();
    let key = VerifyingKey::<MlDsa65>::decode(pk.as_slice().try_into().unwrap());
    let message = hex::decode(message.trim_matches('-')).unwrap();
    let ctx = hex::decode(context.trim_matches('-')).unwrap();
    let sig = hex::decode(sig).unwrap();
    Signature::<MlDsa65>::try_from(sig.as_slice())
        .is_ok_and(|s| key.verify_with_context(&message, &ctx, &s))
}

#[test]
fn acvp_sigver_acceptance_matches() {
    let rows = include_str!("../fixtures/mldsa-verify.txt");
    assert_eq!(rows.lines().count(), 3);
    for (index, row) in rows.lines().enumerate() {
        let fields: Vec<_> = row.split_whitespace().collect();
        let [id, valid, pk, msg, ctx, sig] = fields.as_slice() else {
            panic!("invalid sigVer fixture")
        };
        assert_eq!(id.parse::<usize>().unwrap(), 31 + index);
        assert_eq!(
            verify_hex(pk, msg, ctx, sig),
            valid.parse::<bool>().unwrap()
        );
    }
}

#[test]
fn acvp_ml_kem_encapsulation() {
    use ml_kem::{EncapsulationKey, TryKeyInit};
    let rows = include_str!("../fixtures/mlkem-encap.txt");
    assert_eq!(rows.lines().count(), 3);
    for (index, row) in rows.lines().enumerate() {
        let fields: Vec<_> = row.split_whitespace().collect();
        let [id, pk, coins, enc_hash, secret] = fields.as_slice() else {
            panic!("invalid encap fixture")
        };
        assert_eq!(id.parse::<usize>().unwrap(), 26 + index);
        let key = EncapsulationKey::<MlKem768>::new_from_slice(&hex::decode(pk).unwrap()).unwrap();
        let coins = hex::decode(coins).unwrap();
        let (enc, ss) = key.encapsulate_deterministic(coins.as_slice().try_into().unwrap());
        assert_eq!(hex::encode(Sha256::digest(enc)), *enc_hash);
        assert_eq!(hex::encode(ss), *secret);
    }
}
