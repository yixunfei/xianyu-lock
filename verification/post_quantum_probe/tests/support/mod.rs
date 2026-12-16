//! Experimental signed, single-chunk file profile. Only linked into tests.
use aes_gcm::{
    Aes256Gcm, KeyInit,
    aead::{Aead, Payload},
};
use hkdf::Hkdf;
use hpke::{
    Deserializable, Kem, OpModeR, OpModeS, Serializable, aead, kdf::HkdfSha384, kem::XWing,
};
use ml_dsa::{Keypair, MlDsa65, Signature, SigningKey};
use sha2::{Digest, Sha256, Sha384, Sha512};

pub const MESSAGE: &[u8] = b"CVT public migration fixture\n";
const SIGN_CONTEXT: &[u8] = b"CVT/probe/delivery/1";
const PREFIX_LEN: usize = 94;
const WRAP_LEN: usize = 1120 + 48;
const META: &[u8] = b"fixture.txt\0text/plain\0";
const MANIFEST_LEN: usize = 8 + META.len() + 16;
const END_LEN: usize = 8 + 64 + 16;
const SIGNATURE_LEN: usize = 3309;
const CHUNK_LIMIT: usize = 256 * 1024;
const OVERHEAD: usize = PREFIX_LEN + WRAP_LEN + MANIFEST_LEN + END_LEN + SIGNATURE_LEN;

// Fixture seeds are public labels, independent from each other.
fn recipient() -> <XWing as Kem>::PrivateKey {
    import_recipient_seed(&Sha256::digest(b"CVT probe recipient")).unwrap()
}
pub fn import_recipient_seed(seed: &[u8]) -> Result<<XWing as Kem>::PrivateKey, ()> {
    // The backup field is the provider's exact 32-byte seed, never generic IKM.
    if seed.len() != 32 {
        return Err(());
    }
    <XWing as Kem>::PrivateKey::from_bytes(seed).map_err(|_| ())
}
pub fn check_public_component(bytes: &[u8]) -> Result<(), ()> {
    let u: [u8; 32] = bytes.try_into().map_err(|_| ())?;
    // All inputs are public. RFC 7748 clamps this scalar to exactly 2^254.
    if x25519_dalek::x25519([0; 32], u) == [0; 32] {
        return Err(());
    }
    Ok(())
}
pub fn import_recipient_public(bytes: &[u8]) -> Result<<XWing as Kem>::PublicKey, ()> {
    let key = <XWing as Kem>::PublicKey::from_bytes(bytes).map_err(|_| ())?;
    check_public_component(&bytes[1184..])?;
    Ok(key)
}
fn signer() -> SigningKey<MlDsa65> {
    SigningKey::from_seed(&<[u8; 32]>::from(Sha256::digest(b"CVT probe sender")).into())
}
fn fields(parts: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    for part in parts {
        out.extend_from_slice(&(u32::try_from(part.len()).unwrap()).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}
fn prefix(id: &[u8]) -> Vec<u8> {
    let pk = XWing::sk_to_pk(&recipient()).to_bytes();
    let vk = signer().verifying_key().encode();
    let mut p = b"CVTPQPR1\x01\x02\xff\x01".to_vec();
    p.extend_from_slice(id);
    p.extend_from_slice(&Sha256::digest(fields(&[
        b"CVT/KID/1",
        b"recipient",
        b"X-Wing",
        &pk,
    ])));
    p.push(1); // Receiver requires a pinned signing key.
    p.extend_from_slice(&Sha256::digest(fields(&[
        b"CVT/KID/1",
        b"signer",
        b"ML-DSA-65",
        &vk,
    ])));
    p.push(1);
    p
}
fn counts(len: usize) -> [u8; 8] {
    let mut out = [0; 8];
    out[..4].copy_from_slice(&(len as u32).to_be_bytes());
    out[4..].copy_from_slice(&u32::from(len != 0).to_be_bytes());
    out
}
fn record(
    seal: bool,
    dek: &[u8],
    h: &[u8],
    role: &[u8],
    count: &[u8],
    input: &[u8],
) -> Result<Vec<u8>, ()> {
    let mut key = [0; 32];
    Hkdf::<Sha384>::new(Some(h), dek)
        .expand(&fields(&[b"CVT/probe/key", role, h]), &mut key)
        .map_err(|_| ())?;
    let cipher = Aes256Gcm::new((&key).into());
    // Profile contains at most one content frame, at index zero.
    let aad = fields(&[b"CVT/probe/record", role, h, &0u32.to_be_bytes(), count]);
    let payload = Payload {
        msg: input,
        aad: &aad,
    };
    let nonce = (&[0u8; 12]).into();
    if seal {
        cipher.encrypt(nonce, payload)
    } else {
        cipher.decrypt(nonce, payload)
    }
    .map_err(|_| ())
}
fn signed_manifest(p: &[u8], h: &[u8], frames: &[u8]) -> Vec<u8> {
    fields(&[b"CVT/probe/signed", p, h, &Sha512::digest(frames)])
}
fn sign_records(p: &[u8], h: &[u8], frames: &[u8]) -> Vec<u8> {
    signer()
        .expanded_key()
        .sign_randomized(
            &signed_manifest(p, h, frames),
            SIGN_CONTEXT,
            &mut getrandom::SysRng,
        )
        .unwrap()
        .encode()
        .to_vec()
}
pub fn seal(plain: &[u8]) -> Vec<u8> {
    assert!(plain.len() <= CHUNK_LIMIT);
    let mut id = [0; 16];
    getrandom::fill(&mut id).unwrap();
    let p = prefix(&id);
    let mut dek = [0; 32];
    getrandom::fill(&mut dek).unwrap();
    let info = fields(&[b"CVT/probe/wrap", &p]);
    let (enc, mut sender) = hpke::setup_sender::<aead::AesGcm256, HkdfSha384, XWing>(
        &OpModeS::Base,
        &import_recipient_public(&XWing::sk_to_pk(&recipient()).to_bytes()).unwrap(),
        &info,
    )
    .unwrap();
    let mut w = enc.to_bytes().to_vec();
    w.extend(sender.seal(&dek, &fields(&[&p, b""])).unwrap());
    let h = Sha384::digest(fields(&[b"CVT/probe/header", &p, &w, b""]));
    let count = counts(plain.len());
    let manifest = [count.as_slice(), META].concat();
    let mut frames = record(true, &dek, &h, b"manifest", b"", &manifest).unwrap();
    if !plain.is_empty() {
        frames.extend(record(true, &dek, &h, b"chunk", &count[4..], plain).unwrap());
    }
    let end = [count.as_slice(), &Sha512::digest(&frames)].concat();
    frames.extend(record(true, &dek, &h, b"end", &count[4..], &end).unwrap());
    let sig = sign_records(&p, &h, &frames);
    [p, w, frames, sig].concat()
}

#[test]
fn signed_corruption_still_requires_valid_hpke_and_record_tags() {
    let original = seal(MESSAGE);
    let manifest_start = PREFIX_LEN + WRAP_LEN;
    let content_start = manifest_start + MANIFEST_LEN;
    let end_start = content_start + MESSAGE.len() + 16;
    let signature_start = original.len() - SIGNATURE_LEN;
    for offset in [
        PREFIX_LEN,
        PREFIX_LEN + 1120,
        manifest_start,
        content_start,
        end_start,
    ] {
        let mut damaged = original.clone();
        damaged[offset] ^= 1;
        let p = &damaged[..PREFIX_LEN];
        let w = &damaged[PREFIX_LEN..manifest_start];
        let h = Sha384::digest(fields(&[b"CVT/probe/header", p, w, b""]));
        let signature = sign_records(p, &h, &damaged[manifest_start..signature_start]);
        damaged[signature_start..].copy_from_slice(&signature);
        assert!(open(&damaged).is_err());
    }
}
pub fn open(input: &[u8]) -> Result<Vec<u8>, ()> {
    if !(OVERHEAD..=OVERHEAD + CHUNK_LIMIT + 16).contains(&input.len()) {
        return Err(());
    }
    let (p, rest) = input.split_at(PREFIX_LEN);
    if p != prefix(&p[12..28]) {
        return Err(());
    }
    let (w, rest) = rest.split_at(WRAP_LEN);
    let (frames, sig) = rest.split_at(rest.len() - SIGNATURE_LEN);
    let h = Sha384::digest(fields(&[b"CVT/probe/header", p, w, b""]));
    let sig = Signature::<MlDsa65>::try_from(sig).map_err(|_| ())?;
    if !signer().verifying_key().verify_with_context(
        &signed_manifest(p, &h, frames),
        SIGN_CONTEXT,
        &sig,
    ) {
        return Err(());
    }
    let enc = <XWing as Kem>::EncappedKey::from_bytes(&w[..1120]).map_err(|_| ())?;
    check_public_component(&w[1088..1120])?;
    let mut receiver = hpke::setup_receiver::<aead::AesGcm256, HkdfSha384, XWing>(
        &OpModeR::Base,
        &recipient(),
        &enc,
        &fields(&[b"CVT/probe/wrap", p]),
    )
    .map_err(|_| ())?;
    let dek = receiver
        .open(&w[1120..], &fields(&[p, b""]))
        .map_err(|_| ())?;
    let (metadata, body) = frames.split_at(MANIFEST_LEN);
    let manifest = record(false, &dek, &h, b"manifest", b"", metadata)?;
    let len = u32::from_be_bytes(manifest[..4].try_into().unwrap()) as usize;
    let count = counts(len);
    if len > CHUNK_LIMIT || manifest != [count.as_slice(), META].concat() {
        return Err(());
    }
    let (chunk, tail) = body.split_at(body.len() - END_LEN);
    if chunk.len() != len + if len == 0 { 0 } else { 16 } {
        return Err(());
    }
    let end = record(false, &dek, &h, b"end", &count[4..], tail)?;
    if end
        != [
            count.as_slice(),
            &Sha512::digest(&frames[..frames.len() - END_LEN]),
        ]
        .concat()
    {
        return Err(());
    }
    if len == 0 {
        Ok(Vec::new())
    } else {
        record(false, &dek, &h, b"chunk", &count[4..], chunk)
    }
}
