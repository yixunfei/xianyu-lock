//! Read-only verifier for the candidate CVTPQFS1 detached file manifest.
use ml_dsa::{MlDsa65, Signature, VerifyingKey, pkcs8::DecodePublicKey};
use sha2::{Digest, Sha256, Sha512};
use std::{
    env,
    fs::File,
    io::{self, Read},
    path::Path,
    process::ExitCode,
};

const FILE_LIMIT: u64 = 256 * 1024 * 1024;
const SIGNATURE_SIZE: usize = 3309;
const HEADER: &[u8; 12] = b"CVTPQFS1\x01\x01\xff\x01";
const CONTEXT: &[u8] = b"CVT/probe/file-manifest/1";

fn bounded_file(path: &Path, maximum: usize) -> Result<Vec<u8>, &'static str> {
    let file = File::open(path).map_err(|_| "could not open input")?;
    if !file
        .metadata()
        .map_err(|_| "could not inspect input")?
        .is_file()
    {
        return Err("regular file required");
    }
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "read failed")?;
    if bytes.len() > maximum {
        return Err("input too large");
    }
    Ok(bytes)
}
fn signer_kid(key: &VerifyingKey<MlDsa65>) -> [u8; 32] {
    let mut hash = Sha256::new();
    let public = key.encode();
    for field in [b"CVT/KID/1".as_slice(), b"signer", b"ML-DSA-65", &public] {
        hash.update((field.len() as u32).to_be_bytes());
        hash.update(field);
    }
    hash.finalize().into()
}
fn verify(
    file: &Path,
    public_key: &Path,
    pinned_kid: &str,
    detached: &Path,
) -> Result<(), &'static str> {
    let pin: [u8; 32] = hex::decode(pinned_kid)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or("expected a full 64-digit signer KID")?;
    let public = bounded_file(public_key, 2048)?;
    let key = VerifyingKey::<MlDsa65>::from_public_key_der(&public)
        .map_err(|_| "invalid ML-DSA-65 SubjectPublicKeyInfo")?;
    let kid = signer_kid(&key);
    if pin != kid {
        return Err("signer KID mismatch");
    }
    const MANIFEST_SIZE: usize = 12 + 32 + 8 + 64;
    let blob = bounded_file(detached, MANIFEST_SIZE + SIGNATURE_SIZE)?;
    if blob.len() != MANIFEST_SIZE + SIGNATURE_SIZE {
        return Err("invalid signed manifest size");
    }
    let (manifest, signature) = blob.split_at(MANIFEST_SIZE);
    if &manifest[..12] != HEADER || manifest[12..44] != kid {
        return Err("unexpected manifest type or signer");
    }
    let len = u64::from_be_bytes(manifest[44..52].try_into().unwrap());
    if len > FILE_LIMIT {
        return Err("file exceeds product limit");
    }
    let sig = Signature::<MlDsa65>::try_from(signature).map_err(|_| "invalid signature")?;
    if !key.verify_with_context(manifest, CONTEXT, &sig) {
        return Err("invalid signature");
    }

    let content = File::open(file).map_err(|_| "could not open signed file")?;
    let meta = content
        .metadata()
        .map_err(|_| "could not inspect signed file")?;
    if !meta.is_file() || meta.len() != len {
        return Err("file length mismatch");
    }
    let mut hash = Sha512::new();
    let copied = io::copy(&mut content.take(len + 1), &mut hash).map_err(|_| "file read failed")?;
    if copied != len || hash.finalize()[..] != manifest[52..] {
        return Err("file content mismatch");
    }
    Ok(())
}
fn main() -> ExitCode {
    let args: Vec<_> = env::args_os().skip(1).collect();
    let [file, key, kid, signature] = args.as_slice() else {
        eprintln!("usage: verify_file FILE PUBLIC_KEY.der PINNED_KID SIGNATURE.cvtsig");
        return ExitCode::from(2);
    };
    match verify(
        file.as_ref(),
        key.as_ref(),
        kid.to_str().unwrap_or(""),
        signature.as_ref(),
    ) {
        Ok(()) => {
            println!("ML-DSA-65 file manifest verified with the supplied signer KID.");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("Verification failed: {error}");
            ExitCode::FAILURE
        }
    }
}
