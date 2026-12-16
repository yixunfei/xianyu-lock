mod codec;
mod key;
mod private_envelope;
mod recipient;
mod signature;

use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::slice;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::error::{NativeError, NativeResult};
use crate::handle_table::HandleTable;
use crate::protected_secret;

use key::{AsymmetricAlgorithm, AsymmetricKey};

const MAX_KEY_HANDLES: usize = 128;
const MAX_PEM_BYTES: usize = 96 * 1024;
const MAX_MESSAGE_BYTES: usize = 64 * 1024 * 1024;
const MAX_SIGNATURE_BYTES: usize = 3309;
const MAX_CAPSULE_BYTES: usize = 2048;
const MAX_SALT_BYTES: usize = 64;
const SECRET_BYTES: usize = 32;

static KEYS: LazyLock<Mutex<HandleTable<AsymmetricKey>>> =
    LazyLock::new(|| Mutex::new(HandleTable::new(MAX_KEY_HANDLES)));

pub fn generate(algorithm_id: u32, parameter: u32, output_handle: *mut u64) -> NativeResult {
    if output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    let key = Arc::new(AsymmetricKey::generate(
        AsymmetricAlgorithm::try_from(algorithm_id)?,
        parameter,
    )?);
    let handle = lock_keys()?.insert(key)?;
    // SAFETY: output_handle was validated and points to caller-owned writable storage.
    unsafe { output_handle.write(handle) };
    Ok(())
}

pub struct ParseRequest {
    pub pem: *const u8,
    pub pem_len: usize,
    pub passphrase_handle: u64,
    pub output_handle: *mut u64,
}

pub fn parse(request: ParseRequest) -> NativeResult {
    if request.output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the FFI contract requires readable input regions for their
    // declared lengths; input_slice validates null and bounded lengths.
    let pem = unsafe { input_slice(request.pem, request.pem_len, MAX_PEM_BYTES, false) }?;
    let key = Arc::new(with_optional_passphrase(
        request.passphrase_handle,
        |passphrase| codec::parse(pem, passphrase),
    )?);
    let handle = lock_keys()?.insert(key)?;
    // SAFETY: output_handle was validated and points to caller-owned writable storage.
    unsafe { request.output_handle.write(handle) };
    Ok(())
}

pub struct ParseFileRequest {
    pub path_utf8: *const u8,
    pub path_len: usize,
    pub expected_sha256: *const u8,
    pub expected_sha256_len: usize,
    pub passphrase_handle: u64,
    pub output_handle: *mut u64,
}

pub fn parse_file(request: ParseFileRequest) -> NativeResult {
    if request.output_handle.is_null() {
        return Err(NativeError::NullPointer);
    }
    let path = input_path(request.path_utf8, request.path_len)?;
    let mut pem = read_private_file_bounded(&path)?;
    if request.expected_sha256_len != 0 {
        if request.expected_sha256_len != 32 || request.expected_sha256.is_null() {
            pem.zeroize();
            return Err(NativeError::InvalidLength);
        }
        // SAFETY: the caller supplies one readable digest for this call.
        let expected = unsafe { slice::from_raw_parts(request.expected_sha256, 32) };
        if Sha256::digest(&pem).as_slice() != expected {
            pem.zeroize();
            return Err(NativeError::AuthenticationFailed);
        }
    }
    let parsed = with_optional_passphrase(request.passphrase_handle, |passphrase| {
        codec::parse(&pem, passphrase)
    });
    pem.zeroize();
    let handle = lock_keys()?.insert(Arc::new(parsed?))?;
    // SAFETY: output_handle was validated as caller-owned writable storage.
    unsafe { request.output_handle.write(handle) };
    Ok(())
}

fn read_private_file_bounded(path: &Path) -> NativeResult<Vec<u8>> {
    let mut file = open_private_file_without_following(path)?;
    let length = file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .len();
    if length == 0 || length > MAX_PEM_BYTES as u64 {
        return Err(NativeError::InvalidLength);
    }
    let mut bytes = Vec::with_capacity(length as usize);
    Read::by_ref(&mut file)
        .take(MAX_PEM_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| NativeError::InvalidParameter)?;
    if bytes.is_empty() || bytes.len() > MAX_PEM_BYTES {
        bytes.zeroize();
        return Err(NativeError::InvalidLength);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn open_private_file_without_following(path: &Path) -> NativeResult<File> {
    use std::os::unix::fs::OpenOptionsExt;

    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_CLOEXEC | libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| NativeError::InvalidParameter)?;
    if !file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .is_file()
    {
        return Err(NativeError::InvalidParameter);
    }
    Ok(file)
}

#[cfg(windows)]
fn open_private_file_without_following(path: &Path) -> NativeResult<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};

    const GENERIC_READ: u32 = 0x8000_0000;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let file = OpenOptions::new()
        .access_mode(GENERIC_READ)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| NativeError::InvalidParameter)?;
    let attributes = file
        .metadata()
        .map_err(|_| NativeError::InvalidParameter)?
        .file_attributes();
    if attributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(NativeError::InvalidParameter);
    }
    Ok(file)
}

pub struct InfoRequest {
    pub handle: u64,
    pub algorithm_id: *mut u32,
    pub bits: *mut u32,
    pub is_private: *mut u8,
    pub source_was_encrypted: *mut u8,
}

pub fn info(request: InfoRequest) -> NativeResult {
    if request.algorithm_id.is_null()
        || request.bits.is_null()
        || request.is_private.is_null()
        || request.source_was_encrypted.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    let key = get_key(request.handle)?;
    // SAFETY: all output pointers were validated as non-null caller-owned storage.
    unsafe {
        request.algorithm_id.write(key.algorithm() as u32);
        request.bits.write(key.bits());
        request.is_private.write(u8::from(key.is_private()));
        request
            .source_was_encrypted
            .write(u8::from(key.source_was_encrypted));
    }
    Ok(())
}

pub struct ExportRequest {
    pub handle: u64,
    pub private_key: bool,
    pub passphrase_handle: u64,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_len: *mut usize,
}

pub fn export(request: ExportRequest) -> NativeResult {
    if request.output_capacity > MAX_PEM_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if !request.private_key && request.passphrase_handle != 0 {
        return Err(NativeError::InvalidParameter);
    }
    let key = get_key(request.handle)?;
    let mut encoded = with_optional_passphrase(request.passphrase_handle, |passphrase| {
        if request.private_key {
            codec::export_private(&key, passphrase)
        } else {
            codec::export_public(&key)
        }
    })?;
    let result = write_output(
        &encoded,
        request.output,
        request.output_capacity,
        request.output_len,
    );
    encoded.zeroize();
    result
}

pub struct ExportPrivateFileRequest {
    pub handle: u64,
    pub passphrase_handle: u64,
    pub path_utf8: *const u8,
    pub path_len: usize,
    pub output_sha256: *mut u8,
    pub output_sha256_len: usize,
}

pub fn export_private_file(request: ExportPrivateFileRequest) -> NativeResult {
    if request.output_sha256.is_null() || request.output_sha256_len != 32 {
        return Err(NativeError::InvalidLength);
    }
    let path = input_path(request.path_utf8, request.path_len)?;
    if path.exists() {
        return Err(NativeError::InvalidParameter);
    }
    let key = get_key(request.handle)?;
    let mut encoded = with_optional_passphrase(request.passphrase_handle, |passphrase| {
        codec::export_private(&key, passphrase)
    })?;
    let digest: [u8; 32] = Sha256::digest(&encoded).into();
    let result = write_private_file_atomically(&path, &encoded);
    encoded.zeroize();
    result?;
    // SAFETY: the caller supplied a writable 32-byte digest region.
    unsafe { slice::from_raw_parts_mut(request.output_sha256, 32) }.copy_from_slice(&digest);
    Ok(())
}

fn write_private_file_atomically(path: &Path, bytes: &[u8]) -> NativeResult {
    let parent = path.parent().ok_or(NativeError::InvalidParameter)?;
    if !parent.is_dir() {
        return Err(NativeError::InvalidParameter);
    }
    let mut random = [0_u8; 8];
    getrandom::getrandom(&mut random).map_err(|_| NativeError::CryptoFailure)?;
    let token = u64::from_le_bytes(random);
    random.zeroize();
    let mut temporary_name = OsString::from(path.as_os_str());
    temporary_name.push(format!(".cvt-{token:016x}.tmp"));
    let temporary = PathBuf::from(temporary_name);
    let result = (|| {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options
            .open(&temporary)
            .map_err(|_| NativeError::InvalidParameter)?;
        file.write_all(bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| NativeError::CryptoFailure)?;
        drop(file);
        fs::hard_link(&temporary, path).map_err(|_| NativeError::InvalidParameter)?;
        // The destination is committed once the hard link succeeds. Cleanup
        // failure must not be reported as a failed export with a live target.
        let _ = fs::remove_file(&temporary);
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

fn input_path(pointer: *const u8, length: usize) -> NativeResult<PathBuf> {
    // SAFETY: the FFI caller keeps the bounded path buffer alive for this call.
    let bytes = unsafe { input_slice(pointer, length, 32 * 1024, false) }?;
    let value = std::str::from_utf8(bytes).map_err(|_| NativeError::InvalidParameter)?;
    if value.contains('\0') {
        return Err(NativeError::InvalidParameter);
    }
    Ok(PathBuf::from(value))
}

pub fn fingerprint(handle: u64, output: *mut u8, output_len: usize) -> NativeResult {
    if output_len != 32 {
        return Err(NativeError::InvalidLength);
    }
    if output.is_null() {
        return Err(NativeError::NullPointer);
    }
    let key = get_key(handle)?;
    let digest = codec::fingerprint(&key)?;
    // SAFETY: output points to a caller-owned 32-byte writable region.
    unsafe { slice::from_raw_parts_mut(output, output_len) }.copy_from_slice(&digest);
    Ok(())
}

pub struct SignRequest {
    pub handle: u64,
    pub message: *const u8,
    pub message_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
    pub output_len: *mut usize,
}

pub fn sign(request: SignRequest) -> NativeResult {
    if request.output_capacity > MAX_SIGNATURE_BYTES {
        return Err(NativeError::InvalidLength);
    }
    // SAFETY: the caller keeps this bounded input alive for the FFI call.
    let message = unsafe {
        input_slice(
            request.message,
            request.message_len,
            MAX_MESSAGE_BYTES,
            true,
        )
    }?;
    let key = get_key(request.handle)?;
    let mut signature = signature::sign(&key, message)?;
    let result = write_output(
        &signature,
        request.output,
        request.output_capacity,
        request.output_len,
    );
    signature.zeroize();
    result
}

pub struct VerifyRequest {
    pub handle: u64,
    pub message: *const u8,
    pub message_len: usize,
    pub signature: *const u8,
    pub signature_len: usize,
    pub output_valid: *mut u8,
}

pub fn verify(request: VerifyRequest) -> NativeResult {
    if request.output_valid.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: both bounded regions remain alive for this FFI call.
    let message = unsafe {
        input_slice(
            request.message,
            request.message_len,
            MAX_MESSAGE_BYTES,
            true,
        )
    }?;
    // SAFETY: a zero length needs no backing region; otherwise the caller
    // provides a readable signature buffer for this FFI call.
    let signature = unsafe {
        input_slice(
            request.signature,
            request.signature_len,
            MAX_SIGNATURE_BYTES,
            true,
        )
    }?;
    let key = get_key(request.handle)?;
    let valid = signature::verify(&key, message, signature);
    // SAFETY: output_valid was validated and points to caller-owned storage.
    unsafe { request.output_valid.write(u8::from(valid)) };
    Ok(())
}

pub struct PrepareRecipientRequest {
    pub handle: u64,
    pub output_secret: *mut u8,
    pub output_secret_len: usize,
    pub output_capsule: *mut u8,
    pub output_capsule_capacity: usize,
    pub output_capsule_len: *mut usize,
    pub output_salt: *mut u8,
    pub output_salt_capacity: usize,
    pub output_salt_len: *mut usize,
}

pub fn prepare_recipient(request: PrepareRecipientRequest) -> NativeResult {
    if request.output_secret_len != SECRET_BYTES
        || request.output_capsule_capacity > MAX_CAPSULE_BYTES
        || request.output_salt_capacity > MAX_SALT_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if request.output_secret.is_null()
        || request.output_capsule_len.is_null()
        || request.output_salt_len.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    let key = get_key(request.handle)?;
    let prepared = recipient::prepare(&key)?;
    write_output(
        &prepared.capsule,
        request.output_capsule,
        request.output_capsule_capacity,
        request.output_capsule_len,
    )?;
    write_output(
        &prepared.derivation_salt,
        request.output_salt,
        request.output_salt_capacity,
        request.output_salt_len,
    )?;
    // SAFETY: output_secret points to a validated caller-owned 32-byte region.
    unsafe { slice::from_raw_parts_mut(request.output_secret, SECRET_BYTES) }
        .copy_from_slice(prepared.secret.as_ref());
    Ok(())
}

pub struct RecoverRecipientRequest {
    pub handle: u64,
    pub capsule: *const u8,
    pub capsule_len: usize,
    pub derivation_salt: *const u8,
    pub derivation_salt_len: usize,
    pub output_secret: *mut u8,
    pub output_secret_len: usize,
}

pub fn recover_recipient(request: RecoverRecipientRequest) -> NativeResult {
    if request.output_secret_len != SECRET_BYTES {
        return Err(NativeError::InvalidLength);
    }
    if request.output_secret.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: both bounded regions remain alive for this FFI call.
    let capsule = unsafe {
        input_slice(
            request.capsule,
            request.capsule_len,
            MAX_CAPSULE_BYTES,
            false,
        )
    }?;
    // SAFETY: a zero length needs no backing region; otherwise the caller
    // provides a readable salt buffer for this FFI call.
    let salt = unsafe {
        input_slice(
            request.derivation_salt,
            request.derivation_salt_len,
            MAX_SALT_BYTES,
            true,
        )
    }?;
    let key = get_key(request.handle)?;
    let secret = recipient::recover(&key, capsule, salt)?;
    // SAFETY: output_secret points to a validated caller-owned 32-byte region.
    unsafe { slice::from_raw_parts_mut(request.output_secret, SECRET_BYTES) }
        .copy_from_slice(secret.as_ref());
    Ok(())
}

pub fn destroy(handle: u64) -> NativeResult {
    lock_keys()?.destroy(handle)
}

fn get_key(handle: u64) -> NativeResult<Arc<AsymmetricKey>> {
    lock_keys()?.get(handle)
}

fn lock_keys() -> NativeResult<MutexGuard<'static, HandleTable<AsymmetricKey>>> {
    KEYS.lock().map_err(|_| NativeError::ThreadPoolFailure)
}

fn with_optional_passphrase<T>(
    handle: u64,
    operation: impl FnOnce(&[u8]) -> NativeResult<T>,
) -> NativeResult<T> {
    if handle == 0 {
        operation(&[])
    } else {
        protected_secret::with_credential_bytes(handle, operation)
    }
}

unsafe fn input_slice<'a>(
    pointer: *const u8,
    length: usize,
    maximum: usize,
    allow_empty: bool,
) -> NativeResult<&'a [u8]> {
    if length > maximum || (!allow_empty && length == 0) {
        return Err(NativeError::InvalidLength);
    }
    if length == 0 {
        return Ok(&[]);
    }
    if pointer.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: the FFI caller supplies a readable region of the validated length.
    Ok(unsafe { slice::from_raw_parts(pointer, length) })
}

fn write_output(
    data: &[u8],
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> NativeResult {
    if output_len.is_null() {
        return Err(NativeError::NullPointer);
    }
    // SAFETY: output_len was validated and points to caller-owned storage.
    unsafe { output_len.write(data.len()) };
    if output_capacity < data.len() {
        return Err(NativeError::BufferTooSmall);
    }
    if !data.is_empty() {
        if output.is_null() {
            return Err(NativeError::NullPointer);
        }
        // SAFETY: capacity validation established a writable data.len()-byte region.
        unsafe { slice::from_raw_parts_mut(output, data.len()) }.copy_from_slice(data);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const MESSAGE: &[u8] = b"cipher-vault-native-asymmetric-round-trip";

    #[test]
    fn ml_dsa_signing_key_recovers_and_rejects_recipient_operations() {
        assert_eq!(
            AsymmetricAlgorithm::try_from(0),
            Err(NativeError::UnsupportedAlgorithm)
        );
        let original = AsymmetricKey::generate(AsymmetricAlgorithm::MlDsa65, 0).unwrap();
        let public = codec::parse(&codec::export_public(&original).unwrap(), &[]).unwrap();
        let backup = codec::export_private(&original, b"synthetic signing test").unwrap();
        let restored = codec::parse(&backup, b"synthetic signing test").unwrap();
        let sig = signature::sign(&restored, MESSAGE).unwrap();
        assert_eq!(sig.len(), MAX_SIGNATURE_BYTES);
        assert!(signature::verify(&public, MESSAGE, &sig));
        assert!(!signature::verify(&public, b"different", &sig));
        assert!(!signature::verify(&public, MESSAGE, &sig[..3308]));
        assert!(signature::sign(&public, MESSAGE).is_err());
        assert!(recipient::prepare(&public).is_err());
        assert!(recipient::recover(&restored, &[1], &[]).is_err());
    }

    #[test]
    fn all_nist_curves_sign_deterministically_and_wrap_recipients() {
        for algorithm in [
            AsymmetricAlgorithm::P256,
            AsymmetricAlgorithm::P384,
            AsymmetricAlgorithm::P521,
        ] {
            let key = AsymmetricKey::generate(algorithm, 0).unwrap();
            let first = signature::sign(&key, MESSAGE).unwrap();
            let second = signature::sign(&key, MESSAGE).unwrap();
            assert_eq!(first, second);
            assert!(signature::verify(&key, MESSAGE, &first));
            recipient_round_trip(&key);
        }
    }

    #[test]
    fn sm2_round_trip_freezes_distid_and_c1c3c2_layout() {
        let key = AsymmetricKey::generate(AsymmetricAlgorithm::Sm2, 0).unwrap();
        let signature = signature::sign(&key, MESSAGE).unwrap();
        assert_eq!(signature.len(), 64);
        assert!(signature::verify(&key, MESSAGE, &signature));

        let prepared = recipient::prepare(&key).unwrap();
        assert_eq!(prepared.capsule[0], 0x04);
        assert_eq!(prepared.capsule.len(), 65 + 32 + 32);
        let recovered = recipient::recover(&key, &prepared.capsule, &[]).unwrap();
        assert_eq!(prepared.secret.as_ref(), recovered.as_ref());
    }

    #[test]
    fn standard_public_pem_preserves_external_p256_fingerprint() {
        let pem = b"-----BEGIN PUBLIC KEY-----\nMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEILGe3zIqrBl/Xeu0eieNMwk2q57j\nFrNCe8AU7AXhd1TAqj1wxTwJkh5+2VhNahBhhWpvvuEIvCUy1+8o2AsB4A==\n-----END PUBLIC KEY-----\n";
        let key = codec::parse(pem, &[]).unwrap();
        assert_eq!(key.algorithm(), AsymmetricAlgorithm::P256);
        assert_eq!(
            codec::fingerprint(&key).unwrap(),
            [
                0x7c, 0x42, 0xe8, 0x57, 0x91, 0xb2, 0xb7, 0xb4, 0x71, 0xb9, 0x6b, 0xbc, 0xf5, 0xd9,
                0x76, 0x19, 0x33, 0x66, 0xec, 0x93, 0xb8, 0x24, 0x51, 0xff, 0xcb, 0x2c, 0xb2, 0x5d,
                0x16, 0x9a, 0xee, 0x43,
            ]
        );
    }

    #[test]
    fn protected_private_key_uses_argon2id_xchacha_envelope() {
        let key = AsymmetricKey::generate(AsymmetricAlgorithm::P256, 0).unwrap();
        let protected = codec::export_private(&key, b"correct horse battery staple").unwrap();
        assert!(protected.starts_with(b"-----BEGIN CIPHER VAULT ENCRYPTED PRIVATE KEY-----"));
        let parsed = codec::parse(&protected, b"correct horse battery staple").unwrap();
        assert!(parsed.is_private());
        assert!(parsed.source_was_encrypted);
        assert_eq!(
            codec::fingerprint(&key).unwrap(),
            codec::fingerprint(&parsed).unwrap()
        );
    }

    #[test]
    fn private_file_round_trip_binds_digest_and_passphrase() {
        let directory = TestDirectory::new();
        let path = directory.path().join("recipient.private.pem");
        let path_utf8 = path_bytes(&path);
        let passphrase = credential("correct horse battery staple");
        let wrong_passphrase = credential("wrong horse battery staple");
        let mut key_handle = 0_u64;
        generate(AsymmetricAlgorithm::P256 as u32, 0, &mut key_handle).unwrap();
        let mut digest = [0_u8; 32];

        export_private_file(ExportPrivateFileRequest {
            handle: key_handle,
            passphrase_handle: passphrase,
            path_utf8: path_utf8.as_ptr(),
            path_len: path_utf8.len(),
            output_sha256: digest.as_mut_ptr(),
            output_sha256_len: digest.len(),
        })
        .unwrap();
        let encoded = fs::read(&path).unwrap();
        assert_eq!(digest.as_slice(), Sha256::digest(&encoded).as_slice());

        let mut parsed_handle = 0_u64;
        parse_file(ParseFileRequest {
            path_utf8: path_utf8.as_ptr(),
            path_len: path_utf8.len(),
            expected_sha256: digest.as_ptr(),
            expected_sha256_len: digest.len(),
            passphrase_handle: passphrase,
            output_handle: &mut parsed_handle,
        })
        .unwrap();
        assert!(get_key(parsed_handle).unwrap().is_private());
        assert!(get_key(parsed_handle).unwrap().source_was_encrypted);
        assert_eq!(
            codec::fingerprint(&get_key(key_handle).unwrap()).unwrap(),
            codec::fingerprint(&get_key(parsed_handle).unwrap()).unwrap()
        );

        let mut failed_handle = 0_u64;
        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: path_utf8.as_ptr(),
                path_len: path_utf8.len(),
                expected_sha256: digest.as_ptr(),
                expected_sha256_len: digest.len(),
                passphrase_handle: wrong_passphrase,
                output_handle: &mut failed_handle,
            }),
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(failed_handle, 0);

        let mut mismatched_digest = digest;
        mismatched_digest[0] ^= 1;
        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: path_utf8.as_ptr(),
                path_len: path_utf8.len(),
                expected_sha256: mismatched_digest.as_ptr(),
                expected_sha256_len: mismatched_digest.len(),
                passphrase_handle: passphrase,
                output_handle: &mut failed_handle,
            }),
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(failed_handle, 0);

        destroy(parsed_handle).unwrap();
        destroy(key_handle).unwrap();
        protected_secret::destroy(wrong_passphrase).unwrap();
        protected_secret::destroy(passphrase).unwrap();
    }

    #[test]
    fn private_file_export_never_overwrites_or_leaves_temporary_files() {
        let directory = TestDirectory::new();
        let path = directory.path().join("existing.private.pem");
        fs::write(&path, b"existing data").unwrap();
        let path_utf8 = path_bytes(&path);
        let mut key_handle = 0_u64;
        generate(AsymmetricAlgorithm::P256 as u32, 0, &mut key_handle).unwrap();
        let mut digest = [0x5a_u8; 32];

        assert_eq!(
            export_private_file(ExportPrivateFileRequest {
                handle: key_handle,
                passphrase_handle: 0,
                path_utf8: path_utf8.as_ptr(),
                path_len: path_utf8.len(),
                output_sha256: digest.as_mut_ptr(),
                output_sha256_len: digest.len(),
            }),
            Err(NativeError::InvalidParameter)
        );
        assert_eq!(fs::read(&path).unwrap(), b"existing data");
        assert_eq!(digest, [0x5a_u8; 32]);
        assert!(fs::read_dir(directory.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains(".cvt-")
        }));

        destroy(key_handle).unwrap();
    }

    #[test]
    fn private_file_ffi_rejects_invalid_paths_lengths_and_links() {
        let directory = TestDirectory::new();
        let path = directory.path().join("source.private.pem");
        fs::write(
            &path,
            codec::export_private(
                &AsymmetricKey::generate(AsymmetricAlgorithm::P256, 0).unwrap(),
                &[],
            )
            .unwrap(),
        )
        .unwrap();
        let source_path_utf8 = path_bytes(&path);
        let mut output_handle = 0_u64;

        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: std::ptr::null(),
                path_len: source_path_utf8.len(),
                expected_sha256: std::ptr::null(),
                expected_sha256_len: 0,
                passphrase_handle: 0,
                output_handle: &mut output_handle,
            }),
            Err(NativeError::NullPointer)
        );
        assert_eq!(output_handle, 0);
        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: source_path_utf8.as_ptr(),
                path_len: 0,
                expected_sha256: std::ptr::null(),
                expected_sha256_len: 0,
                passphrase_handle: 0,
                output_handle: &mut output_handle,
            }),
            Err(NativeError::InvalidLength)
        );
        assert_eq!(output_handle, 0);
        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: source_path_utf8.as_ptr(),
                path_len: source_path_utf8.len(),
                expected_sha256: source_path_utf8.as_ptr(),
                expected_sha256_len: 31,
                passphrase_handle: 0,
                output_handle: &mut output_handle,
            }),
            Err(NativeError::InvalidLength)
        );
        assert_eq!(output_handle, 0);
        assert_eq!(
            parse_file(ParseFileRequest {
                path_utf8: source_path_utf8.as_ptr(),
                path_len: source_path_utf8.len(),
                expected_sha256: std::ptr::null(),
                expected_sha256_len: 0,
                passphrase_handle: 0,
                output_handle: std::ptr::null_mut(),
            }),
            Err(NativeError::NullPointer)
        );

        let link = directory.path().join("linked.private.pem");
        if create_file_symlink(&path, &link) {
            let link_bytes = path_bytes(&link);
            assert_eq!(
                parse_file(ParseFileRequest {
                    path_utf8: link_bytes.as_ptr(),
                    path_len: link_bytes.len(),
                    expected_sha256: std::ptr::null(),
                    expected_sha256_len: 0,
                    passphrase_handle: 0,
                    output_handle: &mut output_handle,
                }),
                Err(NativeError::InvalidParameter)
            );
            assert_eq!(output_handle, 0);
        }
    }

    #[test]
    fn ffi_private_parse_export_accepts_only_live_credential_handles() {
        let passphrase = credential("correct horse battery staple");
        let wrong_passphrase = credential("wrong horse battery staple");
        let mut key_handle = 0_u64;
        generate(AsymmetricAlgorithm::P256 as u32, 0, &mut key_handle).unwrap();

        let protected_pem = export_pem(key_handle, true, passphrase);
        assert!(protected_pem.starts_with(b"-----BEGIN CIPHER VAULT ENCRYPTED PRIVATE KEY-----"));

        let mut parsed_handle = 0_u64;
        parse(ParseRequest {
            pem: protected_pem.as_ptr(),
            pem_len: protected_pem.len(),
            passphrase_handle: passphrase,
            output_handle: &mut parsed_handle,
        })
        .unwrap();
        assert!(get_key(parsed_handle).unwrap().is_private());

        let mut rejected_handle = 0_u64;
        assert_eq!(
            parse(ParseRequest {
                pem: protected_pem.as_ptr(),
                pem_len: protected_pem.len(),
                passphrase_handle: wrong_passphrase,
                output_handle: &mut rejected_handle,
            }),
            Err(NativeError::AuthenticationFailed)
        );
        assert_eq!(rejected_handle, 0);
        assert_eq!(
            parse(ParseRequest {
                pem: protected_pem.as_ptr(),
                pem_len: protected_pem.len(),
                passphrase_handle: u64::MAX,
                output_handle: &mut rejected_handle,
            }),
            Err(NativeError::InvalidHandle)
        );
        assert_eq!(
            {
                let mut public_output_len = 0_usize;
                export(ExportRequest {
                    handle: key_handle,
                    private_key: false,
                    passphrase_handle: passphrase,
                    output: std::ptr::null_mut(),
                    output_capacity: 0,
                    output_len: &mut public_output_len,
                })
            },
            Err(NativeError::InvalidParameter)
        );

        protected_secret::destroy(passphrase).unwrap();
        assert_eq!(
            parse(ParseRequest {
                pem: protected_pem.as_ptr(),
                pem_len: protected_pem.len(),
                passphrase_handle: passphrase,
                output_handle: &mut rejected_handle,
            }),
            Err(NativeError::InvalidHandle)
        );

        protected_secret::destroy(wrong_passphrase).unwrap();
        destroy(parsed_handle).unwrap();
        destroy(key_handle).unwrap();
    }

    #[test]
    fn ffi_verify_treats_an_empty_signature_as_invalid_data() {
        let mut handle = 0_u64;
        generate(AsymmetricAlgorithm::P256 as u32, 0, &mut handle).unwrap();
        let mut valid = 1_u8;
        let result = verify(VerifyRequest {
            handle,
            message: MESSAGE.as_ptr(),
            message_len: MESSAGE.len(),
            signature: std::ptr::null(),
            signature_len: 0,
            output_valid: &mut valid,
        });
        destroy(handle).unwrap();

        assert_eq!(result, Ok(()));
        assert_eq!(valid, 0);
    }

    #[test]
    fn ffi_recipient_secret_null_pointer_has_a_stable_error() {
        let mut capsule_len = 0_usize;
        let mut salt_len = 0_usize;
        assert_eq!(
            prepare_recipient(PrepareRecipientRequest {
                handle: 0,
                output_secret: std::ptr::null_mut(),
                output_secret_len: SECRET_BYTES,
                output_capsule: std::ptr::null_mut(),
                output_capsule_capacity: 0,
                output_capsule_len: &mut capsule_len,
                output_salt: std::ptr::null_mut(),
                output_salt_capacity: 0,
                output_salt_len: &mut salt_len,
            }),
            Err(NativeError::NullPointer)
        );
        assert_eq!(
            recover_recipient(RecoverRecipientRequest {
                handle: 0,
                capsule: MESSAGE.as_ptr(),
                capsule_len: MESSAGE.len(),
                derivation_salt: std::ptr::null(),
                derivation_salt_len: 0,
                output_secret: std::ptr::null_mut(),
                output_secret_len: SECRET_BYTES,
            }),
            Err(NativeError::NullPointer)
        );
    }

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new() -> Self {
            let mut random = [0_u8; 8];
            getrandom::getrandom(&mut random).unwrap();
            let token = u64::from_le_bytes(random);
            let path = std::env::temp_dir().join(format!(
                "cipher-vault-asymmetric-test-{}-{token:016x}",
                std::process::id()
            ));
            fs::create_dir(&path).unwrap();
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn path_bytes(path: &Path) -> Vec<u8> {
        path.to_str().unwrap().as_bytes().to_vec()
    }

    #[cfg(unix)]
    fn create_file_symlink(source: &Path, link: &Path) -> bool {
        std::os::unix::fs::symlink(source, link).is_ok()
    }

    #[cfg(windows)]
    fn create_file_symlink(source: &Path, link: &Path) -> bool {
        std::os::windows::fs::symlink_file(source, link).is_ok()
    }

    fn recipient_round_trip(key: &AsymmetricKey) {
        recipient_round_trip_with_keys(key, key);
    }

    fn recipient_round_trip_with_keys(public: &AsymmetricKey, private: &AsymmetricKey) {
        let prepared = recipient::prepare(public).unwrap();
        let recovered =
            recipient::recover(private, &prepared.capsule, &prepared.derivation_salt).unwrap();
        assert_eq!(prepared.secret.as_ref(), recovered.as_ref());
    }

    fn credential(value: &str) -> u64 {
        let units = value.encode_utf16().collect::<Vec<_>>();
        let mut handle = 0_u64;
        let mut protection = 0_u8;
        protected_secret::create_credential_utf16(
            units.as_ptr(),
            units.len(),
            1024,
            &mut handle,
            &mut protection,
        )
        .unwrap();
        handle
    }

    fn export_pem(handle: u64, private_key: bool, passphrase_handle: u64) -> Vec<u8> {
        let mut output_len = 0_usize;
        assert_eq!(
            export(ExportRequest {
                handle,
                private_key,
                passphrase_handle,
                output: std::ptr::null_mut(),
                output_capacity: 0,
                output_len: &mut output_len,
            }),
            Err(NativeError::BufferTooSmall)
        );
        let mut output = vec![0_u8; output_len];
        export(ExportRequest {
            handle,
            private_key,
            passphrase_handle,
            output: output.as_mut_ptr(),
            output_capacity: output.len(),
            output_len: &mut output_len,
        })
        .unwrap();
        output.truncate(output_len);
        output
    }
}
