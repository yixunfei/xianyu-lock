//! Random-key-protected local invitation artifact. This is neither peer trust
//! nor a network provider: native safety-code confirmation is still required.
use crate::error::{NativeError, NativeResult};

#[cfg(any(
    test,
    all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )
))]
mod cipher;

#[repr(C)]
pub struct InvitationExchangeRequest {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub invitation: u64,
    pub exchange_key: u64,
    pub slot: u64,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub capacity: usize,
}

#[repr(C)]
pub struct InvitationExchangeResult {
    pub size: u32,
    pub version: u32,
    pub invitation: u64,
    pub exchange_key: u64,
    pub output_len: usize,
}

/// # Safety
/// Aligned, live, non-overlapping request/result and bounded buffer regions.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_invitation_exchange(
    request: *const InvitationExchangeRequest,
    result: *mut InvitationExchangeResult,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(
    request: *const InvitationExchangeRequest,
    result: *mut InvitationExchangeResult,
) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<InvitationExchangeRequest>())
        || !(result as usize).is_multiple_of(align_of::<InvitationExchangeResult>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<InvitationExchangeResult>() || result.version != 1 {
        return Err(NativeError::InvalidParameter);
    }
    result.invitation = 0;
    result.exchange_key = 0;
    result.output_len = 0;
    let request = unsafe { &*request };
    if request.size as usize != size_of::<InvitationExchangeRequest>()
        || request.version != 1
        || request.reserved != 0
    {
        return Err(NativeError::InvalidParameter);
    }
    // This module never opens a platform capability. Builds without the core
    // providers and Linux cannot exchange invitations through this entry.
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        Err(NativeError::Unavailable)
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        unsafe { exchange(request, result) }
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn exchange(
    request: &InvitationExchangeRequest,
    result: &mut InvitationExchangeResult,
) -> NativeResult {
    use self::cipher::{HEADER, MAX_BYTES, generate_key, open, seal};
    let lease = super::runtime_capabilities::authorize(super::runtime_contract::STRICT_CORE)?;
    super::clock_guard::validate_slot(request.slot)?;
    match request.operation {
        1 | 3 => {
            if request.exchange_key != 0
                || request.input_len != 0
                || !request.input.is_null()
                || request.output.is_null()
                || request.capacity != MAX_BYTES
            {
                return Err(NativeError::InvalidLength);
            }
            let encoded = if request.operation == 3 {
                let (identity, id) =
                    super::durable_pairing_ffi::invitation_key(request.invitation)?;
                super::durable_identity_ffi::recover_invitation_if_managed(
                    identity,
                    &id,
                    request.slot,
                )?
                .ok_or(NativeError::InvalidHandle)?
            } else {
                super::ffi::clone_private_invitation(request.invitation)?
            };
            super::DurableInvitationFacts::inspect(&encoded, request.slot)
                .map_err(super::ffi::map_error)?;
            let key = generate_key()?;
            let sealed = match seal(&encoded, key).and_then(|sealed| {
                lease.revalidate()?;
                Ok(sealed)
            }) {
                Ok(sealed) => sealed,
                Err(error) => {
                    let _ = crate::protected_secret::destroy(key);
                    return Err(error);
                }
            };
            unsafe {
                std::ptr::copy_nonoverlapping(sealed.as_ptr(), request.output, sealed.len());
            }
            result.output_len = sealed.len();
            result.exchange_key = key;
        }
        2 => {
            if request.exchange_key == 0
                || request.invitation != 0
                || request.input.is_null()
                || request.input_len > MAX_BYTES
                || request.input_len <= HEADER + 16
                || request.capacity != 0
                || !request.output.is_null()
            {
                return Err(NativeError::InvalidLength);
            }
            let sealed = unsafe { std::slice::from_raw_parts(request.input, request.input_len) };
            let encoded = open(sealed, request.exchange_key)?;
            lease.revalidate()?;
            result.invitation = super::ffi::import_private_invitation(encoded, request.slot)?;
        }
        _ => return Err(NativeError::InvalidParameter),
    }
    Ok(())
}

/// Native diagnostic for the actual locked-memory key/KDF/AEAD path. It
/// produces no invitation, key, trust, or product capability.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_secure_communication_invitation_cipher_probe() -> i32 {
    crate::ffi_support::catch_result(|| {
        #[cfg(all(
            feature = "secure-communication-durable-provider",
            feature = "secure-communication-openmls-provider",
            not(target_os = "linux")
        ))]
        {
            let key = cipher::generate_key()?;
            let result = (|| {
                let data = b"cvt invitation cipher runtime probe v1";
                let mut sealed = cipher::seal(data, key)?;
                if cipher::open(&sealed, key)?.as_slice() != data {
                    return Err(NativeError::CryptoFailure);
                }
                sealed[24] ^= 1;
                if !matches!(
                    cipher::open(&sealed, key),
                    Err(NativeError::AuthenticationFailed)
                ) {
                    return Err(NativeError::CryptoFailure);
                }
                Ok(())
            })();
            let cleanup = crate::protected_secret::destroy(key);
            result.and(cleanup)
        }
        #[cfg(not(all(
            feature = "secure-communication-durable-provider",
            feature = "secure-communication-openmls-provider",
            not(target_os = "linux")
        )))]
        Err(NativeError::Unavailable)
    })
}

#[cfg(test)]
mod tests {
    use super::cipher::{open, seal};
    use super::*;

    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    #[test]
    fn unavailable_build_clears_result_without_reading_handles() {
        let request = InvitationExchangeRequest {
            size: size_of::<InvitationExchangeRequest>() as u32,
            version: 1,
            operation: 1,
            reserved: 0,
            invitation: 1,
            exchange_key: 0,
            slot: 0,
            input: std::ptr::null(),
            input_len: 0,
            output: std::ptr::null_mut(),
            capacity: 0,
        };
        let mut result = InvitationExchangeResult {
            size: size_of::<InvitationExchangeResult>() as u32,
            version: 1,
            invitation: u64::MAX,
            exchange_key: u64::MAX,
            output_len: usize::MAX,
        };
        assert_eq!(
            unsafe { cvt_secure_communication_invitation_exchange(&request, &mut result) },
            NativeError::Unavailable.code()
        );
        assert_eq!(result.invitation, 0);
        assert_eq!(result.exchange_key, 0);
        assert_eq!(result.output_len, 0);
    }
    #[test]
    fn invitation_artifact_authenticates_header_and_ciphertext() {
        let handle = cipher::generate_key().unwrap();
        let encoded = b"opaque invitation stays in native memory";
        let mut sealed = seal(encoded, handle).unwrap();
        assert_eq!(&**open(&sealed, handle).unwrap(), encoded);
        sealed[24] ^= 1;
        assert!(matches!(
            open(&sealed, handle),
            Err(NativeError::AuthenticationFailed)
        ));
        crate::protected_secret::destroy(handle).unwrap();
    }

    #[test]
    fn random_keys_are_independent_and_old_envelopes_or_passwords_are_rejected() {
        let first = cipher::generate_key().unwrap();
        let second = cipher::generate_key().unwrap();
        let mut sealed = seal(b"invitation", first).unwrap();
        assert!(matches!(
            open(&sealed, second),
            Err(NativeError::AuthenticationFailed)
        ));
        sealed[7] = b'2';
        assert!(matches!(
            open(&sealed, first),
            Err(NativeError::InvalidLength)
        ));
        let password = b"a normal user supplied passphrase";
        let (mut handle, mut protection) = (0, 0);
        crate::protected_secret::create_credential_utf8(
            password.as_ptr(),
            password.len(),
            password.len(),
            &mut handle,
            &mut protection,
        )
        .unwrap();
        assert!(matches!(
            seal(b"invitation", handle),
            Err(NativeError::InvalidLength)
        ));
        for handle in [first, second, handle] {
            crate::protected_secret::destroy(handle).unwrap();
        }
    }
}
