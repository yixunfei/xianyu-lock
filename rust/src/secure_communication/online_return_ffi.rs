//! Only encrypted return artifacts or opaque invitation handles cross this ABI.
use crate::error::{NativeError, NativeResult};

#[repr(C)]
pub struct Request {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub identity: u64,
    pub invitation: u64,
    pub slot: u64,
    pub entry: [u8; 16],
    pub context: *const u8,
    pub context_len: usize,
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub capacity: usize,
}

#[repr(C)]
pub struct Result {
    pub size: u32,
    pub version: u32,
    pub invitation: u64,
    pub output_len: usize,
}

/// # Safety
/// Aligned, initialized request/result and disjoint live bounded buffers.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_online_return(
    request: *const Request,
    result: *mut Result,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe { execute(request, result) })
}

unsafe fn execute(request: *const Request, result: *mut Result) -> NativeResult {
    if request.is_null() || result.is_null() {
        return Err(NativeError::NullPointer);
    }
    if !(request as usize).is_multiple_of(align_of::<Request>())
        || !(result as usize).is_multiple_of(align_of::<Result>())
    {
        return Err(NativeError::InvalidParameter);
    }
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<Result>() || result.version != 1 {
        return Err(NativeError::InvalidParameter);
    }
    result.invitation = 0;
    result.output_len = 0;
    let request = unsafe { &*request };
    if request.size as usize != size_of::<Request>()
        || request.version != 1
        || request.reserved != 0
        || request.entry == [0; 16]
        || request.slot > i64::MAX as u64
        || request.context.is_null()
        || !(1..=128 * 1024).contains(&request.context_len)
        || request.output.is_null()
        || request.capacity != 128 * 1024
    {
        return Err(NativeError::InvalidParameter);
    }
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    unsafe {
        exchange(request, result)
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    Err(NativeError::Unavailable)
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn exchange(request: &Request, result: &mut Result) -> NativeResult {
    use crate::secure_communication as comm;
    use cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineContactCard;
    let lease = comm::runtime_capabilities::authorize(comm::runtime_contract::STRICT_CORE)?;
    comm::clock_guard::validate_slot(request.slot)?;
    let context = unsafe { std::slice::from_raw_parts(request.context, request.context_len) };
    match request.operation {
        1 => {
            if request.identity != 0
                || request.invitation == 0
                || !request.input.is_null()
                || request.input_len != 0
            {
                return Err(NativeError::InvalidParameter);
            }
            let card = OnlineContactCard::decode(context).map_err(comm::ffi::map_error)?;
            let (identity, id) = comm::durable_pairing_ffi::invitation_key(request.invitation)?;
            let encoded = comm::durable_identity_ffi::recover_invitation_if_managed(
                identity,
                &id,
                request.slot,
            )?
            .ok_or(NativeError::InvalidHandle)?;
            comm::DurableInvitationFacts::inspect(&encoded, request.slot)
                .map_err(comm::ffi::map_error)?;
            let sealed = card
                .seal_return(request.entry, request.slot, &encoded)
                .map_err(comm::ffi::map_error)?;
            lease.revalidate()?;
            unsafe {
                std::ptr::copy_nonoverlapping(sealed.as_ptr(), request.output, sealed.len());
            }
            result.output_len = sealed.len();
        }
        2 => {
            if request.identity == 0
                || request.invitation != 0
                || request.context_len > 4096
                || request.input.is_null()
                || !(1..=128 * 1024).contains(&request.input_len)
            {
                return Err(NativeError::InvalidParameter);
            }
            let opened = unsafe { open_native(request, context) }?;
            lease.revalidate()?;
            let handle = comm::ffi::import_private_invitation(opened, request.slot)?;
            if let Err(error) = lease.revalidate() {
                let destroy = comm::ffi::InvitationDestroyRequestV1 {
                    struct_size: size_of::<comm::ffi::InvitationDestroyRequestV1>() as u32,
                    abi_version: 1,
                    reserved: 0,
                    handle,
                };
                let _ = unsafe { comm::ffi::invitation_destroy(&destroy) };
                return Err(error);
            }
            result.invitation = handle;
        }
        _ => return Err(NativeError::InvalidParameter),
    }
    Ok(())
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
unsafe fn open_native(
    request: &Request,
    context: &[u8],
) -> NativeResult<zeroize::Zeroizing<Vec<u8>>> {
    use crate::secure_communication as comm;
    let path = std::str::from_utf8(context).map_err(|_| NativeError::InvalidParameter)?;
    let path = std::path::Path::new(path);
    if !path.is_absolute()
        || context.contains(&0)
        || path.components().any(|p| {
            matches!(
                p,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(NativeError::InvalidParameter);
    }
    let sealed = unsafe { std::slice::from_raw_parts(request.input, request.input_len) };
    let identity = comm::durable_identity_ffi::acquire_durable_identity(request.identity)?;
    let opened = identity.with_verified_registry(|registry, identity| {
        registry
            .observe_time_slot(request.slot)
            .map_err(comm::durable_identity_ffi::map_core_error)?;
        let coordinator = comm::durable_checkpoint_store::recover_native_durable_provider(path)
            .map_err(|_| NativeError::RecoveryRequired)?;
        coordinator
            .open_online_return(&identity, request.entry, request.slot, sealed)
            .map_err(|_| NativeError::AuthenticationFailed)
    })?;
    Ok(opened)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_requests_clear_opaque_results_before_rejection() {
        let mut result = Result {
            size: size_of::<Result>() as u32,
            version: 1,
            invitation: 77,
            output_len: 88,
        };
        // Every field is an integer or a raw pointer; all-zero is valid storage.
        let request: Request = unsafe { std::mem::zeroed() };
        assert_eq!(
            unsafe { execute(&request, &mut result) },
            Err(NativeError::InvalidParameter)
        );
        assert_eq!((result.invitation, result.output_len), (0, 0));
        assert_eq!(
            unsafe { execute(std::ptr::null(), &mut result) },
            Err(NativeError::NullPointer)
        );
    }
}
