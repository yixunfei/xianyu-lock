use crate::error::{NativeError, NativeResult};

#[repr(C)]
pub struct Request {
    pub size: u32,
    pub version: u32,
    pub operation: u32,
    pub reserved: u32,
    pub slot: u64,
    pub entry_id: [u8; 16],
    pub input: *const u8,
    pub input_len: usize,
    pub output: *mut u8,
    pub output_capacity: usize,
}

#[repr(C)]
pub struct Result {
    pub size: u32,
    pub version: u32,
    pub invitation: u64,
    pub output_len: usize,
}

/// # Safety
/// Complete initialized structures and bounded byte regions must remain valid,
/// aligned and disjoint; output is exclusively writable for the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_public_card_pairing(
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
    let request = unsafe { &*request };
    let result = unsafe { &mut *result };
    if result.size as usize != size_of::<Result>() || result.version != 1 {
        return Err(NativeError::InvalidParameter);
    }
    result.invitation = 0;
    result.output_len = 0;
    if request.size as usize != size_of::<Request>()
        || request.version != 1
        || request.reserved != 0
        || !matches!(request.operation, 1 | 2)
        || request.slot > i64::MAX as u64
        || request.input.is_null()
        || !(1..=128 * 1024).contains(&request.input_len)
        || request.output.is_null()
        || request.output_capacity != super::PUBLIC_CARD_OUTPUT_CAPACITY
        || (request.operation == 1 && request.entry_id != [0; 16])
        || (request.operation == 2 && request.entry_id == [0; 16])
    {
        return Err(NativeError::InvalidParameter);
    }
    let lease =
        super::super::runtime_capabilities::authorize(super::super::runtime_contract::STRICT_CORE)?;
    super::super::clock_guard::validate_slot(request.slot)?;
    #[cfg(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    ))]
    {
        let input = unsafe { std::slice::from_raw_parts(request.input, request.input_len) };
        let online = cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineContactCard::decode(input)
            .map_err(super::super::ffi::map_error)?;
        let card = &online.card;
        card.verify_at(request.slot)
            .map_err(super::super::ffi::map_error)?;
        if request.operation == 1 {
            let bytes = preview(&online)?;
            lease.revalidate()?;
            unsafe {
                std::ptr::copy_nonoverlapping(bytes.as_ptr(), request.output, bytes.len());
            }
            result.output_len = bytes.len();
        } else {
            let proof = zeroize::Zeroizing::new(
                card.pairing_entry_envelope(request.entry_id)
                    .map_err(super::super::ffi::map_error)?,
            );
            let invitation = super::super::ffi::import_private_invitation(proof, request.slot)?;
            if let Err(error) = lease.revalidate() {
                let destroy = super::super::ffi::InvitationDestroyRequestV1 {
                    struct_size: size_of::<super::super::ffi::InvitationDestroyRequestV1>() as u32,
                    abi_version: super::super::ffi::ABI_VERSION,
                    reserved: 0,
                    handle: invitation,
                };
                let _ = unsafe { super::super::ffi::invitation_destroy(&destroy) };
                return Err(error);
            }
            result.invitation = invitation;
        }
        Ok(())
    }
    #[cfg(not(all(
        feature = "secure-communication-durable-provider",
        feature = "secure-communication-openmls-provider",
        not(target_os = "linux")
    )))]
    {
        let _ = lease;
        Err(NativeError::Unavailable)
    }
}

#[cfg(all(
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider",
    not(target_os = "linux")
))]
fn preview(
    online: &cipher_vault_secure_comm_core::secure_communication::online_contact_card::OnlineContactCard,
) -> NativeResult<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    let card = &online.card;
    let certificate = card.verify().map_err(super::super::ffi::map_error)?;
    let mut entries = Vec::new();
    for entry in &card.entries {
        entries.push(serde_json::json!({
            "id":URL_SAFE_NO_PAD.encode(entry.entry_id(card.card_id).map_err(super::super::ffi::map_error)?),
            "route":URL_SAFE_NO_PAD.encode(entry.bootstrap_material(card.card_id).map_err(super::super::ffi::map_error)?.route_tag),
            "reference":URL_SAFE_NO_PAD.encode(entry.key_package_ref),
        }));
    }
    serde_json::to_vec(&serde_json::json!({"version":1,
        "id":URL_SAFE_NO_PAD.encode(card.card_id), "root":URL_SAFE_NO_PAD.encode(certificate.root_public_key),
        "created":card.created_slot,"expires":card.expires_slot,"entries":entries,
        "service":{"endpoint":online.service.endpoint,"certificate":String::from_utf8(online.service.certificate_pem.clone()).map_err(|_| NativeError::InvalidParameter)?},
    })).map_err(|_| NativeError::CryptoFailure)
}
