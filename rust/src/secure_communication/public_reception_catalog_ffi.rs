//! Public ciphertext recovery uses the shared inbox policy in an independent
//! authenticated storage domain. It cannot read or advance mailbox records.

use super::send_catalog_ffi::{CatalogKind, CatalogRequestV1, CatalogResultV1};

/// # Safety
/// Structures and declared regions must be valid and non-overlapping for the
/// entire call. Output regions must be exclusively writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_public_reception_catalog(
    request: *const CatalogRequestV1,
    result: *mut CatalogResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        super::send_catalog_ffi::execute(request, result, CatalogKind::PublicReception)
    })
}
