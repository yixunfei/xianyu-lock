//! Separate inbox ABI with shared bounded marshalling and runtime admission.

use super::send_catalog_ffi::{CatalogRequestV1, CatalogResultV1};

/// # Safety
/// Structures and declared regions must be valid and non-overlapping for the
/// entire call. Output regions must be exclusively writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn cvt_secure_communication_inbox_catalog(
    request: *const CatalogRequestV1,
    result: *mut CatalogResultV1,
) -> i32 {
    crate::ffi_support::catch_result(|| unsafe {
        super::send_catalog_ffi::execute(
            request,
            result,
            super::send_catalog_ffi::CatalogKind::Inbox,
        )
    })
}
