//! Native cryptographic core for Cipher Vault and VeraCrypt interoperability.

#![deny(unsafe_op_in_unsafe_fn)]

mod abi;
mod aead;
#[cfg(all(
    target_os = "android",
    feature = "secure-communication-durable-provider"
))]
mod android_checkpoint_jni;
#[cfg(target_os = "android")]
mod android_device_key_jni;
#[cfg(all(
    target_os = "android",
    feature = "secure-communication-durable-provider"
))]
mod android_encrypted_store_jni;
#[cfg(target_os = "android")]
mod android_jni;
#[cfg(all(
    target_os = "android",
    feature = "secure-communication-durable-provider",
    feature = "secure-communication-openmls-provider"
))]
mod android_pairing_jni;
#[cfg(target_os = "android")]
mod android_robust_video_jni;
#[cfg(target_os = "android")]
mod android_robust_video_reveal_jni;
#[cfg(all(
    target_os = "android",
    feature = "secure-communication-durable-provider"
))]
mod android_surface_jni;
mod asymmetric;
mod authenticator_otpauth;
mod error;
mod ffi_support;
mod file_session;
mod generic_gcm;
mod handle_table;
mod hash;
mod jpeg_candidates;
mod jpeg_codec;
mod jpeg_matrix_codec;
mod jpeg_probe;
mod kdf;
mod key_derivation;
mod mac;
mod otp;
mod password_kdf;
mod password_derivation;
mod protected_secret;
mod random;
pub mod robust_video;
mod robust_video_reveal_ffi;
mod robust_video_signal_ffi;
pub mod robust_video_wire;
mod secure_cleanup;
pub mod secure_communication;
mod secure_keyboard;
mod secure_memory;
mod stego_position;
mod stream;
pub mod text_steganography;
mod vault_v1;
mod veracrypt_background;
mod veracrypt_session;
mod veracrypt_create_file;
mod wav_g711_normalizer;
mod wav_ima_adpcm_normalizer;
mod wav_ms_adpcm_normalizer;
mod wav_normalizer;
mod wav_sample_regions;
mod xts;

use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

use error::NativeError;
#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_core_abi_version() -> u32 {
    abi::CORE_ABI_VERSION
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_core_capabilities() -> u64 {
    abi::CORE_CAPABILITIES
}

pub use secure_communication::native_exports::*;

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_random_fill(output: *mut u8, output_len: usize) -> i32 {
    ffi_support::catch_result(|| random::fill(output, output_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_credential_edit_reserve(maximum: usize) -> usize {
    protected_secret::credential_edit_reserve(maximum)
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_memory_probe(
    capacity: usize,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| secure_memory::probe_ffi(capacity, output_protection))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_memory_probe_detailed(
    capacity: usize,
    output_protection: *mut u8,
    output_failure_reason: *mut u8,
    output_os_error_code: *mut u32,
    output_requested_bytes: *mut u64,
    output_working_set_minimum_bytes: *mut u64,
    output_working_set_maximum_bytes: *mut u64,
    output_attempted_minimum_bytes: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        secure_memory::probe_detailed_ffi(
            capacity,
            output_protection,
            output_failure_reason,
            output_os_error_code,
            output_requested_bytes,
            output_working_set_minimum_bytes,
            output_working_set_maximum_bytes,
            output_attempted_minimum_bytes,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_argon2_workspace_probe_detailed(
    capacity: usize,
    output_protection: *mut u8,
    output_failure_reason: *mut u8,
    output_os_error_code: *mut u32,
    output_requested_bytes: *mut u64,
    output_working_set_minimum_bytes: *mut u64,
    output_working_set_maximum_bytes: *mut u64,
    output_attempted_minimum_bytes: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        secure_memory::probe_argon2_workspace_detailed_ffi(
            capacity,
            output_protection,
            output_failure_reason,
            output_os_error_code,
            output_requested_bytes,
            output_working_set_minimum_bytes,
            output_working_set_maximum_bytes,
            output_attempted_minimum_bytes,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_memory_set_session_consent(allow_unlocked: u8) -> i32 {
    ffi_support::catch_result(|| {
        if allow_unlocked > 1 {
            return Err(NativeError::InvalidParameter);
        }
        secure_memory::set_unlocked_session_consent(allow_unlocked == 1);
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_create_utf16(
    input: *const u16,
    input_len: usize,
    max_utf8_bytes: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::create_credential_utf16(
            input,
            input_len,
            max_utf8_bytes,
            output_handle,
            output_protection,
        )
    })
}

#[unsafe(no_mangle)]
/// Creates a protected credential from a caller-owned native UTF-8 buffer.
///
/// This boundary is reserved for platform device-key unsealing. Dart bindings
/// must not expose it.
pub extern "C" fn cvt_crypto_protected_secret_create_utf8(
    input: *const u8,
    input_len: usize,
    max_utf8_bytes: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::create_credential_utf8(
            input,
            input_len,
            max_utf8_bytes,
            output_handle,
            output_protection,
        )
    })
}

/// Parses a protected `otpauth://` URI. Only bounded non-secret metadata and
/// a newly-created protected seed handle are returned to the caller.
#[unsafe(no_mangle)]
pub extern "C" fn cvt_authenticator_extended_v1_parse_otpauth(
    uri_handle: u64,
    output_metadata: *mut u8,
    output_capacity: usize,
    output_length: *mut usize,
    output_seed_handle: *mut u64,
    output_seed_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        authenticator_otpauth::parse_protected_uri(
            uri_handle,
            output_metadata,
            output_capacity,
            output_length,
            output_seed_handle,
            output_seed_protection,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_credential_generate(
    scalar_len: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::generate_credential_password(scalar_len, output_handle, output_protection)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_duplicate(
    handle: u64,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::duplicate(handle, output_handle, output_protection)
    })
}

#[unsafe(no_mangle)]
/// Applies one native mask-editor mutation using Unicode scalar offsets.
///
/// # Safety
///
/// A non-empty `replacement` must reference `replacement_len` readable UTF-16
/// units. Every output pointer must reference writable storage for one
/// `usize`.
pub unsafe extern "C" fn cvt_crypto_protected_credential_edit_scalar_range(
    handle: u64,
    start: usize,
    end: usize,
    replacement: *const u16,
    replacement_len: usize,
    output_utf16_len: *mut usize,
    output_scalar_len: *mut usize,
    output_cursor_scalar_offset: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_utf16_len.is_null()
            || output_scalar_len.is_null()
            || output_cursor_scalar_offset.is_null()
        {
            return Err(NativeError::NullPointer);
        }
        let edited = protected_secret::edit_credential_scalar_range(
            handle,
            start,
            end,
            replacement,
            replacement_len,
        )?;
        // SAFETY: all output pointers were checked before the credential was
        // mutated, and the caller owns writable `size_t` storage for each.
        unsafe {
            output_utf16_len.write(edited.utf16_len);
            output_scalar_len.write(edited.scalar_len);
            output_cursor_scalar_offset.write(edited.cursor_scalar_offset);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Applies one Unicode scalar edit without exposing a caller-owned text buffer.
///
/// # Safety
///
/// Every output pointer must reference writable storage for one `usize`.
pub unsafe extern "C" fn cvt_crypto_protected_credential_edit_scalar(
    handle: u64,
    start: usize,
    end: usize,
    scalar: u32,
    output_utf16_len: *mut usize,
    output_scalar_len: *mut usize,
    output_cursor_scalar_offset: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_utf16_len.is_null()
            || output_scalar_len.is_null()
            || output_cursor_scalar_offset.is_null()
        {
            return Err(NativeError::NullPointer);
        }
        let edited = protected_secret::edit_credential_scalar(handle, start, end, scalar)?;
        // SAFETY: the pointers were validated before mutation.
        unsafe {
            output_utf16_len.write(edited.utf16_len);
            output_scalar_len.write(edited.scalar_len);
            output_cursor_scalar_offset.write(edited.cursor_scalar_offset);
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_credential_compact(handle: u64) -> i32 {
    ffi_support::catch_result(|| protected_secret::compact_credential(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_keyboard_create(
    credential_handle: u64,
    page: u8,
    randomized: u8,
    layer_count: u8,
    output_handle: *mut u64,
    output_count: *mut usize,
    output_scalars: *mut u32,
    output_tokens: *mut u64,
    output_capacity: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if randomized > 1 || layer_count == 0 || layer_count > secure_keyboard::MAX_KEYBOARD_LAYERS
        {
            return Err(NativeError::InvalidParameter);
        }
        secure_keyboard::create(secure_keyboard::CreateRequest {
            credential_handle,
            page,
            randomized: randomized == 1,
            layer_count,
            output_handle,
            output_count,
            output_scalars,
            output_tokens,
            output_capacity,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_keyboard_apply(
    keyboard_handle: u64,
    token: u64,
    start: usize,
    end: usize,
    output_utf16_len: *mut usize,
    output_scalar_len: *mut usize,
    output_cursor_scalar_offset: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        secure_keyboard::apply(secure_keyboard::ApplyRequest {
            keyboard_handle,
            token,
            start,
            end,
            output_utf16_len,
            output_scalar_len,
            output_cursor_scalar_offset,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_keyboard_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| secure_keyboard::destroy(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_metadata(
    handle: u64,
    output_kind: *mut u8,
    output_utf8_len: *mut usize,
    output_utf16_len: *mut usize,
    output_scalar_len: *mut usize,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::metadata(
            handle,
            output_kind,
            output_utf8_len,
            output_utf16_len,
            output_scalar_len,
            output_protection,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_credential_strength(
    handle: u64,
    output_score: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| protected_secret::credential_strength(handle, output_score))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_equals(
    left_handle: u64,
    right_handle: u64,
    output_equal: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| protected_secret::equals(left_handle, right_handle, output_equal))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_argon2id_derive(
    credential_handle: u64,
    salt: *const u8,
    salt_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
    output_handle: *mut u64,
    output_key_protection: *mut u8,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::derive_argon2id_key(protected_secret::DeriveArgon2idKeyRequest {
            credential_handle,
            salt,
            salt_len,
            memory_kib,
            iterations,
            parallelism,
            output_len,
            output_handle,
            output_key_protection,
            output_workspace_protection,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_secret_crypto_argon2id_derive(
    credential_handle: u64,
    key_file: *const u8,
    key_file_len: usize,
    salt: *const u8,
    salt_len: usize,
    context: *const u8,
    context_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output_len: usize,
    output_handle: *mut u64,
    output_key_protection: *mut u8,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::derive_crypto_argon2id_key(
            protected_secret::DeriveCryptoArgon2idKeyRequest {
                credential_handle,
                key_file,
                key_file_len,
                salt,
                salt_len,
                context,
                context_len,
                memory_kib,
                iterations,
                parallelism,
                output_len,
                output_handle,
                output_key_protection,
                output_workspace_protection,
            },
        )
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_secret_hkdf_sha256_derive(
    key_handle: u64,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    output_len: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::derive_hkdf_key(protected_secret::DeriveHkdfKeyRequest {
            key_handle,
            salt,
            salt_len,
            info,
            info_len,
            output_len,
            output_handle,
            output_protection,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_credential_derive_key_file(
    credential_handle: u64,
    salt_text: *const u8,
    salt_text_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    requested_output_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::derive_key_file_material(protected_secret::DeriveKeyFileMaterialRequest {
            credential_handle,
            salt_text,
            salt_text_len,
            memory_kib,
            iterations,
            parallelism,
            requested_output_len,
            output,
            output_capacity,
            output_len,
            output_workspace_protection,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_credential_derive_salted_password(
    credential_handle: u64,
    salt: *const u8,
    salt_len: usize,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::derive_salted_password_definition(
            protected_secret::DeriveSaltedPasswordDefinitionRequest {
                credential_handle,
                salt,
                salt_len,
                memory_kib,
                iterations,
                parallelism,
                output,
                output_capacity,
                output_len,
                output_workspace_protection,
            },
        )
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_secret_aead_process(
    key_handle: u64,
    key_offset: usize,
    algorithm_id: u32,
    encrypt: u8,
    nonce: *const u8,
    nonce_len: usize,
    associated_data: *const u8,
    associated_data_len: usize,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::process_aead_key(protected_secret::ProcessAeadKeyRequest {
            key_handle,
            key_offset,
            algorithm_id,
            encrypt: encrypt != 0,
            nonce,
            nonce_len,
            associated_data,
            associated_data_len,
            input,
            input_len,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_protected_secret_hmac(
    key_handle: u64,
    algorithm_id: u32,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        protected_secret::calculate_hmac_key(protected_secret::CalculateHmacKeyRequest {
            key_handle,
            algorithm_id,
            input,
            input_len,
            output,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_stego_position_session_create(
    key_handle: u64,
    algorithm: u32,
    domain: *const u8,
    domain_len: usize,
    context: *const u8,
    context_len: usize,
    total: usize,
    count: usize,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        stego_position::create(stego_position::CreatePositionSessionRequest {
            key_handle,
            algorithm,
            domain,
            domain_len,
            context,
            context_len,
            total,
            count,
            output_handle,
            output_protection,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_stego_position_session_next(
    handle: u64,
    start: usize,
    output: *mut u32,
    output_capacity: usize,
    output_count: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        stego_position::next_batch(handle, start, output, output_capacity, output_count)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_stego_position_session_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| stego_position::destroy(handle))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_stego_wav_float_to_pcm16(
    input: *const u8,
    input_len: usize,
    bits_per_sample: u32,
    output: *mut u8,
    output_len: usize,
    output_non_finite_samples: *mut u64,
    output_clipped_samples: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        wav_normalizer::float_to_pcm16(wav_normalizer::FloatToPcm16Request {
            input,
            input_len,
            bits_per_sample,
            output,
            output_len,
            output_non_finite_samples,
            output_clipped_samples,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_stego_wav_g711_to_pcm16(
    input: *const u8,
    input_len: usize,
    codec_id: u32,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        wav_g711_normalizer::g711_to_pcm16(wav_g711_normalizer::G711ToPcm16Request {
            input,
            input_len,
            codec_id,
            output,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
/// Calculates HOTP from a protected Base32 credential and returns a new
/// protected credential handle containing the fixed-width decimal code.
///
/// # Safety
///
/// `output_handle` and `output_protection` must each reference writable
/// storage for one value for the duration of the call.
pub unsafe extern "C" fn cvt_crypto_protected_credential_hotp_base32(
    credential_handle: u64,
    algorithm_id: u32,
    counter: u64,
    digits: u8,
    output_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_handle.is_null() || output_protection.is_null() {
            return Err(NativeError::NullPointer);
        }
        let (handle, protection) =
            otp::calculate_base32_credential(credential_handle, algorithm_id, counter, digits)?;
        // SAFETY: both output pointers were validated before calculation.
        unsafe {
            output_handle.write(handle);
            output_protection.write(protection.code());
        }
        Ok(())
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_protected_secret_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| protected_secret::destroy(handle))
}

#[unsafe(no_mangle)]
/// Returns the UTF-16 length for a credential handle.
///
/// # Safety
///
/// `output_len` must reference writable storage for one `usize`.
pub unsafe extern "C" fn cvt_crypto_protected_credential_utf16_length(
    handle: u64,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_len.is_null() {
            return Err(NativeError::NullPointer);
        }
        let length = protected_secret::credential_utf16_len(handle)?;
        // SAFETY: The caller provided a non-null output pointer for one usize.
        // SAFETY: The caller contract guarantees writable storage for one usize.
        unsafe { output_len.write(length) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Writes a credential as UTF-16 into a caller-owned native buffer.
///
/// This boundary exists only for platform-native reveal and clipboard UI. Dart
/// bindings must not expose it.
///
/// # Safety
///
/// When `output_len` is non-zero, `output` must reference a writable allocation
/// of at least `output_len` UTF-16 code units for the duration of this call.
pub unsafe extern "C" fn cvt_crypto_protected_credential_write_utf16(
    handle: u64,
    output: *mut u16,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_len > 0 && output.is_null() {
            return Err(NativeError::NullPointer);
        }
        let actual_len = protected_secret::credential_utf16_len(handle)?;
        if actual_len != output_len {
            return Err(NativeError::InvalidLength);
        }
        let output = if output_len == 0 {
            &mut []
        } else {
            // SAFETY: The caller contract guarantees a live writable allocation
            // of exactly the validated length.
            unsafe { std::slice::from_raw_parts_mut(output, output_len) }
        };
        protected_secret::write_credential_utf16(handle, output)
    })
}

#[unsafe(no_mangle)]
/// Returns the UTF-8 length for a credential handle.
///
/// This boundary is reserved for platform-native device-key wrapping.
///
/// # Safety
///
/// `output_len` must reference writable storage for one `usize`.
pub unsafe extern "C" fn cvt_crypto_protected_credential_utf8_length(
    handle: u64,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_len.is_null() {
            return Err(NativeError::NullPointer);
        }
        let length = protected_secret::credential_utf8_len(handle)?;
        // SAFETY: The caller contract guarantees writable storage for one usize.
        unsafe { output_len.write(length) };
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Writes a credential into a caller-owned native UTF-8 buffer.
///
/// This boundary is reserved for platform device-key wrapping. Dart bindings
/// must not expose it.
///
/// # Safety
///
/// A non-empty `output` must reference `output_len` writable bytes.
pub unsafe extern "C" fn cvt_crypto_protected_credential_write_utf8(
    handle: u64,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        if output_len > 0 && output.is_null() {
            return Err(NativeError::NullPointer);
        }
        let actual_len = protected_secret::credential_utf8_len(handle)?;
        if actual_len != output_len {
            return Err(NativeError::InvalidLength);
        }
        let output = if output_len == 0 {
            &mut []
        } else {
            // SAFETY: The caller contract guarantees a live writable buffer.
            unsafe { std::slice::from_raw_parts_mut(output, output_len) }
        };
        protected_secret::write_credential_utf8(handle, output)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_create(
    primary_credential: u64,
    decoy_credential: u64,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
    stage_algorithm_ids: *const u32,
    stage_count: usize,
    output_session_handle: *mut u64,
    output_view_index: *mut u8,
    output_key_protection: *mut u8,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::create_ffi(vault_v1::CreateRequest {
            primary_credential,
            decoy_credential,
            memory_kib,
            iterations,
            parallelism,
            stage_algorithm_ids,
            stage_count,
            output_session_handle,
            output_view_index,
            output_key_protection,
            output_workspace_protection,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_unlock(
    container: *const u8,
    container_len: usize,
    credential: u64,
    output_session_handle: *mut u64,
    output_view_index: *mut u8,
    output_key_protection: *mut u8,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::unlock_ffi(vault_v1::UnlockRequest {
            container,
            container_len,
            credential,
            output_session_handle,
            output_view_index,
            output_key_protection,
            output_workspace_protection,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_index(
    session_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::index_ffi(vault_v1::BytesOutputRequest {
            session_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_serialize(
    session_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::serialize_ffi(vault_v1::BytesOutputRequest {
            session_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_lineage(
    session_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::lineage_ffi(vault_v1::BytesOutputRequest {
            session_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_authenticator_index(
    session_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::authenticator_index_ffi(vault_v1::BytesOutputRequest {
            session_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_authenticator_extended_v1_index(
    session_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::authenticator_extended_v1_index_ffi(vault_v1::BytesOutputRequest {
            session_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_authenticator_extended_v1_code(
    session_handle: u64,
    record_id: *const u8,
    counter: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::authenticator_extended_v1_code_ffi(vault_v1::AuthenticatorExtendedV1CodeRequest {
            session_handle,
            record_id,
            counter,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_import_plan_create(
    path_utf8: *const u8,
    path_len: usize,
    output_plan_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::import_plan_create_ffi(vault_v1::ImportPlanCreateRequest {
            path_utf8,
            path_len,
            output_plan_handle,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_import_plan_preview(
    plan_handle: u64,
    title_column: i32,
    username_column: i32,
    url_column: i32,
    hint_column: i32,
    notes_column: i32,
    password_column: i32,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::import_plan_preview_ffi(vault_v1::ImportPlanPreviewRequest {
            plan_handle,
            mapping: vault_v1::import_mapping(
                title_column,
                username_column,
                url_column,
                hint_column,
                notes_column,
                password_column,
            ),
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_import_plan_apply(
    session_handle: u64,
    plan_handle: u64,
    title_column: i32,
    username_column: i32,
    url_column: i32,
    hint_column: i32,
    notes_column: i32,
    password_column: i32,
    output_imported: *mut u32,
    output_duplicates: *mut u32,
    output_invalid: *mut u32,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::import_plan_apply_ffi(vault_v1::ImportPlanApplyRequest {
            session_handle,
            plan_handle,
            mapping: vault_v1::import_mapping(
                title_column,
                username_column,
                url_column,
                hint_column,
                notes_column,
                password_column,
            ),
            output_imported,
            output_duplicates,
            output_invalid,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_import_plan_destroy(plan_handle: u64) -> i32 {
    ffi_support::catch_result(|| vault_v1::import_plan_destroy(plan_handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_upsert(
    session_handle: u64,
    record_id: *const u8,
    title_handle: u64,
    username_handle: u64,
    url_handle: u64,
    hint_handle: u64,
    notes_handle: u64,
    password_handle: u64,
    output_record_id: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::upsert_ffi(vault_v1::UpsertRequest {
            session_handle,
            record_id,
            title_handle,
            username_handle,
            url_handle,
            hint_handle,
            notes_handle,
            password_handle,
            output_record_id,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_authenticator_upsert(
    session_handle: u64,
    record_id: *const u8,
    issuer_handle: u64,
    account_name_handle: u64,
    account_type: u8,
    algorithm_id: u32,
    digits: u8,
    moving_factor: u64,
    created_at_unix_micros: u64,
    updated_at_unix_micros: u64,
    secret_handle: u64,
    output_record_id: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::authenticator_upsert_ffi(vault_v1::AuthenticatorUpsertRequest {
            session_handle,
            record_id,
            issuer_handle,
            account_name_handle,
            account_type,
            algorithm_id,
            digits,
            moving_factor,
            created_at_unix_micros,
            updated_at_unix_micros,
            secret_handle,
            output_record_id,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_authenticator_extended_v1_upsert(
    session_handle: u64,
    record_id: *const u8,
    issuer_handle: u64,
    account_name_handle: u64,
    account_type: u8,
    algorithm_id: u32,
    digits: u8,
    moving_factor: u64,
    created_at_unix_micros: u64,
    updated_at_unix_micros: u64,
    group_handle: u64,
    icon_key_handle: u64,
    favorite: u8,
    secret_handle: u64,
    output_record_id: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::authenticator_extended_v1_upsert_ffi(vault_v1::AuthenticatorExtendedV1UpsertRequest {
            session_handle,
            record_id,
            issuer_handle,
            account_name_handle,
            account_type,
            algorithm_id,
            digits,
            moving_factor,
            created_at_unix_micros,
            updated_at_unix_micros,
            group_handle,
            icon_key_handle,
            favorite,
            secret_handle,
            output_record_id,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_remove(session_handle: u64, record_id: *const u8) -> i32 {
    ffi_support::catch_result(|| vault_v1::remove_ffi(session_handle, record_id))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_reveal_field(
    session_handle: u64,
    record_id: *const u8,
    field_id: u8,
    output_secret_handle: *mut u64,
    output_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::reveal_field_ffi(
            session_handle,
            record_id,
            field_id,
            output_secret_handle,
            output_protection,
        )
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_rewrap(
    session_handle: u64,
    credential: u64,
    output_workspace_protection: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        vault_v1::rewrap_ffi(session_handle, credential, output_workspace_protection)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vault1_session_destroy(session_handle: u64) -> i32 {
    ffi_support::catch_result(|| vault_v1::destroy(session_handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_secure_overwrite_delete(
    path_utf8: *const u8,
    path_len: usize,
    delete_after_overwrite: u8,
) -> i32 {
    ffi_support::catch_result(|| {
        secure_cleanup::overwrite(path_utf8, path_len, delete_after_overwrite != 0)
    })
}

#[unsafe(no_mangle)]
/// Overwrites a caller-owned byte region with volatile zero writes.
///
/// # Safety
///
/// When `data_len` is non-zero, `data` must reference a writable allocation of
/// at least `data_len` bytes that remains valid for the duration of this call.
pub unsafe extern "C" fn cvt_crypto_secure_zero(data: *mut u8, data_len: usize) -> i32 {
    ffi_support::catch_result(|| zero_memory(data, data_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hkdf_sha256(
    input_key_material: *const u8,
    input_key_material_len: usize,
    salt: *const u8,
    salt_len: usize,
    info: *const u8,
    info_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        key_derivation::derive_hkdf_sha256(key_derivation::HkdfSha256Request {
            input_key_material,
            input_key_material_len,
            salt,
            salt_len,
            info,
            info_len,
            output,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hmac(
    algorithm_id: u32,
    key: *const u8,
    key_len: usize,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        mac::calculate(mac::HmacRequest {
            algorithm_id,
            key,
            key_len,
            input,
            input_len,
            output,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hash(
    algorithm_id: u32,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        hash::calculate(hash::HashRequest {
            algorithm_id,
            input,
            input_len,
            output,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hash_session_create(
    algorithm_id: u32,
    output_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| hash::create(algorithm_id, output_handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hash_session_update(
    handle: u64,
    input: *const u8,
    input_len: usize,
) -> i32 {
    ffi_support::catch_result(|| hash::update(handle, input, input_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hash_session_finalize(
    handle: u64,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| hash::finalize(handle, output, output_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_hash_session_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| hash::destroy(handle))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_hotp_batch(
    algorithm_ids: *const u32,
    counters: *const u64,
    digits: *const u8,
    secret_offsets: *const u32,
    secret_lengths: *const u32,
    item_count: usize,
    secrets: *const u8,
    secrets_len: usize,
    output_codes: *mut u32,
    output_count: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        otp::calculate_batch(otp::HotpBatchRequest {
            algorithm_ids,
            counters,
            digits,
            secret_offsets,
            secret_lengths,
            item_count,
            secrets,
            secrets_len,
            output_codes,
            output_count,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_chacha20_keystream(
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        stream::chacha20_keystream(key, key_len, nonce, nonce_len, output, output_len)
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_aead_process(
    algorithm_id: u32,
    encrypt: u8,
    key: *const u8,
    key_len: usize,
    nonce: *const u8,
    nonce_len: usize,
    associated_data: *const u8,
    associated_data_len: usize,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        aead::process(aead::AeadRequest {
            algorithm_id,
            encrypt: encrypt != 0,
            key,
            key_len,
            nonce,
            nonce_len,
            associated_data,
            associated_data_len,
            input,
            input_len,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_file_session_create(
    payload_key_handle: u64,
    payload_key_material_bits: usize,
    file_salt: *const u8,
    file_salt_len: usize,
    algorithm_id: *const u8,
    algorithm_id_len: usize,
    stage_algorithm_ids: *const u32,
    stage_count: usize,
    nonce_seed: *const u8,
    nonce_seed_len: usize,
    header: *const u8,
    header_len: usize,
    output_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        file_session::create(file_session::CreateRequest {
            payload_key_handle,
            payload_key_material_bits,
            file_salt,
            file_salt_len,
            algorithm_id,
            algorithm_id_len,
            stage_algorithm_ids,
            stage_count,
            nonce_seed,
            nonce_seed_len,
            header,
            header_len,
            output_handle,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_file_session_process(
    handle: u64,
    encrypt: u8,
    chunk_index: u64,
    chunk_count: u64,
    expected_plain_len: usize,
    input: *const u8,
    input_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        file_session::process(file_session::ProcessRequest {
            handle,
            encrypt: encrypt != 0,
            chunk_index,
            chunk_count,
            expected_plain_len,
            input,
            input_len,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_file_session_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| file_session::destroy(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_file_session_transcript_update(
    handle: u64,
    input: *const u8,
    input_len: usize,
) -> i32 {
    ffi_support::catch_result(|| file_session::update_transcript(handle, input, input_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_file_session_transcript_finalize(
    handle: u64,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| file_session::finalize_transcript(handle, output, output_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_generate(
    algorithm_id: u32,
    parameter: u32,
    output_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| asymmetric::generate(algorithm_id, parameter, output_handle))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_key_parse(
    pem: *const u8,
    pem_len: usize,
    passphrase_handle: u64,
    output_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::parse(asymmetric::ParseRequest {
            pem,
            pem_len,
            passphrase_handle,
            output_handle,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_parse_file(
    path_utf8: *const u8,
    path_len: usize,
    expected_sha256: *const u8,
    expected_sha256_len: usize,
    passphrase_handle: u64,
    output_handle: *mut u64,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::parse_file(asymmetric::ParseFileRequest {
            path_utf8,
            path_len,
            expected_sha256,
            expected_sha256_len,
            passphrase_handle,
            output_handle,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_info(
    handle: u64,
    algorithm_id: *mut u32,
    bits: *mut u32,
    is_private: *mut u8,
    source_was_encrypted: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::info(asymmetric::InfoRequest {
            handle,
            algorithm_id,
            bits,
            is_private,
            source_was_encrypted,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_key_export(
    handle: u64,
    private_key: u8,
    passphrase_handle: u64,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::export(asymmetric::ExportRequest {
            handle,
            private_key: private_key != 0,
            passphrase_handle,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_export_private_file(
    handle: u64,
    passphrase_handle: u64,
    path_utf8: *const u8,
    path_len: usize,
    output_sha256: *mut u8,
    output_sha256_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::export_private_file(asymmetric::ExportPrivateFileRequest {
            handle,
            passphrase_handle,
            path_utf8,
            path_len,
            output_sha256,
            output_sha256_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_fingerprint(
    handle: u64,
    output: *mut u8,
    output_len: usize,
) -> i32 {
    ffi_support::catch_result(|| asymmetric::fingerprint(handle, output, output_len))
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_key_sign(
    handle: u64,
    message: *const u8,
    message_len: usize,
    output: *mut u8,
    output_capacity: usize,
    output_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::sign(asymmetric::SignRequest {
            handle,
            message,
            message_len,
            output,
            output_capacity,
            output_len,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_key_verify(
    handle: u64,
    message: *const u8,
    message_len: usize,
    signature: *const u8,
    signature_len: usize,
    output_valid: *mut u8,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::verify(asymmetric::VerifyRequest {
            handle,
            message,
            message_len,
            signature,
            signature_len,
            output_valid,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_recipient_prepare(
    handle: u64,
    output_secret: *mut u8,
    output_secret_len: usize,
    output_capsule: *mut u8,
    output_capsule_capacity: usize,
    output_capsule_len: *mut usize,
    output_salt: *mut u8,
    output_salt_capacity: usize,
    output_salt_len: *mut usize,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::prepare_recipient(asymmetric::PrepareRecipientRequest {
            handle,
            output_secret,
            output_secret_len,
            output_capsule,
            output_capsule_capacity,
            output_capsule_len,
            output_salt,
            output_salt_capacity,
            output_salt_len,
        })
    })
}

#[unsafe(no_mangle)]
#[allow(clippy::too_many_arguments)]
pub extern "C" fn cvt_crypto_asymmetric_recipient_recover(
    handle: u64,
    capsule: *const u8,
    capsule_len: usize,
    derivation_salt: *const u8,
    derivation_salt_len: usize,
    output_secret: *mut u8,
    output_secret_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        asymmetric::recover_recipient(asymmetric::RecoverRecipientRequest {
            handle,
            capsule,
            capsule_len,
            derivation_salt,
            derivation_salt_len,
            output_secret,
            output_secret_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_asymmetric_key_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| asymmetric::destroy(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_veracrypt_session_open(
    credential_handle: u64,
    keyfile_pool: *const u8,
    keyfile_pool_len: usize,
    header: *const u8,
    header_len: usize,
    pim: u32,
    kdf_mask: u32,
    chain_mask: u32,
    iteration_override: u32,
    argon2_memory_kib_override: u32,
    output_handle: *mut u64,
    output_metadata: *mut u8,
    output_metadata_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        veracrypt_session::open(veracrypt_session::OpenRequest {
            credential_handle,
            keyfile_pool,
            keyfile_pool_len,
            header,
            header_len,
            pim,
            kdf_mask,
            chain_mask,
            iteration_override,
            argon2_memory_kib_override,
            output_handle,
            output_metadata,
            output_metadata_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_veracrypt_session_create(
    credential_handle: u64,
    keyfile_pool: *const u8,
    keyfile_pool_len: usize,
    pim: u32,
    kdf_id: u32,
    chain_id: u32,
    iteration_override: u32,
    argon2_memory_kib_override: u32,
    hidden_volume_size: u64,
    volume_size: u64,
    encrypted_area_start: u64,
    encrypted_area_length: u64,
    sector_size: u32,
    output_primary_header: *mut u8,
    output_primary_header_len: usize,
    output_backup_header: *mut u8,
    output_backup_header_len: usize,
    output_handle: *mut u64,
    output_metadata: *mut u8,
    output_metadata_len: usize,
) -> i32 {
    ffi_support::catch_result(|| {
        veracrypt_session::create(veracrypt_session::CreateRequest {
            credential_handle,
            keyfile_pool,
            keyfile_pool_len,
            pim,
            kdf_id,
            chain_id,
            iteration_override,
            argon2_memory_kib_override,
            hidden_volume_size,
            volume_size,
            encrypted_area_start,
            encrypted_area_length,
            sector_size,
            output_primary_header,
            output_primary_header_len,
            output_backup_header,
            output_backup_header_len,
            output_handle,
            output_metadata,
            output_metadata_len,
        })
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_veracrypt_session_crypt(
    handle: u64,
    data: *mut u8,
    data_len: usize,
    data_unit_start: u64,
    encrypt: u8,
) -> i32 {
    ffi_support::catch_result(|| {
        veracrypt_session::crypt(handle, data, data_len, data_unit_start, encrypt != 0)
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_crypto_veracrypt_session_destroy(handle: u64) -> i32 {
    ffi_support::catch_result(|| veracrypt_session::destroy(handle))
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vc_core_abi_version() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub extern "C" fn cvt_vc_random_fill(output: *mut u8, output_len: usize) -> i32 {
    ffi_support::catch_result(|| random::fill(output, output_len))
}

#[unsafe(no_mangle)]
/// Overwrites a caller-owned byte region with volatile zero writes.
///
/// # Safety
///
/// When `data_len` is non-zero, `data` must reference a writable allocation of
/// at least `data_len` bytes that remains valid for the duration of this call.
pub unsafe extern "C" fn cvt_vc_secure_zero(data: *mut u8, data_len: usize) -> i32 {
    ffi_support::catch_result(|| zero_memory(data, data_len))
}

fn zero_memory(data: *mut u8, data_len: usize) -> Result<(), NativeError> {
    if data_len == 0 {
        return Ok(());
    }
    if data.is_null() {
        return Err(NativeError::NullPointer);
    }
    for offset in 0..data_len {
        // SAFETY: the caller supplies a writable region of data_len bytes.
        unsafe { ptr::write_volatile(data.add(offset), 0) };
    }
    compiler_fence(Ordering::SeqCst);
    Ok(())
}
