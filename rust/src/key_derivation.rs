use std::slice;

use hkdf::Hkdf;
use sha2::Sha256;

use crate::error::{NativeError, NativeResult};

const MAX_INPUT_KEY_MATERIAL_BYTES: usize = 64 * 1024;
const MAX_SALT_BYTES: usize = 1024;
const MAX_INFO_BYTES: usize = 1024 * 1024;
const MAX_OUTPUT_BYTES: usize = 255 * 32;

pub struct HkdfSha256Request {
    pub input_key_material: *const u8,
    pub input_key_material_len: usize,
    pub salt: *const u8,
    pub salt_len: usize,
    pub info: *const u8,
    pub info_len: usize,
    pub output: *mut u8,
    pub output_len: usize,
}

pub fn derive_hkdf_sha256(request: HkdfSha256Request) -> NativeResult {
    validate(&request)?;
    // SAFETY: validation established non-null, bounded regions.
    let ikm = unsafe {
        slice::from_raw_parts(request.input_key_material, request.input_key_material_len)
    };
    let salt = (request.salt_len > 0).then(|| optional_slice(request.salt, request.salt_len));
    let info = optional_slice(request.info, request.info_len);
    // SAFETY: validation established a non-null, bounded output region.
    let output = unsafe { slice::from_raw_parts_mut(request.output, request.output_len) };

    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, output)
        .map_err(|_| NativeError::InvalidLength)
}

fn validate(request: &HkdfSha256Request) -> NativeResult {
    if request.input_key_material_len == 0
        || request.input_key_material_len > MAX_INPUT_KEY_MATERIAL_BYTES
        || request.salt_len > MAX_SALT_BYTES
        || request.info_len > MAX_INFO_BYTES
        || request.output_len == 0
        || request.output_len > MAX_OUTPUT_BYTES
    {
        return Err(NativeError::InvalidLength);
    }
    if request.input_key_material.is_null()
        || (request.salt_len > 0 && request.salt.is_null())
        || (request.info_len > 0 && request.info.is_null())
        || request.output.is_null()
    {
        return Err(NativeError::NullPointer);
    }
    Ok(())
}

fn optional_slice<'a>(pointer: *const u8, length: usize) -> &'a [u8] {
    if length == 0 {
        return &[];
    }
    // SAFETY: callers validate every non-empty region before using this helper.
    unsafe { slice::from_raw_parts(pointer, length) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_rfc5869_sha256_case_one() {
        let ikm = [0x0b_u8; 22];
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let mut output = [0_u8; 42];
        let request = HkdfSha256Request {
            input_key_material: ikm.as_ptr(),
            input_key_material_len: ikm.len(),
            salt: salt.as_ptr(),
            salt_len: salt.len(),
            info: info.as_ptr(),
            info_len: info.len(),
            output: output.as_mut_ptr(),
            output_len: output.len(),
        };

        derive_hkdf_sha256(request).unwrap();

        assert_eq!(
            output,
            [
                0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
                0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
                0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
            ]
        );
    }
}
