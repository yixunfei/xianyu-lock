#ifndef SecureSecretNativeBridge_h
#define SecureSecretNativeBridge_h

#include <stddef.h>
#include <stdint.h>

int32_t cvt_crypto_protected_secret_create_utf16(
    const uint16_t *input,
    size_t input_len,
    size_t max_utf8_bytes,
    uint64_t *output_handle,
    uint8_t *output_protection);

int32_t cvt_crypto_protected_secret_create_utf8(
    const uint8_t *input,
    size_t input_len,
    size_t max_utf8_bytes,
    uint64_t *output_handle,
    uint8_t *output_protection);

int32_t cvt_crypto_protected_secret_metadata(
    uint64_t handle,
    uint8_t *output_kind,
    size_t *output_utf8_len,
    size_t *output_utf16_len,
    size_t *output_scalar_len,
    uint8_t *output_protection);

int32_t cvt_crypto_protected_credential_edit_scalar_range(
    uint64_t handle,
    size_t start,
    size_t end,
    const uint16_t *replacement,
    size_t replacement_len,
    size_t *output_utf16_len,
    size_t *output_scalar_len,
    size_t *output_cursor_scalar_offset);

int32_t cvt_crypto_protected_secret_destroy(uint64_t handle);

int32_t cvt_crypto_protected_credential_utf8_length(
    uint64_t handle,
    size_t *output_len);

int32_t cvt_crypto_protected_credential_write_utf8(
    uint64_t handle,
    uint8_t *output,
    size_t output_len);

int32_t cvt_crypto_secure_zero(uint8_t *data, size_t data_len);

#endif
