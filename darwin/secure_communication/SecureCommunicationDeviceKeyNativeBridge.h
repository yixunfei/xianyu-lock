#ifndef CVT_SECURE_COMMUNICATION_DEVICE_KEY_NATIVE_BRIDGE_H_
#define CVT_SECURE_COMMUNICATION_DEVICE_KEY_NATIVE_BRIDGE_H_

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__)
#define CVT_DARWIN_HIDDEN __attribute__((visibility("hidden")))
#else
#define CVT_DARWIN_HIDDEN
#endif

typedef int32_t (*CVTSecureCommunicationDeviceKeyLoadOrCreateCallback)(
    uintptr_t context, const uint8_t *key_id, size_t key_id_len,
    uint32_t purpose, uint8_t *output, size_t output_capacity,
    size_t *output_len, uint32_t *protection);

// Registers the Swift callback with the Rust host and performs a fail-closed
// runtime probe. The capability handle remains native-only and process-local.
CVT_DARWIN_HIDDEN int32_t
cvt_secure_communication_darwin_device_key_register_and_probe(
    const void *abi_version_symbol, const void *register_symbol,
    const void *probe_symbol, uintptr_t context,
    CVTSecureCommunicationDeviceKeyLoadOrCreateCallback load_or_create,
    const uint8_t *key_id, size_t key_id_len, uint32_t minimum_protection,
    uint64_t *capability_handle, uint32_t *output_protection);

#endif  // CVT_SECURE_COMMUNICATION_DEVICE_KEY_NATIVE_BRIDGE_H_
