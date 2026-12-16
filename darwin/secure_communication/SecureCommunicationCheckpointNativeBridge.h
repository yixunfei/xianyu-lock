#ifndef CVT_SECURE_COMMUNICATION_CHECKPOINT_NATIVE_BRIDGE_H_
#define CVT_SECURE_COMMUNICATION_CHECKPOINT_NATIVE_BRIDGE_H_

#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__)
#define CVT_DARWIN_HIDDEN __attribute__((visibility("hidden")))
#else
#define CVT_DARWIN_HIDDEN
#endif

typedef int32_t (*CVTSecureCommunicationCheckpointReadCallback)(
    uintptr_t context, const uint8_t *storage_key, size_t storage_key_len,
    uint8_t *output, size_t output_capacity, size_t *output_len);

typedef int32_t (*CVTSecureCommunicationCheckpointCompareAndWriteCallback)(
    uintptr_t context, const uint8_t *storage_key, size_t storage_key_len,
    uint8_t expected_present, const uint8_t *expected, size_t expected_len,
    const uint8_t *replacement, size_t replacement_len);

// Registers process-lifetime Swift callbacks with the Rust host and executes
// the fixed exact-CAS runtime probe. No callback or capability handle is
// exposed to Dart.
CVT_DARWIN_HIDDEN int32_t
cvt_secure_communication_darwin_checkpoint_register_and_probe(
    const void *abi_version_symbol, const void *register_symbol,
    const void *probe_exact_symbol, uintptr_t context,
    CVTSecureCommunicationCheckpointReadCallback read,
    CVTSecureCommunicationCheckpointCompareAndWriteCallback compare_and_write,
    uint64_t *capability_handle);

#endif  // CVT_SECURE_COMMUNICATION_CHECKPOINT_NATIVE_BRIDGE_H_
