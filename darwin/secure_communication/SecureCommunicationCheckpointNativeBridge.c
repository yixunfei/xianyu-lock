#include "SecureCommunicationCheckpointNativeBridge.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
  kAbiVersion = 1,
  kNativeOk = 0,
  kNativeInvalidHandle = 9,
  kBridgeRejected = -4096,
};

typedef struct {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t reserved;
} AbiHeader;

typedef struct {
  AbiHeader header;
  uintptr_t context;
  CVTSecureCommunicationCheckpointReadCallback read;
  CVTSecureCommunicationCheckpointCompareAndWriteCallback compare_and_write;
} HostRegistrationV1;

typedef struct {
  AbiHeader header;
  uint64_t capability_handle;
} HostRegistrationResultV1;

typedef uint32_t (*HostAbiVersionFunction)(void);
typedef int32_t (*RegisterHostFunction)(const HostRegistrationV1 *,
                                        HostRegistrationResultV1 *);
typedef int32_t (*ProbeExactFunction)(uint64_t capability_handle);

typedef struct {
  HostAbiVersionFunction abi_version;
  RegisterHostFunction register_host;
  ProbeExactFunction probe_exact;
} NativeFunctions;

_Static_assert(sizeof(void *) == 8,
               "The checkpoint host ABI requires a 64-bit Apple runner");
_Static_assert(sizeof(HostRegistrationV1) == 40,
               "HostRegistrationV1 ABI drift");
_Static_assert(offsetof(HostRegistrationV1, context) == 16,
               "HostRegistrationV1 context offset drift");
_Static_assert(offsetof(HostRegistrationV1, read) == 24,
               "HostRegistrationV1 read offset drift");
_Static_assert(offsetof(HostRegistrationV1, compare_and_write) == 32,
               "HostRegistrationV1 compare-and-write offset drift");
_Static_assert(sizeof(HostRegistrationResultV1) == 24,
               "HostRegistrationResultV1 ABI drift");
_Static_assert(sizeof(HostAbiVersionFunction) == sizeof(const void *),
               "dlsym function pointer size mismatch");

static AbiHeader Header(size_t size) {
  AbiHeader header = {(uint32_t)size, kAbiVersion, 0};
  return header;
}

static bool ResolveFunctions(const void *abi_version_symbol,
                             const void *register_symbol,
                             const void *probe_exact_symbol,
                             NativeFunctions *output) {
  if (abi_version_symbol == NULL || register_symbol == NULL ||
      probe_exact_symbol == NULL || output == NULL) {
    return false;
  }
  memset(output, 0, sizeof(*output));
  memcpy(&output->abi_version, &abi_version_symbol,
         sizeof(output->abi_version));
  memcpy(&output->register_host, &register_symbol,
         sizeof(output->register_host));
  memcpy(&output->probe_exact, &probe_exact_symbol,
         sizeof(output->probe_exact));
  return output->abi_version != NULL && output->register_host != NULL &&
         output->probe_exact != NULL &&
         output->abi_version() == kAbiVersion;
}

static int32_t RegisterIfNeeded(
    const NativeFunctions *functions, uintptr_t context,
    CVTSecureCommunicationCheckpointReadCallback read,
    CVTSecureCommunicationCheckpointCompareAndWriteCallback compare_and_write,
    uint64_t *capability_handle) {
  if (*capability_handle != 0) {
    return kNativeOk;
  }
  HostRegistrationV1 request = {
      Header(sizeof(HostRegistrationV1)), context, read, compare_and_write};
  HostRegistrationResultV1 result = {
      Header(sizeof(HostRegistrationResultV1)), 0};
  const int32_t status = functions->register_host(&request, &result);
  if (status != kNativeOk || result.capability_handle == 0) {
    return status == kNativeOk ? kBridgeRejected : status;
  }
  *capability_handle = result.capability_handle;
  return kNativeOk;
}

static int32_t VerifyHandleAndProbe(const NativeFunctions *functions,
                                    uint64_t capability_handle) {
  const uint64_t forged = capability_handle ^ (UINT64_C(1) << 32);
  if (forged == 0 ||
      functions->probe_exact(forged) != kNativeInvalidHandle) {
    return kBridgeRejected;
  }
  return functions->probe_exact(capability_handle);
}

int32_t cvt_secure_communication_darwin_checkpoint_register_and_probe(
    const void *abi_version_symbol, const void *register_symbol,
    const void *probe_exact_symbol, uintptr_t context,
    CVTSecureCommunicationCheckpointReadCallback read,
    CVTSecureCommunicationCheckpointCompareAndWriteCallback compare_and_write,
    uint64_t *capability_handle) {
  if (context == 0 || read == NULL || compare_and_write == NULL ||
      capability_handle == NULL) {
    return kBridgeRejected;
  }
  NativeFunctions functions;
  if (!ResolveFunctions(abi_version_symbol, register_symbol, probe_exact_symbol,
                        &functions)) {
    return kBridgeRejected;
  }
  const int32_t registration_status = RegisterIfNeeded(
      &functions, context, read, compare_and_write, capability_handle);
  if (registration_status != kNativeOk) {
    return registration_status;
  }
  return VerifyHandleAndProbe(&functions, *capability_handle);
}
