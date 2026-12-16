#include "SecureCommunicationDeviceKeyNativeBridge.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

enum {
  kAbiVersion = 1,
  kNativeOk = 0,
  kNativeInvalidHandle = 9,
  kKeyIdBytes = 32,
  kProtectionOsBound = 1,
  kProtectionHardwareBound = 2,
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
  CVTSecureCommunicationDeviceKeyLoadOrCreateCallback load_or_create;
} HostRegistrationV1;

typedef struct {
  AbiHeader header;
  uint64_t capability_handle;
} HostRegistrationResultV1;

typedef struct {
  AbiHeader header;
  uint64_t capability_handle;
  const uint8_t *key_id;
  size_t key_id_len;
  uint32_t purpose;
  uint32_t minimum_protection;
} ProbeRequestV1;

typedef struct {
  AbiHeader header;
  uint32_t protection;
  uint32_t reserved_u32;
} ProbeResultV1;

typedef uint32_t (*HostAbiVersionFunction)(void);
typedef int32_t (*RegisterHostFunction)(const HostRegistrationV1 *,
                                        HostRegistrationResultV1 *);
typedef int32_t (*ProbeHostFunction)(const ProbeRequestV1 *, ProbeResultV1 *);

typedef struct {
  HostAbiVersionFunction abi_version;
  RegisterHostFunction register_host;
  ProbeHostFunction probe_host;
} NativeFunctions;

_Static_assert(sizeof(void *) == 8,
               "The device-key host ABI requires a 64-bit Apple runner");
_Static_assert(sizeof(HostRegistrationV1) == 32,
               "HostRegistrationV1 ABI drift");
_Static_assert(offsetof(HostRegistrationV1, context) == 16,
               "HostRegistrationV1 context offset drift");
_Static_assert(offsetof(HostRegistrationV1, load_or_create) == 24,
               "HostRegistrationV1 callback offset drift");
_Static_assert(sizeof(HostRegistrationResultV1) == 24,
               "HostRegistrationResultV1 ABI drift");
_Static_assert(sizeof(ProbeRequestV1) == 48, "ProbeRequestV1 ABI drift");
_Static_assert(offsetof(ProbeRequestV1, key_id) == 24,
               "ProbeRequestV1 key-id offset drift");
_Static_assert(offsetof(ProbeRequestV1, purpose) == 40,
               "ProbeRequestV1 purpose offset drift");
_Static_assert(sizeof(ProbeResultV1) == 24, "ProbeResultV1 ABI drift");
_Static_assert(sizeof(HostAbiVersionFunction) == sizeof(const void *),
               "dlsym function pointer size mismatch");

static AbiHeader Header(size_t size) {
  AbiHeader header = {(uint32_t)size, kAbiVersion, 0};
  return header;
}

static bool ResolveFunctions(const void *abi_version_symbol,
                             const void *register_symbol,
                             const void *probe_symbol,
                             NativeFunctions *output) {
  if (abi_version_symbol == NULL || register_symbol == NULL ||
      probe_symbol == NULL || output == NULL) {
    return false;
  }
  memset(output, 0, sizeof(*output));
  memcpy(&output->abi_version, &abi_version_symbol,
         sizeof(output->abi_version));
  memcpy(&output->register_host, &register_symbol,
         sizeof(output->register_host));
  memcpy(&output->probe_host, &probe_symbol, sizeof(output->probe_host));
  return output->abi_version != NULL && output->register_host != NULL &&
         output->probe_host != NULL && output->abi_version() == kAbiVersion;
}

static bool IsValidRequest(uintptr_t context,
                           CVTSecureCommunicationDeviceKeyLoadOrCreateCallback
                               load_or_create,
                           const uint8_t *key_id, size_t key_id_len,
                           uint32_t minimum_protection) {
  if (context == 0 || load_or_create == NULL || key_id == NULL ||
      key_id_len != kKeyIdBytes ||
      (minimum_protection != kProtectionOsBound &&
       minimum_protection != kProtectionHardwareBound)) {
    return false;
  }
  uint8_t aggregate = 0;
  for (size_t index = 0; index < key_id_len; ++index) {
    aggregate |= key_id[index];
  }
  return aggregate != 0;
}

static int32_t RegisterIfNeeded(
    const NativeFunctions *functions, uintptr_t context,
    CVTSecureCommunicationDeviceKeyLoadOrCreateCallback load_or_create,
    uint64_t *capability_handle) {
  if (*capability_handle != 0) {
    return kNativeOk;
  }
  HostRegistrationV1 request = {
      Header(sizeof(HostRegistrationV1)), context, load_or_create};
  HostRegistrationResultV1 result = {
      Header(sizeof(HostRegistrationResultV1)), 0};
  const int32_t status = functions->register_host(&request, &result);
  if (status != kNativeOk || result.capability_handle == 0) {
    return status == kNativeOk ? kBridgeRejected : status;
  }
  *capability_handle = result.capability_handle;
  return kNativeOk;
}

static ProbeRequestV1 ProbeRequest(uint64_t capability_handle,
                                   const uint8_t *key_id, size_t key_id_len,
                                   uint32_t minimum_protection) {
  ProbeRequestV1 request = {0};
  request.header = Header(sizeof(ProbeRequestV1));
  request.capability_handle = capability_handle;
  request.key_id = key_id;
  request.key_id_len = key_id_len;
  request.purpose = 255;
  request.minimum_protection = minimum_protection;
  return request;
}

static int32_t VerifyHandleAndProbe(const NativeFunctions *functions,
                                    const uint8_t *key_id,
                                    size_t key_id_len,
                                    uint32_t minimum_protection,
                                    uint64_t capability_handle,
                                    uint32_t *output_protection) {
  ProbeRequestV1 forged = ProbeRequest(
      capability_handle ^ (UINT64_C(1) << 32), key_id, key_id_len,
      minimum_protection);
  ProbeResultV1 rejected = {Header(sizeof(ProbeResultV1)), 0, 0};
  if (functions->probe_host(&forged, &rejected) != kNativeInvalidHandle ||
      rejected.protection != 0 || rejected.reserved_u32 != 0) {
    return kBridgeRejected;
  }
  const ProbeRequestV1 request = ProbeRequest(
      capability_handle, key_id, key_id_len, minimum_protection);
  ProbeResultV1 result = {Header(sizeof(ProbeResultV1)), 0, 0};
  const int32_t status = functions->probe_host(&request, &result);
  if (status != kNativeOk) {
    return status;
  }
  if (result.reserved_u32 != 0 || result.protection < minimum_protection ||
      result.protection > kProtectionHardwareBound) {
    return kBridgeRejected;
  }
  *output_protection = result.protection;
  return kNativeOk;
}

int32_t cvt_secure_communication_darwin_device_key_register_and_probe(
    const void *abi_version_symbol, const void *register_symbol,
    const void *probe_symbol, uintptr_t context,
    CVTSecureCommunicationDeviceKeyLoadOrCreateCallback load_or_create,
    const uint8_t *key_id, size_t key_id_len, uint32_t minimum_protection,
    uint64_t *capability_handle, uint32_t *output_protection) {
  if (output_protection != NULL) {
    *output_protection = 0;
  }
  if (capability_handle == NULL || output_protection == NULL ||
      !IsValidRequest(context, load_or_create, key_id, key_id_len,
                      minimum_protection)) {
    return kBridgeRejected;
  }
  NativeFunctions functions;
  if (!ResolveFunctions(abi_version_symbol, register_symbol, probe_symbol,
                        &functions)) {
    return kBridgeRejected;
  }
  const int32_t registration_status = RegisterIfNeeded(
      &functions, context, load_or_create, capability_handle);
  if (registration_status != kNativeOk) {
    return registration_status;
  }
  return VerifyHandleAndProbe(&functions, key_id, key_id_len,
                              minimum_protection, *capability_handle,
                              output_protection);
}
