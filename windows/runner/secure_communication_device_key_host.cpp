#include "secure_communication_device_key_host.h"

#include <array>
#include <cstddef>
#include <cstdint>

#include "windows_code_integrity.h"

namespace {

constexpr uint32_t kDeviceKeyHostAbiVersion = 1;
constexpr uint32_t kPurposeRuntimeProbe = 255;
constexpr uint32_t kProtectionOsBound = 1;
constexpr int32_t kNativeOk = 0;
constexpr int32_t kNativeInvalidHandle = 9;
constexpr size_t kKeyIdBytes = 32;

// Public, domain-separated identifier. It selects a persistent probe record;
// it is not key material and never crosses the Dart method channel.
constexpr std::array<uint8_t, kKeyIdBytes> kRuntimeProbeKeyId = {
    0x4f, 0xbb, 0x43, 0x93, 0xa2, 0x55, 0x50, 0x9d,
    0x17, 0x76, 0x44, 0xd5, 0x2d, 0xa1, 0xad, 0x67,
    0x88, 0x72, 0x9c, 0xdf, 0x98, 0x28, 0x57, 0x65,
    0xda, 0x46, 0xee, 0x57, 0xe0, 0xd6, 0xa4, 0x60,
};

struct AbiHeader {
  uint32_t struct_size;
  uint32_t abi_version;
  uint64_t reserved;
};

struct HostRegistrationV1 {
  AbiHeader header;
  uintptr_t context;
  DeviceKeyLoadOrCreateCallback load_or_create;
};

struct HostRegistrationResultV1 {
  AbiHeader header;
  uint64_t capability_handle;
};

struct ProbeRequestV1 {
  AbiHeader header;
  uint64_t capability_handle;
  const uint8_t* key_id;
  size_t key_id_len;
  uint32_t purpose;
  uint32_t minimum_protection;
};

struct ProbeResultV1 {
  AbiHeader header;
  uint32_t protection;
  uint32_t reserved_u32;
};

static_assert(sizeof(void*) == 8,
              "The device-key host ABI currently requires a 64-bit runner");
static_assert(sizeof(HostRegistrationV1) == 32);
static_assert(offsetof(HostRegistrationV1, context) == 16);
static_assert(offsetof(HostRegistrationV1, load_or_create) == 24);
static_assert(sizeof(HostRegistrationResultV1) == 24);
static_assert(sizeof(ProbeRequestV1) == 48);
static_assert(offsetof(ProbeRequestV1, key_id) == 24);
static_assert(offsetof(ProbeRequestV1, purpose) == 40);
static_assert(sizeof(ProbeResultV1) == 24);

using HostAbiVersion = uint32_t (*)();
using RegisterHost = int32_t (*)(const HostRegistrationV1*,
                                 HostRegistrationResultV1*);
using ProbeHost = int32_t (*)(const ProbeRequestV1*, ProbeResultV1*);

struct NativeFunctions {
  HostAbiVersion abi_version = nullptr;
  RegisterHost register_host = nullptr;
  ProbeHost probe_host = nullptr;
};

NativeFunctions g_functions;

AbiHeader Header(size_t size) {
  return AbiHeader{static_cast<uint32_t>(size), kDeviceKeyHostAbiVersion, 0};
}

template <typename Function>
Function Resolve(HMODULE module, const char* symbol) {
  return reinterpret_cast<Function>(::GetProcAddress(module, symbol));
}

ProbeRequestV1 ProbeRequest(uint64_t capability_handle) {
  ProbeRequestV1 request{};
  request.header = Header(sizeof(request));
  request.capability_handle = capability_handle;
  request.key_id = kRuntimeProbeKeyId.data();
  request.key_id_len = kRuntimeProbeKeyId.size();
  request.purpose = kPurposeRuntimeProbe;
  request.minimum_protection = kProtectionOsBound;
  return request;
}

}  // namespace

SecureCommunicationDeviceKeyHost&
SecureCommunicationDeviceKeyHost::Instance() {
  static SecureCommunicationDeviceKeyHost instance;
  return instance;
}

SecureCommunicationDeviceKeyHost::~SecureCommunicationDeviceKeyHost() {
  if (module_ != nullptr) {
    ::FreeLibrary(module_);
    module_ = nullptr;
  }
}

bool SecureCommunicationDeviceKeyHost::Initialize(
    uintptr_t context, DeviceKeyLoadOrCreateCallback callback) {
  std::lock_guard<std::mutex> lock(mutex_);
  if (context == 0 || callback == nullptr) {
    last_error_ = ERROR_INVALID_PARAMETER;
    return false;
  }
  if (capability_handle_ != 0) {
    const bool matches = context_ == context && callback_ == callback;
    last_error_ = matches ? ERROR_SUCCESS : ERROR_ALREADY_EXISTS;
    return matches;
  }
  if (!Load() || !Register(context, callback)) {
    return false;
  }
  context_ = context;
  callback_ = callback;
  last_error_ = ERROR_SUCCESS;
  return true;
}

bool SecureCommunicationDeviceKeyHost::ProbeRuntime() {
  std::lock_guard<std::mutex> lock(mutex_);
  if (module_ == nullptr || capability_handle_ == 0 ||
      g_functions.probe_host == nullptr) {
    last_error_ = ERROR_INVALID_HANDLE;
    return false;
  }
  ProbeRequestV1 forged =
      ProbeRequest(capability_handle_ ^ (uint64_t{1} << 32));
  ProbeResultV1 rejected{};
  rejected.header = Header(sizeof(rejected));
  if (g_functions.probe_host(&forged, &rejected) != kNativeInvalidHandle ||
      rejected.protection != 0 || rejected.reserved_u32 != 0) {
    last_error_ = ERROR_INVALID_DATA;
    return false;
  }
  const ProbeRequestV1 request = ProbeRequest(capability_handle_);
  ProbeResultV1 result{};
  result.header = Header(sizeof(result));
  const bool verified =
      g_functions.probe_host(&request, &result) == kNativeOk &&
      result.protection >= kProtectionOsBound && result.reserved_u32 == 0;
  last_error_ = verified ? ERROR_SUCCESS : ERROR_INVALID_DATA;
  return verified;
}

bool SecureCommunicationDeviceKeyHost::Load() {
  if (module_ != nullptr) {
    return g_functions.abi_version != nullptr &&
           g_functions.register_host != nullptr &&
           g_functions.probe_host != nullptr;
  }
  module_ = LoadTrustedApplicationCore();
  if (module_ == nullptr) {
    last_error_ = ::GetLastError();
    return false;
  }
  g_functions.abi_version = Resolve<HostAbiVersion>(
      module_, "cvt_secure_communication_device_key_host_abi_version");
  g_functions.register_host = Resolve<RegisterHost>(
      module_, "cvt_secure_communication_device_key_host_register");
  g_functions.probe_host = Resolve<ProbeHost>(
      module_, "cvt_secure_communication_device_key_host_probe");
  if (g_functions.abi_version == nullptr ||
      g_functions.register_host == nullptr ||
      g_functions.probe_host == nullptr ||
      g_functions.abi_version() != kDeviceKeyHostAbiVersion) {
    ::FreeLibrary(module_);
    module_ = nullptr;
    g_functions = NativeFunctions{};
    last_error_ = ERROR_PROC_NOT_FOUND;
    return false;
  }
  return true;
}

bool SecureCommunicationDeviceKeyHost::Register(
    uintptr_t context, DeviceKeyLoadOrCreateCallback callback) {
  HostRegistrationV1 request{};
  request.header = Header(sizeof(request));
  request.context = context;
  request.load_or_create = callback;
  HostRegistrationResultV1 result{};
  result.header = Header(sizeof(result));
  const int32_t status = g_functions.register_host(&request, &result);
  if (status != kNativeOk || result.capability_handle == 0) {
    last_error_ = ERROR_INVALID_FUNCTION;
    return false;
  }
  capability_handle_ = result.capability_handle;
  return true;
}
