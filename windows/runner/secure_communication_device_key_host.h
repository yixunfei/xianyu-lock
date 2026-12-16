#ifndef RUNNER_SECURE_COMMUNICATION_DEVICE_KEY_HOST_H_
#define RUNNER_SECURE_COMMUNICATION_DEVICE_KEY_HOST_H_

#include <windows.h>

#include <cstddef>
#include <cstdint>
#include <mutex>

using DeviceKeyLoadOrCreateCallback = int32_t (*)(
    uintptr_t context, const uint8_t* key_id, size_t key_id_len,
    uint32_t purpose, uint8_t* output, size_t output_capacity,
    size_t* output_len, uint32_t* protection);

class SecureCommunicationDeviceKeyHost final {
 public:
  static SecureCommunicationDeviceKeyHost& Instance();

  SecureCommunicationDeviceKeyHost(
      const SecureCommunicationDeviceKeyHost&) = delete;
  SecureCommunicationDeviceKeyHost& operator=(
      const SecureCommunicationDeviceKeyHost&) = delete;

  bool Initialize(uintptr_t context, DeviceKeyLoadOrCreateCallback callback);
  bool ProbeRuntime();
  DWORD last_error() const noexcept { return last_error_; }

 private:
  SecureCommunicationDeviceKeyHost() = default;
  ~SecureCommunicationDeviceKeyHost();

  bool Load();
  bool Register(uintptr_t context, DeviceKeyLoadOrCreateCallback callback);

  HMODULE module_ = nullptr;
  uint64_t capability_handle_ = 0;
  uintptr_t context_ = 0;
  DeviceKeyLoadOrCreateCallback callback_ = nullptr;
  DWORD last_error_ = ERROR_SUCCESS;
  std::mutex mutex_;
};

#endif  // RUNNER_SECURE_COMMUNICATION_DEVICE_KEY_HOST_H_
