#ifndef RUNNER_SECURE_COMMUNICATION_PAIRING_NATIVE_H_
#define RUNNER_SECURE_COMMUNICATION_PAIRING_NATIVE_H_

#include <windows.h>
#include <array>
#include <cstdint>

class SecureCommunicationPairingNative final {
 public:
  static SecureCommunicationPairingNative& Instance();
  bool Load();
  bool Begin(uint64_t local, uint64_t peer, uint64_t* handle,
             std::array<uint8_t, 16>* code);
  bool Confirm(uint64_t handle, const std::array<uint8_t, 16>& code);
  void Destroy(uint64_t handle) noexcept;

 private:
  HMODULE module_ = nullptr;
  using BeginFn = int32_t (*)(uint64_t, uint64_t, uint64_t, uint64_t*, uint8_t*, size_t);
  using ConfirmFn = int32_t (*)(uint64_t, const uint8_t*, size_t);
  using DestroyFn = int32_t (*)(uint64_t);
  BeginFn begin_ = nullptr;
  ConfirmFn confirm_ = nullptr;
  DestroyFn destroy_ = nullptr;
};

#endif
