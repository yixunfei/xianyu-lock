#include "secure_communication_pairing_native.h"

#include <chrono>
#include "windows_code_integrity.h"

SecureCommunicationPairingNative& SecureCommunicationPairingNative::Instance() {
  static SecureCommunicationPairingNative instance;
  return instance;
}

bool SecureCommunicationPairingNative::Load() {
  if (module_ != nullptr) return true;
  const HMODULE module = LoadTrustedApplicationCore();
  if (module == nullptr) return false;
  using Version = uint32_t (*)();
  const auto version = reinterpret_cast<Version>(::GetProcAddress(
      module, "cvt_secure_communication_pairing_host_abi_version"));
  const auto begin = reinterpret_cast<BeginFn>(::GetProcAddress(
      module, "cvt_secure_communication_pairing_host_begin"));
  const auto confirm = reinterpret_cast<ConfirmFn>(::GetProcAddress(
      module, "cvt_secure_communication_pairing_host_confirm"));
  const auto destroy = reinterpret_cast<DestroyFn>(::GetProcAddress(
      module, "cvt_secure_communication_pairing_confirmation_destroy"));
  if (version == nullptr || version() != 1 || begin == nullptr ||
      confirm == nullptr || destroy == nullptr) {
    ::FreeLibrary(module);
    return false;
  }
  begin_ = begin;
  confirm_ = confirm;
  destroy_ = destroy;
  module_ = module;  // Process-lifetime authority, like the registered key host.
  return true;
}

bool SecureCommunicationPairingNative::Begin(uint64_t local, uint64_t peer,
    uint64_t* handle, std::array<uint8_t, 16>* code) {
  if (handle == nullptr || code == nullptr) return false;
  *handle = 0;
  code->fill(0);
  if (begin_ == nullptr) return false;
  const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(
      std::chrono::system_clock::now().time_since_epoch()).count();
  return seconds >= 0 && begin_(local, peer, static_cast<uint64_t>(seconds / 60),
                               handle, code->data(), code->size()) == 0 && *handle != 0;
}

bool SecureCommunicationPairingNative::Confirm(
    uint64_t handle, const std::array<uint8_t, 16>& code) {
  return confirm_ != nullptr && confirm_(handle, code.data(), code.size()) == 0;
}

void SecureCommunicationPairingNative::Destroy(uint64_t handle) noexcept {
  if (destroy_ != nullptr && handle != 0) destroy_(handle);
}
