#include "secure_communication_platform_security_channel.h"

#include <flutter/standard_method_codec.h>

#include <cstdint>
#include <string>
#include <utility>

#include "secure_communication_storage_probe.h"
#include "secure_communication_pairing_window.h"
#include "secure_secret_native_core.h"
#include "win32_window.h"

namespace {

using flutter::EncodableMap;
using flutter::EncodableValue;

constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/secure_communication_platform_"
    "security";
constexpr int32_t kProtocolVersion = 1;

const EncodableValue* MapValue(const EncodableMap& map,
                               const char* key) noexcept {
  const auto found = map.find(EncodableValue(key));
  return found == map.end() ? nullptr : &found->second;
}

bool IsValidRequest(const EncodableValue* raw) noexcept {
  const auto* map = raw == nullptr ? nullptr : std::get_if<EncodableMap>(raw);
  if (map == nullptr || map->size() != 1) {
    return false;
  }
  const auto* version = MapValue(*map, "protocolVersion");
  if (version == nullptr) {
    return false;
  }
  if (const auto* value = std::get_if<int32_t>(version)) {
    return *value == kProtocolVersion;
  }
  if (const auto* value = std::get_if<int64_t>(version)) {
    return *value == kProtocolVersion;
  }
  return false;
}

EncodableValue Primitive(bool available,
                         const std::string& unavailable_reason) {
  EncodableMap result;
  result[EncodableValue("state")] =
      EncodableValue(available ? "supported" : "unavailable");
  result[EncodableValue("reasonCode")] = EncodableValue(
      available ? "verified_runtime" : unavailable_reason);
  return EncodableValue(std::move(result));
}

bool ProbeSecretHandles() {
  auto& core = CoreApi();
  if (!core.Load()) return false;
  const uint16_t text[] = {L'c', L'v', L't'};
  uint64_t handle = 0;
  uint8_t protection = 0;
  const int32_t created = core.create_credential(text, 3, 64, &handle, &protection);
  uint16_t copy[3]{};
  const bool verified = created == 0 && handle != 0 && protection == 1 &&
      core.credential_write_utf16(handle, copy, 3) == 0 &&
      copy[0] == text[0] && copy[1] == text[1] && copy[2] == text[2];
  ::SecureZeroMemory(copy, sizeof(copy));
  if (handle == 0) return false;
  const auto destroyed = core.destroy_secret(handle);
  size_t length = 0;
  return verified && destroyed == 0 && core.credential_utf16_length(handle, &length) != 0;
}

EncodableValue Snapshot(HWND platform_window, const SecureCommunicationStorageStatus& storage,
                        bool pairing_available) {
  const bool native_secret_handles = ProbeSecretHandles();
  using SurfaceProbe = int32_t (*)(uintptr_t);
  const auto surface_probe = CoreApi().module == nullptr ? nullptr : reinterpret_cast<SurfaceProbe>(
      ::GetProcAddress(CoreApi().module, "cvt_secure_communication_windows_surface_probe"));
  const bool protected_display = native_secret_handles && pairing_available &&
      SecureCommunicationPairingEnvironment(platform_window) && surface_probe != nullptr &&
      surface_probe(reinterpret_cast<uintptr_t>(platform_window)) == 0;

  EncodableMap result;
  result[EncodableValue("protocolVersion")] =
      EncodableValue(kProtocolVersion);
  result[EncodableValue("platform")] = EncodableValue("windows");
  result[EncodableValue("protectedDisplay")] =
      Primitive(protected_display, "display_protection_unavailable");
  result[EncodableValue("nativeSecretHandles")] =
      Primitive(native_secret_handles, "native_core_unavailable");
  result[EncodableValue("deviceKeyWrapping")] =
      Primitive(storage.device_key, "host_capability_unavailable");
  result[EncodableValue("encryptedRecordStore")] =
      Primitive(storage.encrypted_store, "host_capability_unavailable");
  result[EncodableValue("exactRollbackCheckpoint")] =
      Primitive(storage.exact_checkpoint, "host_capability_unavailable");
  result[EncodableValue("nativePairingConfirmation")] =
      Primitive(pairing_available, "host_capability_unavailable");
  return EncodableValue(std::move(result));
}

}  // namespace

SecureCommunicationPlatformSecurityChannel::
    SecureCommunicationPlatformSecurityChannel(
        flutter::BinaryMessenger* messenger, HWND platform_window,
        std::function<bool()> pairing_available)
    : platform_window_(platform_window),
      pairing_available_(std::move(pairing_available)),
      worker_(std::make_unique<SecureCommunicationWorker>(platform_window, kPlatformDispatchMessage)),
      channel_(std::make_unique<
               flutter::MethodChannel<flutter::EncodableValue>>(
          messenger, kChannelName,
          &flutter::StandardMethodCodec::GetInstance())) {
  observer_registered_ = SecureDisplayGuard::RegisterBoundaryObserver(this, Boundary);
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<
                 flutter::MethodResult<flutter::EncodableValue>> result) {
        if (call.method_name() != "probe") {
          result->NotImplemented();
          return;
        }
        if (!IsValidRequest(call.arguments())) {
          result->Error("protocol_rejected");
          return;
        }
        if (!observer_registered_) { result->Error("probe_unavailable"); return; }
        const uint64_t expected = generation_;
        auto reply = std::shared_ptr<flutter::MethodResult<EncodableValue>>(std::move(result));
        auto storage = std::make_shared<SecureCommunicationStorageStatus>();
        if (!worker_->Submit(
            [storage] { *storage = ProbeSecureCommunicationStorage(); },
            [this, storage, reply, expected] {
              if (expected != generation_) {
                RevokeSecureCommunicationRuntime();
                reply->Error("probe_unavailable");
                return;
              }
              const bool pairing_available = pairing_available_();
              if (!pairing_available) RevokeSecureCommunicationRuntime();
              reply->Success(Snapshot(platform_window_, *storage, pairing_available));
            })) {
          reply->Error("probe_in_progress");
        }
      });
}

SecureCommunicationPlatformSecurityChannel::
    ~SecureCommunicationPlatformSecurityChannel() {
  SecureDisplayGuard::UnregisterBoundaryObserver(this);
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
  worker_.reset();
  RevokeSecureCommunicationRuntime();
}

void SecureCommunicationPlatformSecurityChannel::Boundary(void* context, SecurityBoundaryKind) noexcept {
  auto* self = static_cast<SecureCommunicationPlatformSecurityChannel*>(context);
  ++self->generation_;
  RevokeSecureCommunicationRuntime();
}

void SecureCommunicationPlatformSecurityChannel::DrainPlatformTasks() {
  worker_->Drain();
}
