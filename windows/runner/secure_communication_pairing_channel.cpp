#include "secure_communication_pairing_channel.h"

#include <flutter/standard_method_codec.h>
#include <utility>
#include "secure_communication_pairing_native.h"
#include "secure_communication_storage_probe.h"

namespace {
using flutter::EncodableMap;
using flutter::EncodableValue;
using Result = flutter::MethodResult<EncodableValue>;

int64_t ExactInteger(const EncodableMap& map, const char* key) {
  const auto found = map.find(EncodableValue(key));
  if (found == map.end()) return 0;
  if (const auto* value = std::get_if<int64_t>(&found->second)) return *value;
  if (const auto* value = std::get_if<int32_t>(&found->second)) return *value;
  return 0;
}

void Reply(const std::shared_ptr<Result>& result, const char* status, uint64_t handle = 0) {
  result->Success(EncodableValue(EncodableMap{
      {EncodableValue("protocolVersion"), EncodableValue(1)},
      {EncodableValue("status"), EncodableValue(status)},
      {EncodableValue("confirmationHandle"), EncodableValue(static_cast<int64_t>(handle))}}));
}

struct Challenge {
  uint64_t handle = 0;
  std::array<uint8_t, 16> code{};
  ~Challenge() {
    SecureCommunicationPairingNative::Instance().Destroy(handle);
    ::SecureZeroMemory(code.data(), code.size());
  }
};
}  // namespace

SecureCommunicationPairingChannel::SecureCommunicationPairingChannel(
    flutter::BinaryMessenger* messenger, HWND owner)
    : owner_(owner), worker_(std::make_unique<SecureCommunicationWorker>(owner, kPlatformDispatchMessage)),
      channel_(std::make_unique<flutter::MethodChannel<EncodableValue>>(
          messenger, "app.vocabulary.cipher_vault_toolbox/secure_communication_pairing",
          &flutter::StandardMethodCodec::GetInstance())) {
  registered_ = SecureCommunicationPairingNative::Instance().Load() &&
      SecureDisplayGuard::RegisterBoundaryObserver(this, Boundary);
  channel_->SetMethodCallHandler([this](const auto& call, auto result) { Handle(call, std::move(result)); });
}

SecureCommunicationPairingChannel::~SecureCommunicationPairingChannel() {
  closed_ = true;
  channel_->SetMethodCallHandler(nullptr);
  Boundary(this, SecurityBoundaryKind::kHard);
  SecureDisplayGuard::UnregisterBoundaryObserver(this);
  worker_.reset();
  dialog_.reset();
}

void SecureCommunicationPairingChannel::DrainPlatformTasks() { worker_->Drain(); }

bool SecureCommunicationPairingChannel::Available() const noexcept {
  return !closed_ && registered_ && SecureCommunicationPairingEnvironment(owner_);
}

void SecureCommunicationPairingChannel::Boundary(void* context, SecurityBoundaryKind) noexcept {
  RevokeSecureCommunicationRuntime();
  auto* self = static_cast<SecureCommunicationPairingChannel*>(context);
  self->Cancel();
  for (const auto handle : self->issued_) SecureCommunicationPairingNative::Instance().Destroy(handle);
  self->issued_.clear();
}

void SecureCommunicationPairingChannel::Cancel() {
  ++generation_;
  if (dialog_) dialog_->Cancel();
}

void SecureCommunicationPairingChannel::Handle(
    const flutter::MethodCall<EncodableValue>& call, std::unique_ptr<Result> result) {
  if (call.method_name() == "cancel") { Cancel(); result->Success(); return; }
  if (call.method_name() != "confirm") { result->NotImplemented(); return; }
  const auto* args = call.arguments() == nullptr ? nullptr : std::get_if<EncodableMap>(call.arguments());
  if (args == nullptr || args->size() != 3 || ExactInteger(*args, "protocolVersion") != 1 ||
      ExactInteger(*args, "localInvitation") <= 0 || ExactInteger(*args, "peerInvitation") <= 0) {
    result->Error("protocol_rejected");
    return;
  }
  auto reply = std::shared_ptr<Result>(std::move(result));
  if (!Available() || (dialog_ && !dialog_->finished())) { Reply(reply, "unavailable"); return; }
  dialog_.reset();
  Confirm(static_cast<uint64_t>(ExactInteger(*args, "localInvitation")),
          static_cast<uint64_t>(ExactInteger(*args, "peerInvitation")), reply);
}

void SecureCommunicationPairingChannel::Confirm(
    uint64_t local, uint64_t peer, std::shared_ptr<Result> result) {
  const auto expected = ++generation_;
  auto challenge = std::make_shared<Challenge>();
  if (!worker_->Submit(
      [challenge, local, peer] { SecureCommunicationPairingNative::Instance().Begin(
          local, peer, &challenge->handle, &challenge->code); },
      [this, expected, challenge, result] {
        if (expected != generation_ || challenge->handle == 0 || !Available()) {
          Reply(result, "unavailable");
          return;
        }
        dialog_ = std::make_unique<SecureCommunicationPairingWindow>(
            owner_, challenge->handle, challenge->code,
            [this, expected, result](const char* status, uint64_t handle) {
              // A boundary or cancellation may race the native confirmation
              // callback. Do not publish a handle from an obsolete ceremony;
              // destroy it immediately instead of retaining a stale capability.
              if (closed_ || expected != generation_) {
                if (handle != 0) {
                  SecureCommunicationPairingNative::Instance().Destroy(handle);
                }
                if (!closed_) Reply(result, "unavailable");
                return;
              }
              if (handle != 0) {
                if (issued_.size() == 8) {
                  SecureCommunicationPairingNative::Instance().Destroy(issued_.front());
                  issued_.pop_front();
                }
                issued_.push_back(handle);
              }
              Reply(result, status, handle);
            });
        challenge->handle = 0;
        dialog_->Show();
      })) Reply(result, "unavailable");
}
