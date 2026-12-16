#include "password_derivation_biometric_channel.h"
#include "secure_secret_native_core.h"
#include <flutter/standard_method_codec.h>

namespace {
using flutter::EncodableMap;
using flutter::EncodableValue;
const EncodableValue* Find(const EncodableMap& map, const char* key) {
  auto found = map.find(EncodableValue(key)); return found == map.end() ? nullptr : &found->second;
}
std::string Text(const EncodableMap& map, const char* key) {
  const auto* value = Find(map, key); const auto* text = value ? std::get_if<std::string>(value) : nullptr;
  return text ? *text : "";
}
int64_t Integer(const EncodableMap& map, const char* key) {
  const auto* value = Find(map, key); if (!value) return 0;
  if (const auto* large = std::get_if<int64_t>(value)) return *large;
  if (const auto* value32 = std::get_if<int32_t>(value)) return *value32;
  return 0;
}
EncodableValue Response(const std::string& id, const char* status) {
  return EncodableValue(EncodableMap{{EncodableValue("protocolVersion"), EncodableValue(1)},
    {EncodableValue("requestId"), EncodableValue(id)}, {EncodableValue("status"), EncodableValue(status)}});
}
bool ValidSalt(const std::string& salt) {
  if (salt.size() != 43) return false;
  for (unsigned char c : salt) {
    if (!(c >= 'A' && c <= 'Z') && !(c >= 'a' && c <= 'z') && !(c >= '0' && c <= '9') && c != '_' && c != '-') return false;
  }
  return true;
}
}

PasswordDerivationBiometricChannel::PasswordDerivationBiometricChannel(flutter::BinaryMessenger* messenger, HWND window)
    : worker_(std::make_unique<SecureCommunicationWorker>(window, kDispatchMessage)),
      channel_(std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(messenger,
          "app.vocabulary.cipher_vault_toolbox/password_derivation_biometric", &flutter::StandardMethodCodec::GetInstance())) {
  registered_ = SecureDisplayGuard::RegisterBoundaryObserver(this, Boundary);
  channel_->SetMethodCallHandler([this](const auto& call, auto result) { Handle(call, std::move(result)); });
}

PasswordDerivationBiometricChannel::~PasswordDerivationBiometricChannel() {
  SecureDisplayGuard::UnregisterBoundaryObserver(this);
  channel_->SetMethodCallHandler(nullptr);
  if (active_) active_->Cancel();
  worker_.reset();
}

void PasswordDerivationBiometricChannel::Handle(const flutter::MethodCall<EncodableValue>& call,
    std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
  const auto* args = call.arguments() ? std::get_if<EncodableMap>(call.arguments()) : nullptr;
  if (!args || Integer(*args, "protocolVersion") != 1) { result->Success(Response("", "invalid")); return; }
  const auto id = Text(*args, "requestId");
  if (id.empty() || id.size() > 80) { result->Success(Response(id, "invalid")); return; }
  const auto method = call.method_name();
  if (method == "cancel") { if (active_) active_->Cancel(); result->Success(Response(id, "completed")); return; }
  const bool binding = method == "enroll" || method == "restore";
  if (method != "capabilities" && !binding && method != "unlock") { result->NotImplemented(); return; }
  if (!registered_ || active_ || !CoreApi().Load()) { result->Success(Response(id, "unavailable")); return; }
  auto operation = std::make_shared<PasswordDerivationHelloOperation>();
  operation->method = method; operation->request_id = id; operation->salt = Text(*args, "profileSalt");
  const auto factor = Integer(*args, "handle");
  if (method != "capabilities" && (!ValidSalt(operation->salt) || (binding && factor <= 0))) {
    result->Success(Response(id, "invalid")); return;
  }
  operation->factor = static_cast<uint64_t>(factor);
  auto reply = std::shared_ptr<flutter::MethodResult<EncodableValue>>(std::move(result));
  active_ = operation;
  if (!worker_->Submit([operation] { operation->Execute(); }, [this, operation, reply] {
    active_.reset();
    if (operation->cancelled.load()) { reply->Success(Response(operation->request_id, "cancelled")); return; }
    auto response = std::get<EncodableMap>(Response(operation->request_id, operation->status.c_str()));
    if (operation->method == "capabilities") {
      response[EncodableValue("available")] = EncodableValue(operation->supported);
      response[EncodableValue("cryptographicBinding")] = EncodableValue(operation->supported);
    } else {
      response[EncodableValue("profileSalt")] = EncodableValue(operation->salt);
      if (operation->output_handle != 0) {
        response[EncodableValue("handle")] = EncodableValue(static_cast<int64_t>(operation->output_handle));
        operation->output_handle = 0;
      }
    }
    reply->Success(EncodableValue(response));
  })) { active_.reset(); reply->Success(Response(id, "unavailable")); }
}

void PasswordDerivationBiometricChannel::Boundary(void* context, SecurityBoundaryKind kind) noexcept {
  auto* self = static_cast<PasswordDerivationBiometricChannel*>(context);
  if (kind == SecurityBoundaryKind::kHard && self->active_) self->active_->Cancel();
}
void PasswordDerivationBiometricChannel::Drain() { worker_->Drain(); }
