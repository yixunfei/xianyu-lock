#include "secure_clipboard_channel.h"

#include <flutter/method_call.h>
#include <flutter/method_result.h>
#include <flutter/standard_method_codec.h>

#include <cstdint>
#include <initializer_list>
#include <optional>
#include <set>
#include <string>
#include <utility>

namespace {

constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/secure_clipboard";
constexpr int32_t kProtocolVersion = 1;
constexpr int32_t kMaximumTtlSeconds = 600;
constexpr size_t kMaximumUtf8Bytes = 10 * 1024 * 1024;
constexpr size_t kMinimumRequestIdLength = 16;
constexpr size_t kMaximumRequestIdLength = 128;

using EncodableMap = flutter::EncodableMap;
using EncodableValue = flutter::EncodableValue;

struct ClipboardCopyRequest {
  std::wstring text;
  int32_t ttl_seconds = 0;
};

const EncodableValue* MapValue(const EncodableMap& map, const char* key) {
  const auto iterator = map.find(EncodableValue(key));
  return iterator == map.end() ? nullptr : &iterator->second;
}

const EncodableMap* ExactArguments(
    const EncodableValue* arguments,
    std::initializer_list<const char*> expected_keys) {
  if (arguments == nullptr) {
    return nullptr;
  }
  const auto* map = std::get_if<EncodableMap>(arguments);
  if (map == nullptr || map->size() != expected_keys.size()) {
    return nullptr;
  }
  std::set<std::string> expected;
  for (const char* key : expected_keys) {
    expected.emplace(key);
  }
  for (const auto& entry : *map) {
    const auto* key = std::get_if<std::string>(&entry.first);
    if (key == nullptr || expected.erase(*key) != 1) {
      return nullptr;
    }
  }
  return expected.empty() ? map : nullptr;
}

std::optional<int64_t> ExactInteger(const EncodableValue* value) {
  return value == nullptr ? std::nullopt : value->TryGetLongValue();
}

const std::string* ExactString(const EncodableValue* value) {
  return value == nullptr ? nullptr : std::get_if<std::string>(value);
}

bool IsValidIdentifier(const std::string& value) {
  if (value.size() < kMinimumRequestIdLength ||
      value.size() > kMaximumRequestIdLength) {
    return false;
  }
  for (const unsigned char character : value) {
    const bool alpha_numeric =
        (character >= '0' && character <= '9') ||
        (character >= 'A' && character <= 'Z') ||
        (character >= 'a' && character <= 'z');
    if (!alpha_numeric && character != '-' && character != '_') {
      return false;
    }
  }
  return true;
}

std::optional<std::wstring> Utf8ToWide(const std::string& value) {
  if (value.empty() || value.size() > kMaximumUtf8Bytes ||
      value.find('\0') != std::string::npos) {
    return std::nullopt;
  }
  const int required = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
      static_cast<int>(value.size()), nullptr, 0);
  if (required <= 0) {
    return std::nullopt;
  }
  std::wstring converted(static_cast<size_t>(required), L'\0');
  if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, value.data(),
                            static_cast<int>(value.size()), converted.data(),
                            required) != required) {
    return std::nullopt;
  }
  return converted;
}

bool HasProtocol(const EncodableMap& arguments) {
  const std::optional<int64_t> version =
      ExactInteger(MapValue(arguments, "protocolVersion"));
  return version.has_value() && *version == kProtocolVersion;
}

std::optional<ClipboardCopyRequest> ParseCopyRequest(
    const EncodableValue* value) {
  const EncodableMap* arguments = ExactArguments(
      value, {"protocolVersion", "requestId", "text", "ttlSeconds"});
  if (arguments == nullptr || !HasProtocol(*arguments)) {
    return std::nullopt;
  }
  const std::string* request_id =
      ExactString(MapValue(*arguments, "requestId"));
  const std::string* text = ExactString(MapValue(*arguments, "text"));
  const std::optional<int64_t> ttl =
      ExactInteger(MapValue(*arguments, "ttlSeconds"));
  if (request_id == nullptr || !IsValidIdentifier(*request_id) ||
      text == nullptr || !ttl.has_value() || *ttl <= 0 ||
      *ttl > kMaximumTtlSeconds) {
    return std::nullopt;
  }
  std::optional<std::wstring> converted = Utf8ToWide(*text);
  if (!converted.has_value()) {
    return std::nullopt;
  }
  return ClipboardCopyRequest{std::move(*converted),
                              static_cast<int32_t>(*ttl)};
}

std::optional<std::string> ParseClearRequest(const EncodableValue* value) {
  const EncodableMap* arguments = ExactArguments(
      value, {"protocolVersion", "requestId", "ownershipId"});
  if (arguments == nullptr || !HasProtocol(*arguments)) {
    return std::nullopt;
  }
  const std::string* request_id =
      ExactString(MapValue(*arguments, "requestId"));
  const std::string* ownership_id =
      ExactString(MapValue(*arguments, "ownershipId"));
  if (request_id == nullptr || !IsValidIdentifier(*request_id) ||
      ownership_id == nullptr || !IsValidIdentifier(*ownership_id)) {
    return std::nullopt;
  }
  return *ownership_id;
}

EncodableMap Capabilities(bool request_valid,
                          const SecureClipboardLease& lease) {
  return {{EncodableValue("protocolVersion"),
           EncodableValue(kProtocolVersion)},
          {EncodableValue("sensitiveWriteAvailable"),
           EncodableValue(request_valid &&
                          lease.sensitive_write_available())},
          {EncodableValue("ordinaryOwnedWriteAvailable"),
           EncodableValue(request_valid &&
                          lease.ordinary_owned_write_available())},
          {EncodableValue("maximumTtlSeconds"),
           EncodableValue(kMaximumTtlSeconds)},
          {EncodableValue("maximumUtf8Bytes"),
           EncodableValue(static_cast<int32_t>(kMaximumUtf8Bytes))}};
}

EncodableMap WriteResponse(const SecureClipboardWriteOutcome& outcome,
                           bool sensitive) {
  const char* status = "knownNotWritten";
  if (outcome.status == SecureClipboardWriteStatus::kWritten) {
    status = sensitive ? "writtenWithPlatformHints" : "writtenOrdinary";
  } else if (outcome.status == SecureClipboardWriteStatus::kIndeterminate) {
    status = "indeterminate";
  }
  const EncodableValue ownership = outcome.ownership_id.empty()
                                        ? EncodableValue()
                                        : EncodableValue(outcome.ownership_id);
  return {{EncodableValue("protocolVersion"),
           EncodableValue(kProtocolVersion)},
          {EncodableValue("status"), EncodableValue(status)},
          {EncodableValue("ownershipId"), ownership},
          {EncodableValue("cleanupScheduled"),
           EncodableValue(outcome.cleanup_scheduled)}};
}

EncodableMap ClearResponse(SecureClipboardClearStatus status,
                           const std::optional<std::string>& ownership_id) {
  const char* encoded_status = "indeterminate";
  if (status == SecureClipboardClearStatus::kCleared) {
    encoded_status = "cleared";
  } else if (status == SecureClipboardClearStatus::kOwnershipMismatch) {
    encoded_status = "ownershipMismatch";
  }
  return {{EncodableValue("protocolVersion"),
           EncodableValue(kProtocolVersion)},
          {EncodableValue("status"), EncodableValue(encoded_status)},
          {EncodableValue("ownershipId"),
           ownership_id.has_value() ? EncodableValue(*ownership_id)
                                    : EncodableValue()}};
}

}  // namespace

SecureClipboardChannel::SecureClipboardChannel(
    flutter::BinaryMessenger* messenger, SecureClipboardLease& lease)
    : lease_(lease),
      channel_(
          std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
              messenger, kChannelName,
              &flutter::StandardMethodCodec::GetInstance())) {
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<EncodableValue>> result) {
        if (call.method_name() == "getCapabilities") {
          const EncodableMap* arguments =
              ExactArguments(call.arguments(), {"protocolVersion"});
          result->Success(EncodableValue(Capabilities(
              arguments != nullptr && HasProtocol(*arguments), lease_)));
          return;
        }
        if (call.method_name() == "copySensitive" ||
            call.method_name() == "copyOrdinaryOwned") {
          const bool sensitive = call.method_name() == "copySensitive";
          std::optional<ClipboardCopyRequest> request =
              ParseCopyRequest(call.arguments());
          SecureClipboardWriteOutcome outcome;
          if (request.has_value()) {
            outcome = lease_.Write(request->text.data(), request->text.size(),
                                   request->ttl_seconds, sensitive);
            ::SecureZeroMemory(request->text.data(),
                               request->text.size() * sizeof(wchar_t));
          }
          result->Success(EncodableValue(WriteResponse(outcome, sensitive)));
          return;
        }
        if (call.method_name() == "clearOwned") {
          const std::optional<std::string> ownership_id =
              ParseClearRequest(call.arguments());
          const SecureClipboardClearStatus status =
              ownership_id.has_value()
                  ? lease_.ClearOwned(*ownership_id)
                  : SecureClipboardClearStatus::kOwnershipMismatch;
          result->Success(
              EncodableValue(ClearResponse(status, ownership_id)));
          return;
        }
        result->NotImplemented();
      });
}

SecureClipboardChannel::~SecureClipboardChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
}
