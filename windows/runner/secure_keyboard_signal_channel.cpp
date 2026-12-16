#include "secure_keyboard_signal_channel.h"

#include <windows.h>

#include <bcrypt.h>
#include <audiopolicy.h>
#include <flutter/standard_method_codec.h>
#include <mmdeviceapi.h>
#include <propvarutil.h>
#include <wrl/client.h>

#include <array>
#include <cstdint>
#include <cwchar>
#include <limits>
#include <optional>
#include <string>
#include <vector>

namespace {

constexpr char kChannelName[] = "cipher_vault/secure_keyboard_signal";
constexpr char kRouteMethod[] = "getPrivateAudioRoute";
constexpr char kProtocolKey[] = "protocolVersion";
constexpr char kRequirePlaybackSessionKey[] = "requirePlaybackSession";
constexpr char kRouteKindKey[] = "routeKind";
constexpr char kFingerprintKey[] = "endpointFingerprint";
constexpr char kRecognizedPrivateKind[] = "recognizedPrivate";
constexpr char kUnverifiedKind[] = "unverified";
constexpr char kUnavailableKind[] = "unavailable";
constexpr int32_t kProtocolVersion = 1;
constexpr size_t kSha256Length = 32;
constexpr uint8_t kFingerprintDomain[] =
    "cipher-vault/secure-keyboard/audio-endpoint/v1";
constexpr PROPERTYKEY kAudioEndpointFormFactor = {
    {0x1da5d803,
     0xd492,
     0x4edd,
     {0x8c, 0x23, 0xe0, 0xc0, 0xff, 0xee, 0x7f, 0x0e}},
    0};

struct AudioRouteEvidence {
  std::string kind = kUnavailableKind;
  std::optional<std::string> endpoint_fingerprint;
};

struct ScopedHashHandles {
  BCRYPT_ALG_HANDLE algorithm = nullptr;
  BCRYPT_HASH_HANDLE hash = nullptr;

  ~ScopedHashHandles() {
    if (hash != nullptr) {
      BCryptDestroyHash(hash);
    }
    if (algorithm != nullptr) {
      BCryptCloseAlgorithmProvider(algorithm, 0);
    }
  }

  ScopedHashHandles() = default;
  ScopedHashHandles(const ScopedHashHandles&) = delete;
  ScopedHashHandles& operator=(const ScopedHashHandles&) = delete;
};

struct ScopedEndpointId {
  LPWSTR value = nullptr;

  ~ScopedEndpointId() {
    if (value != nullptr) {
      const size_t character_count = std::wcslen(value);
      if (character_count <
          std::numeric_limits<size_t>::max() / sizeof(wchar_t)) {
        ::SecureZeroMemory(value, (character_count + 1) * sizeof(wchar_t));
      }
      ::CoTaskMemFree(value);
    }
  }

  LPWSTR* Receive() { return &value; }

  ScopedEndpointId() = default;
  ScopedEndpointId(const ScopedEndpointId&) = delete;
  ScopedEndpointId& operator=(const ScopedEndpointId&) = delete;
};

std::optional<bool> DecodeRouteRequest(
    const flutter::EncodableValue* arguments) {
  const auto* map = std::get_if<flutter::EncodableMap>(arguments);
  if (map == nullptr || map->size() != 2) {
    return std::nullopt;
  }
  const auto protocol = map->find(flutter::EncodableValue(kProtocolKey));
  const auto required =
      map->find(flutter::EncodableValue(kRequirePlaybackSessionKey));
  if (protocol == map->end() || required == map->end()) {
    return std::nullopt;
  }
  bool protocol_matches = false;
  if (const auto* int32_value =
          std::get_if<int32_t>(&protocol->second)) {
    protocol_matches = *int32_value == kProtocolVersion;
  } else if (const auto* int64_value =
                 std::get_if<int64_t>(&protocol->second)) {
    protocol_matches = *int64_value == kProtocolVersion;
  }
  const auto* require_playback = std::get_if<bool>(&required->second);
  if (!protocol_matches || require_playback == nullptr) {
    return std::nullopt;
  }
  return *require_playback;
}

bool IsPrivateFormFactor(uint32_t form_factor) {
  return form_factor == static_cast<uint32_t>(Headphones) ||
         form_factor == static_cast<uint32_t>(Headset);
}

std::optional<std::string> HashEndpointId(const wchar_t* endpoint_id) {
  if (endpoint_id == nullptr) {
    return std::nullopt;
  }
  const size_t character_count = std::wcslen(endpoint_id);
  if (character_count == 0 ||
      character_count >
          std::numeric_limits<ULONG>::max() / sizeof(wchar_t)) {
    return std::nullopt;
  }

  ScopedHashHandles handles;
  std::optional<std::string> encoded;
  DWORD object_length = 0;
  DWORD result_length = 0;
  if (BCryptOpenAlgorithmProvider(&handles.algorithm, BCRYPT_SHA256_ALGORITHM,
                                  nullptr, 0) < 0 ||
      BCryptGetProperty(handles.algorithm, BCRYPT_OBJECT_LENGTH,
                        reinterpret_cast<PUCHAR>(&object_length),
                        sizeof(object_length), &result_length, 0) < 0 ||
      object_length == 0) {
    return std::nullopt;
  }

  std::vector<UCHAR> hash_object(object_length);
  std::array<UCHAR, kSha256Length> digest{};
  const ULONG endpoint_bytes =
      static_cast<ULONG>(character_count * sizeof(wchar_t));
  bool succeeded =
      BCryptCreateHash(handles.algorithm, &handles.hash, hash_object.data(),
                       object_length, nullptr, 0, 0) >= 0 &&
      BCryptHashData(handles.hash, const_cast<PUCHAR>(kFingerprintDomain),
                     static_cast<ULONG>(sizeof(kFingerprintDomain)), 0) >= 0 &&
      BCryptHashData(handles.hash,
                     reinterpret_cast<PUCHAR>(
                         const_cast<wchar_t*>(endpoint_id)),
                     endpoint_bytes, 0) >= 0 &&
      BCryptFinishHash(handles.hash, digest.data(),
                       static_cast<ULONG>(digest.size()), 0) >= 0;
  if (handles.hash != nullptr) {
    succeeded = BCryptDestroyHash(handles.hash) >= 0 && succeeded;
    handles.hash = nullptr;
  }
  if (succeeded) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string fingerprint(digest.size() * 2, '0');
    for (size_t index = 0; index < digest.size(); ++index) {
      fingerprint[index * 2] = kHex[digest[index] >> 4];
      fingerprint[index * 2 + 1] = kHex[digest[index] & 0x0f];
    }
    encoded = std::move(fingerprint);
  }
  ::SecureZeroMemory(hash_object.data(), hash_object.size());
  ::SecureZeroMemory(digest.data(), digest.size());
  return encoded;
}

AudioRouteEvidence InspectEndpoint(IMMDevice* endpoint) {
  DWORD device_state = 0;
  if (endpoint == nullptr || FAILED(endpoint->GetState(&device_state)) ||
      (device_state & DEVICE_STATE_ACTIVE) == 0) {
    return {};
  }

  ScopedEndpointId endpoint_id;
  if (FAILED(endpoint->GetId(endpoint_id.Receive()))) {
    return {};
  }
  const auto fingerprint = HashEndpointId(endpoint_id.value);
  if (!fingerprint.has_value()) {
    return {};
  }

  AudioRouteEvidence evidence{kUnverifiedKind, fingerprint};
  Microsoft::WRL::ComPtr<IPropertyStore> properties;
  if (FAILED(endpoint->OpenPropertyStore(STGM_READ,
                                         properties.GetAddressOf()))) {
    return evidence;
  }
  PROPVARIANT value;
  ::PropVariantInit(&value);
  const HRESULT status =
      properties->GetValue(kAudioEndpointFormFactor, &value);
  if (SUCCEEDED(status) && value.vt == VT_UI4 &&
      IsPrivateFormFactor(value.ulVal)) {
    evidence.kind = kRecognizedPrivateKind;
  }
  ::PropVariantClear(&value);
  return evidence;
}

bool EndpointHasActiveProcessSession(IMMDevice* endpoint, DWORD process_id) {
  Microsoft::WRL::ComPtr<IAudioSessionManager2> manager;
  if (FAILED(endpoint->Activate(
          __uuidof(IAudioSessionManager2), CLSCTX_ALL, nullptr,
          reinterpret_cast<void**>(manager.GetAddressOf())))) {
    return false;
  }
  Microsoft::WRL::ComPtr<IAudioSessionEnumerator> sessions;
  if (FAILED(manager->GetSessionEnumerator(sessions.GetAddressOf()))) {
    return false;
  }
  int session_count = 0;
  if (FAILED(sessions->GetCount(&session_count)) || session_count < 0) {
    return false;
  }
  for (int index = 0; index < session_count; ++index) {
    Microsoft::WRL::ComPtr<IAudioSessionControl> control;
    if (FAILED(sessions->GetSession(index, control.GetAddressOf()))) {
      continue;
    }
    Microsoft::WRL::ComPtr<IAudioSessionControl2> process_control;
    if (FAILED(control.As(&process_control))) {
      continue;
    }
    DWORD session_process_id = 0;
    AudioSessionState state = AudioSessionStateExpired;
    if (SUCCEEDED(process_control->GetProcessId(&session_process_id)) &&
        session_process_id == process_id &&
        SUCCEEDED(control->GetState(&state)) &&
        state == AudioSessionStateActive) {
      return true;
    }
  }
  return false;
}

bool FindProcessPlaybackEndpoint(IMMDeviceEnumerator* enumerator,
                                 IMMDevice** output_endpoint) {
  if (enumerator == nullptr || output_endpoint == nullptr) {
    return false;
  }
  *output_endpoint = nullptr;
  Microsoft::WRL::ComPtr<IMMDeviceCollection> endpoints;
  if (FAILED(enumerator->EnumAudioEndpoints(
          eRender, DEVICE_STATE_ACTIVE, endpoints.GetAddressOf()))) {
    return false;
  }
  UINT endpoint_count = 0;
  if (FAILED(endpoints->GetCount(&endpoint_count))) {
    return false;
  }
  Microsoft::WRL::ComPtr<IMMDevice> matched;
  const DWORD process_id = ::GetCurrentProcessId();
  for (UINT index = 0; index < endpoint_count; ++index) {
    Microsoft::WRL::ComPtr<IMMDevice> endpoint;
    if (FAILED(endpoints->Item(index, endpoint.GetAddressOf())) ||
        !EndpointHasActiveProcessSession(endpoint.Get(), process_id)) {
      continue;
    }
    if (matched != nullptr) {
      return false;
    }
    matched = endpoint;
  }
  if (matched == nullptr) {
    return false;
  }
  *output_endpoint = matched.Detach();
  return true;
}

AudioRouteEvidence InspectAudioRoute(bool require_playback_session) {
  Microsoft::WRL::ComPtr<IMMDeviceEnumerator> enumerator;
  if (FAILED(::CoCreateInstance(
          __uuidof(MMDeviceEnumerator), nullptr, CLSCTX_INPROC_SERVER,
          IID_PPV_ARGS(enumerator.GetAddressOf())))) {
    return {};
  }
  Microsoft::WRL::ComPtr<IMMDevice> endpoint;
  if (require_playback_session) {
    if (!FindProcessPlaybackEndpoint(enumerator.Get(),
                                     endpoint.GetAddressOf())) {
      return {};
    }
  } else if (FAILED(enumerator->GetDefaultAudioEndpoint(
                 eRender, eMultimedia, endpoint.GetAddressOf()))) {
    return {};
  }
  return InspectEndpoint(endpoint.Get());
}

flutter::EncodableValue RouteResponse(bool require_playback_session) {
  AudioRouteEvidence evidence;
  try {
    evidence = InspectAudioRoute(require_playback_session);
  } catch (...) {
    evidence = {};
  }
  flutter::EncodableMap response;
  response[flutter::EncodableValue(kProtocolKey)] =
      flutter::EncodableValue(kProtocolVersion);
  response[flutter::EncodableValue(kRouteKindKey)] =
      flutter::EncodableValue(evidence.kind);
  response[flutter::EncodableValue(kFingerprintKey)] =
      evidence.endpoint_fingerprint.has_value()
          ? flutter::EncodableValue(*evidence.endpoint_fingerprint)
          : flutter::EncodableValue();
  return flutter::EncodableValue(std::move(response));
}

}  // namespace

SecureKeyboardSignalChannel::SecureKeyboardSignalChannel(
    flutter::BinaryMessenger* messenger)
    : channel_(
          std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
              messenger, kChannelName,
              &flutter::StandardMethodCodec::GetInstance())) {
  channel_->SetMethodCallHandler(
      [](const flutter::MethodCall<flutter::EncodableValue>& call,
         std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
             result) {
        if (call.method_name() != kRouteMethod) {
          result->NotImplemented();
          return;
        }
        const auto require_playback = DecodeRouteRequest(call.arguments());
        if (!require_playback.has_value()) {
          result->Error("protocol_rejected", "Invalid route request.");
          return;
        }
        result->Success(RouteResponse(*require_playback));
      });
}

SecureKeyboardSignalChannel::~SecureKeyboardSignalChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
}
