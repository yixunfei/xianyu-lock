#include <windows.h>
#include <flutter/standard_method_codec.h>
#include <flutter/method_result_functions.h>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <vector>

#include "secure_communication_pairing_channel.h"
#include "secure_communication_pairing_native.h"
#include "secure_communication_pairing_window.h"
#include "secure_communication_platform_security_channel.h"
#include "secure_communication_storage_probe.h"
#include "rollback_anchor_store.h"
#include "win32_window.h"
#include "windows_code_integrity.h"
#include "reveal_tests.h"
#include "endpoint_abi.h"

namespace {
using flutter::EncodableValue;
using flutter::EncodableMap;
constexpr char kPlatform[] = "app.vocabulary.cipher_vault_toolbox/secure_communication_platform_security";
constexpr char kPairing[] = "app.vocabulary.cipher_vault_toolbox/secure_communication_pairing";

void Require(bool ok, const char* description) {
  if (!ok) throw std::runtime_error(description);
}

bool PumpUntil(const std::function<bool()>& done, DWORD timeout_ms = 5000) {
  const ULONGLONG deadline = ::GetTickCount64() + timeout_ms;
  do {
    MSG message{};
    while (::PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
      ::TranslateMessage(&message);
      ::DispatchMessageW(&message);
    }
    if (done()) return true;
    ::Sleep(10);
  } while (::GetTickCount64() < deadline);
  return false;
}

void RequireEnvironment(HWND window) {
  if (PumpUntil([&] { return SecureCommunicationPairingEnvironment(window); }, 15000)) return;
  BOOL reader = TRUE;
  ::SystemParametersInfoW(SPI_GETSCREENREADER, 0, &reader, 0);
  DWORD affinity = 0;
  ::GetWindowDisplayAffinity(window, &affinity);
  const HDESK desktop = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  std::array<wchar_t, 64> name{};
  DWORD needed = 0;
  const bool default_desktop = desktop && ::GetUserObjectInformationW(desktop, UOI_NAME,
      name.data(), sizeof(name), &needed) && ::lstrcmpW(name.data(), L"Default") == 0;
  if (desktop) ::CloseDesktop(desktop);
  std::cerr << "environment: visible=" << ::IsWindowVisible(window)
      << " foreground=" << (::GetForegroundWindow() == window)
      << " affinity=" << affinity << " reader=" << reader
      << " remote=" << ::GetSystemMetrics(SM_REMOTESESSION)
      << " defaultDesktop=" << default_desktop
      << " sessionMonitor=" << SecureDisplayGuard::HasSessionNotificationRegistration() << '\n';
  throw std::runtime_error("protected host not ready");
}

class Messenger final : public flutter::BinaryMessenger {
 public:
  void Send(const std::string&, const uint8_t*, size_t, flutter::BinaryReply reply) const override {
    if (reply) reply(nullptr, 0);
  }
  void SetMessageHandler(const std::string& name, flutter::BinaryMessageHandler handler) override {
    handlers[name] = std::move(handler);
  }
  void Invoke(const char* channel, const char* method, EncodableMap args,
              std::function<void(std::optional<EncodableValue>, std::string)> reply) {
    const auto& codec = flutter::StandardMethodCodec::GetInstance();
    const auto encoded = codec.EncodeMethodCall(flutter::MethodCall<EncodableValue>(
        method, std::make_unique<EncodableValue>(std::move(args))));
    handlers.at(channel)(encoded->data(), encoded->size(), [reply](const uint8_t* bytes, size_t length) {
      flutter::MethodResultFunctions<EncodableValue> result(
          [reply](const EncodableValue* value) { reply(value == nullptr ? EncodableValue() : *value, ""); },
          [reply](const auto& code, const auto&, const auto*) { reply(std::nullopt, code); },
          [reply] { reply(std::nullopt, "not_implemented"); });
      Require(flutter::StandardMethodCodec::GetInstance().DecodeAndProcessResponseEnvelope(bytes, length, &result),
              "invalid native response envelope");
    });
  }
  std::map<std::string, flutter::BinaryMessageHandler> handlers;
};

class HostWindow final : public Win32Window {
 public:
  std::function<void(UINT)> dispatch;
 protected:
  LRESULT MessageHandler(HWND window, UINT message, WPARAM wparam, LPARAM lparam) noexcept override {
    if (dispatch) dispatch(message);
    return Win32Window::MessageHandler(window, message, wparam, lparam);
  }
};

template <typename T>
T NativeValue(const char* symbol) {
  const HMODULE module = ::GetModuleHandleW(L"cipher_vault_crypto_core.dll");
  Require(module != nullptr, "product DLL not loaded");
  using Read = T (*)();
  const auto read = reinterpret_cast<Read>(::GetProcAddress(module, symbol));
  Require(read != nullptr, "product runtime symbol missing");
  return read();
}

uint64_t NativeMask() {
  return NativeValue<uint64_t>("cvt_secure_communication_capabilities");
}

struct IdentityCreate {
  uint32_t size = sizeof(IdentityCreate), version = 1;
  uint64_t reserved = 0;
  const uint8_t* path = nullptr;
  size_t path_length = 0;
  uint64_t from = 0, until = 0;
};
struct IdentityRecover {
  uint32_t size = sizeof(IdentityRecover), version = 1;
  uint64_t reserved = 0;
  const uint8_t* path = nullptr;
  size_t path_length = 0;
};
struct IdentityRequest {
  uint32_t size = sizeof(IdentityRequest), version = 1;
  uint64_t reserved = 0, handle = 0;
};
struct IdentityResult {
  uint32_t size = sizeof(IdentityResult), version = 1;
  uint64_t reserved = 0, handle = 0, generation = 0, serial = 0;
  std::array<uint8_t, 32> root{}, leaf{}, certificate{};
};

template <typename T> T Symbol(const char* name) {
  const auto module = ::GetModuleHandleW(L"cipher_vault_crypto_core.dll");
  const auto function = reinterpret_cast<T>(::GetProcAddress(module, name));
  Require(function != nullptr, "product symbol missing");
  return function;
}

IdentityResult OpenIdentity() {
  std::wstring database;
  const auto schema = NativeValue<uint64_t>("cvt_secure_communication_encrypted_store_probe_schema");
  Require(SecureCommunicationProbeDatabasePath(schema, &database), "native probe path unavailable");
  const auto path = (std::filesystem::path(database).parent_path() / L"runtime-identity").u8string();
  IdentityRecover request;
  request.path = reinterpret_cast<const uint8_t*>(path.data());
  request.path_length = path.size();
  IdentityResult result;
  const auto recover = Symbol<int32_t (*)(const IdentityRecover*, IdentityResult*)>(
      "cvt_secure_communication_durable_identity_recover");
  const auto code = recover(&request, &result);
  if (code == 14) {
    Require(ProbeSecureCommunicationStorage().encrypted_store, "storage refresh after missing identity failed");
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()).count() / 60;
    IdentityCreate create;
    create.path = request.path; create.path_length = request.path_length;
    create.from = static_cast<uint64_t>(now - 1); create.until = create.from + 525600;
    const auto status = Symbol<int32_t (*)(const IdentityCreate*, IdentityResult*)>(
        "cvt_secure_communication_durable_identity_create")(&create, &result);
    if (status != 0) throw std::runtime_error("product identity creation failed: " + std::to_string(status));
  } else if (code != 0) {
    throw std::runtime_error("product identity recovery failed: " + std::to_string(code));
  }
  Require(result.handle != 0, "identity has no live handle");
  return result;
}

void CloseIdentity(uint64_t handle) {
  IdentityRequest request;
  request.handle = handle;
  Require(Symbol<int32_t (*)(const IdentityRequest*)>(
      "cvt_secure_communication_durable_identity_close")(&request) == 0, "identity close failed");
}

void Storage() {
  const auto first = ProbeSecureCommunicationStorage();
  Require(first.device_key, "real DPAPI device key probe failed");
  Require(first.exact_checkpoint, "real exact checkpoint probe failed");
  Require(first.encrypted_store, "real SQLCipher commit/reopen probe failed");
  Require(NativeMask() == 41015, "runtime storage capability mask differs");
  Require(NativeValue<uint32_t>("cvt_secure_communication_rollback_scope") == 1,
          "local anchor overstated coordinated rollback protection");
  Require(NativeValue<int32_t>("cvt_secure_communication_invitation_cipher_probe") == 0,
          "invitation cipher or tamper rejection failed");
  Require(NativeMask() == 41015, "cipher diagnostic changed product capabilities");
  const auto second = ProbeSecureCommunicationStorage();
  Require(second.device_key && second.exact_checkpoint && second.encrypted_store, "repeat runtime probe failed");
  RevokeSecureCommunicationRuntime();
  Require(NativeMask() == 7, "revocation left storage capabilities open");
  Require(NativeValue<uint32_t>("cvt_secure_communication_rollback_scope") == 0,
          "revocation left rollback scope admitted");
  std::cout << "{\"storage\":true,\"exactCheckpoint\":true,\"invitationCipher\":true,"
               "\"rollbackScope\":1,\"revokedScope\":0,\"runtimeMask\":41015,\"revokedMask\":7}\n";
}

std::vector<char> ReadProbeFile(const std::filesystem::path& path) {
  std::ifstream input(path, std::ios::binary);
  Require(input.good(), "cannot read test probe database");
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

void WriteProbeFile(const std::filesystem::path& path, const std::vector<char>& bytes) {
  std::ofstream output(path, std::ios::binary | std::ios::trunc);
  output.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
  output.close();
  Require(output.good(), "cannot write test probe database");
}

// Use only a fresh harness executable namespace. Never modifies product data.
void StorageSchema() {
  const HMODULE module = LoadTrustedApplicationCore();
  Require(module != nullptr, "product DLL not loaded");
  const auto schema = NativeValue<uint64_t>("cvt_secure_communication_encrypted_store_probe_schema");
  std::wstring selected;
  Require(SecureCommunicationProbeDatabasePath(schema, &selected), "probe path unavailable");
  const std::filesystem::path current(selected);
  const auto legacy = current.parent_path() / L"cvt_communication_probe_v1.sqlite3";
  Require(!std::filesystem::exists(current) && !std::filesystem::exists(legacy),
          "schema test requires a fresh executable namespace");
  const std::vector<char> obsolete{'o', 'l', 'd', '-', 'p', 'r', 'o', 'b', 'e'};
  WriteProbeFile(legacy, obsolete);
  Require(ProbeSecureCommunicationStorage().encrypted_store,
          "obsolete disposable probe blocked current storage admission");
  Require(ReadProbeFile(legacy) == obsolete, "obsolete probe was modified");
  const auto stale = ReadProbeFile(current);
  Require(ProbeSecureCommunicationStorage().encrypted_store, "repeat probe failed");
  const auto latest = ReadProbeFile(current);
  Require(latest != stale, "probe did not advance its own checkpoint");
  WriteProbeFile(current, stale);
  Require(!ProbeSecureCommunicationStorage().encrypted_store && NativeMask() == 7,
          "current-format rollback admitted or failed to revoke");
  Require(ReadProbeFile(current) == stale, "rolled-back probe was reset");
  WriteProbeFile(current, latest);
  auto damaged = latest;
  Require(damaged.size() > 128, "test database unexpectedly short");
  damaged[128] ^= 1;
  WriteProbeFile(current, damaged);
  Require(!ProbeSecureCommunicationStorage().encrypted_store && NativeMask() == 7,
          "current-format corruption admitted or failed to revoke");
  Require(ReadProbeFile(current) == damaged, "corrupt probe was reset");
  WriteProbeFile(current, latest);
  Require(ProbeSecureCommunicationStorage().encrypted_store,
          "restored current database failed verification");
  Require(ReadProbeFile(legacy) == obsolete, "failure fallback modified obsolete probe");
  RevokeSecureCommunicationRuntime();
  ::FreeLibrary(module);
  std::cout << "{\"legacyProbeIsolated\":true,\"currentRollbackRejected\":true,"
               "\"currentCorruptionRejected\":true,\"failedProbeNotReset\":true}\n";
}

EncodableValue Invoke(Messenger& messenger, const char* channel, const char* method,
                       EncodableMap args, const char* expected_error = "") {
  struct ProbeBoundaryTrace {
    unsigned count = 0;
    unsigned last = 0;
    ProbeBoundaryTrace() {
      SecureDisplayGuard::RegisterBoundaryObserver(this, [](void* context, SecurityBoundaryKind kind) noexcept {
        auto* trace = static_cast<ProbeBoundaryTrace*>(context);
        ++trace->count; trace->last = static_cast<unsigned>(kind);
      });
    }
    ~ProbeBoundaryTrace() { SecureDisplayGuard::UnregisterBoundaryObserver(this); }
  } trace;
  bool done = false;
  std::optional<EncodableValue> output;
  std::string error;
  messenger.Invoke(channel, method, std::move(args), [&](auto value, auto code) {
    output = std::move(value); error = std::move(code); done = true;
  });
  Require(PumpUntil([&] { return done; }, 10000), "native channel timed out");
  if (error != expected_error) {
    std::cerr << "channel_diagnostic method=" << method << " boundary_count=" << trace.count
              << " last_boundary=" << trace.last << " runtime_mask=" << NativeMask() << '\n';
    throw std::runtime_error(std::string("native channel ") + method +
        " returned " + error + ", expected " + expected_error);
  }
  return output.value_or(EncodableValue());
}

bool Primitive(const EncodableValue& result, const char* name) {
  const auto& map = std::get<EncodableMap>(result);
  const auto& primitive = std::get<EncodableMap>(map.at(EncodableValue(name)));
  return std::get<std::string>(primitive.at(EncodableValue("state"))) == "supported";
}

void WindowRevocation(HWND owner, UINT event) {
  ::SetForegroundWindow(owner);
  Require(PumpUntil([&] { return SecureCommunicationPairingEnvironment(owner); }), "owner not admissible");
  bool done = false;
  uint64_t proof = 99;
  SecureCommunicationPairingWindow window(owner, 1, {0x12, 0x34},
      [&](const char*, uint64_t handle) { done = true; proof = handle; });
  window.Show();
  const HWND dialog = ::FindWindowW(L"CVT_NATIVE_PAIRING_V1", nullptr);
  Require(dialog != nullptr && !done, "actual native pairing window did not open");
  Require(PumpUntil([&] { return ::GetForegroundWindow() == dialog; }), "pairing window not focused");
  PumpUntil([] { return false; }, 250);
  Require(!done && ::IsWindowVisible(dialog), "pairing window failed frame admission");
  DWORD affinity = 0;
  Require(::GetWindowDisplayAffinity(dialog, &affinity) && affinity == 0x11,
          "pairing window lacks exact capture exclusion");
  std::array<wchar_t, 128> text{};
  Require(::SendMessageW(dialog, WM_GETTEXT, text.size(), reinterpret_cast<LPARAM>(text.data())) == 0,
          "pairing window exposes code through WM_GETTEXT");
  ::SendMessageW(dialog, event, 0, 0);
  Require(done && proof == 0 && window.finished(), "boundary failed to revoke native pairing");
  Require(!::IsWindow(dialog), "revoked pairing window remains alive");
}

void Ui(const std::function<void(HWND, uint64_t, std::function<void()>)>& endpoint_action = {},
    const std::wstring& title = L"Communication runtime verification") {
  HostWindow owner;
  Require(owner.Create(title, {60, 60}, {800, 700}), "host creation failed");
  // An initial hidden STARTUPINFO is allowed for the harness; its test window must be visible.
  ::ShowWindow(owner.GetHandle(), SW_SHOW);
  ::ShowWindow(owner.GetHandle(), SW_SHOW);
  ::SetForegroundWindow(owner.GetHandle());
  if (::GetForegroundWindow() != owner.GetHandle()) {
    ::AllowSetForegroundWindow(ASFW_ANY);
    ::SetForegroundWindow(owner.GetHandle());
  }
  RequireEnvironment(owner.GetHandle());
  PumpUntil([] { return false; }, 200);
  RequireEnvironment(owner.GetHandle());
  Messenger messenger;
  SecureCommunicationPairingChannel pairing(&messenger, owner.GetHandle());
  SecureCommunicationPlatformSecurityChannel platform(&messenger, owner.GetHandle(), [&] { return pairing.Available(); });
  owner.dispatch = [&](UINT message) {
    if (message == SecureCommunicationPairingChannel::kPlatformDispatchMessage) pairing.DrainPlatformTasks();
    if (message == SecureCommunicationPlatformSecurityChannel::kPlatformDispatchMessage) platform.DrainPlatformTasks();
  };
  Invoke(messenger, kPlatform, "probe", {{EncodableValue("protocolVersion"), EncodableValue(1)}}, "protocol_rejected");
  const auto snapshot = Invoke(messenger, kPlatform, "probe", {{EncodableValue("protocolVersion"), EncodableValue(2)}});
  Require(Primitive(snapshot, "encryptedRecordStore") && Primitive(snapshot, "exactRollbackCheckpoint"), "platform omits verified store");
  Require(Primitive(snapshot, "nativeSecretHandles"), "native secret lifecycle probe failed");
  Require(Primitive(snapshot, "nativePairingConfirmation"), "native pairing channel unavailable");
  Require(Primitive(snapshot, "protectedDisplay"), "monitored native display unavailable");
  const auto identity = OpenIdentity();
  const auto ready = Invoke(messenger, kPlatform, "probe", {{EncodableValue("protocolVersion"), EncodableValue(2)}});
  Require(Primitive(ready, "protectedDisplay"), "native surface refresh failed");
  Require(NativeMask() == 123007, "local core runtime did not become ready");
  Require(NativeValue<uint8_t>("cvt_secure_communication_mls_provider_available") == 1,
          "real provider predicate remains closed");
  if (endpoint_action) {
    endpoint_action(owner.GetHandle(), identity.handle, [&] {
      ::SetForegroundWindow(owner.GetHandle());
      RequireEnvironment(owner.GetHandle());
      const auto snapshot = Invoke(messenger, kPlatform, "probe", {{EncodableValue("protocolVersion"), EncodableValue(2)}});
      Require(Primitive(snapshot, "protectedDisplay") && NativeMask() == 123007, "endpoint runtime refresh failed");
    });
    CloseIdentity(identity.handle);
    owner.dispatch = nullptr;
    return;
  }
  const auto rejected = Invoke(messenger, kPairing, "confirm", {
      {EncodableValue("protocolVersion"), EncodableValue(1)},
      {EncodableValue("localInvitation"), EncodableValue(1)},
      {EncodableValue("peerInvitation"), EncodableValue(2)}});
  const auto& map = std::get<EncodableMap>(rejected);
  Require(std::get<int64_t>(map.at(EncodableValue("confirmationHandle"))) == 0, "forged invitations received proof");
  WindowRevocation(owner.GetHandle(), WM_SETTINGCHANGE);
  WindowRevocation(owner.GetHandle(), WM_INPUTLANGCHANGE);
  WindowRevocation(owner.GetHandle(), WM_ACTIVATEAPP);
  VerifyCommunicationReveal(owner.GetHandle());
  CloseIdentity(identity.handle);
  owner.dispatch = nullptr;
  std::cout << "{\"platformChannel\":true,\"forgedPairingRejected\":true,\"windowRevocations\":3,\"revealLifecycleCases\":6,\"longKeyWrapping\":true,\"localCoreMask\":123007,\"mobileP0\":false}\n";
}
}  // namespace

int main(int argc, char** argv) {
  try {
    Require(argc >= 2, "expected runtime verification mode");
    if (std::string(argv[1]) == "--online-driver") {
      Require(argc == 6, "expected online directory, Dart, script and packages");
      HostWindow owner;
      Require(owner.Create(L"Communication online product flow", {60, 60}, {800, 700}), "online coordinator host failed");
      ::ShowWindow(owner.GetHandle(), SW_SHOW); ::ShowWindow(owner.GetHandle(), SW_SHOW);
      ::SetForegroundWindow(owner.GetHandle()); RequireEnvironment(owner.GetHandle());
      endpoint::CoordinateOnline(owner.GetHandle(), std::filesystem::absolute(std::filesystem::u8path(argv[2])),
          std::filesystem::u8path(argv[3]), std::filesystem::u8path(argv[4]), std::filesystem::u8path(argv[5]));
      return 0;
    }
    if (std::string(argv[1]) == "--endpoint") {
      Require(argc == 5, "expected shared directory, role and stage");
      const auto shared = std::filesystem::u8path(argv[2]);
      const auto role = static_cast<uint8_t>(std::stoi(argv[3]));
      Require(role == 1 || role == 2, "invalid endpoint role");
      Ui([&](HWND owner, uint64_t identity, std::function<void()> refresh) {
        const auto slot = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() / 60;
        endpoint::Context context{owner, identity, static_cast<uint64_t>(slot), role, shared,
            shared / (std::to_string(role) + "-session.db"), {}, std::move(refresh), {}};
        const auto generation = endpoint::Read(shared / "generation");
        Require(generation.size() == 16, "invalid verification generation");
        std::copy(generation.begin(), generation.end(), context.generation.begin());
        endpoint::Run(context, argv[4]);
      }, L"Communication endpoint " + std::to_wstring(role) + L" " + std::filesystem::path(argv[4]).wstring());
      return 0;
    }
    if (std::string(argv[1]) == "--pair") {
      Require(argc == 3, "expected fresh verification directory");
      HostWindow owner;
      Require(owner.Create(L"Communication runtime verification", {60, 60}, {800, 700}), "coordinator host failed");
      ::ShowWindow(owner.GetHandle(), SW_SHOW); ::ShowWindow(owner.GetHandle(), SW_SHOW);
      ::SetForegroundWindow(owner.GetHandle()); RequireEnvironment(owner.GetHandle());
      endpoint::Coordinate(owner.GetHandle(), std::filesystem::absolute(std::filesystem::u8path(argv[2])));
      return 0;
    }
    Require(argc == 2, "unexpected verification arguments");
    if (std::string(argv[1]) == "--storage") Storage();
    else if (std::string(argv[1]) == "--storage-schema") StorageSchema();
    else if (std::string(argv[1]) == "--ui") Ui();
    else throw std::runtime_error("unknown test mode");
    return 0;
  } catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
  }
}
