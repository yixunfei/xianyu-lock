#include "secure_secret_channel.h"
#include "secure_secret_native_core.h"
#include "secure_secret_prompt_input.h"
#include "secure_communication_reveal_window.h"
#include "windows_code_integrity.h"
#include <flutter/standard_method_codec.h>
#include <imm.h>
#include <windowsx.h>
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
namespace {
constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/secure_secret";
constexpr int32_t kProtocolVersion = 1;
constexpr int32_t kMaximumUtf8Bytes = 64 * 1024;
constexpr int32_t kMaximumLabelUnits = 512;
constexpr int32_t kMaximumTtlSeconds = 600;
constexpr int32_t kMemoryLockUnavailableCode = 11;
constexpr int32_t kRevealDecodeFailureCode = -1001;
constexpr int32_t kRevealWindowClassFailureCode = -1002;
constexpr int32_t kRevealWindowCreateFailureCode = -1003;
constexpr int32_t kRevealValueControlFailureCode = -1004;
constexpr int32_t kRevealDismissControlFailureCode = -1005;
constexpr int32_t kRevealTimerFailureCode = -1006;
constexpr int32_t kDisplayProtectionFailureCode = -1007;
constexpr wchar_t kPromptWindowClass[] = L"CvtSecureSecretPrompt";
constexpr wchar_t kRevealWindowClass[] = L"CvtSecureSecretReveal";
constexpr int kEditorId = 1001;
constexpr int kConfirmId = 1002;
constexpr int kCancelId = 1003;
constexpr int kPasteId = 1004;
struct PromptConfiguration {
  std::wstring title;
  std::wstring message;
  std::wstring confirm_label;
  std::wstring cancel_label;
  int32_t maximum_utf8_bytes = 0;
  bool allow_empty = false;
  std::wstring paste_label;
};
struct PromptOutcome {
  std::string status = "cancelled";
  std::optional<int64_t> handle;
  std::optional<int32_t> utf16_length;
  std::optional<int32_t> protection;
  std::optional<int32_t> native_code;
};
struct RevealConfiguration {
  uint64_t handle = 0;
  std::wstring title;
  std::wstring dismiss_label;
  int32_t ttl_seconds = 0;
};
struct ClipboardConfiguration {
  uint64_t handle = 0;
  int32_t ttl_seconds = 0;
};
struct PasteConfiguration {
  uint64_t handle = 0;
  int32_t start_scalar_offset = 0;
  int32_t end_scalar_offset = 0;
  int32_t maximum_utf8_bytes = 0;
};
struct ActionOutcome {
  std::string status = "invalid";
  std::optional<int32_t> native_code;
};
struct PasteOutcome {
  std::string status = "invalid";
  std::optional<int32_t> utf8_length;
  std::optional<int32_t> utf16_length;
  std::optional<int32_t> scalar_length;
  std::optional<int32_t> cursor_scalar_offset;
  std::optional<int32_t> native_code;
};
std::optional<std::wstring> Utf16FromUtf8(const std::string& input) {
  if (input.size() > static_cast<size_t>(kMaximumLabelUnits) * 4) {
    return std::nullopt;
  }
  if (input.empty()) {
    return std::wstring();
  }
  const int required = ::MultiByteToWideChar(
      CP_UTF8, MB_ERR_INVALID_CHARS, input.data(), static_cast<int>(input.size()),
      nullptr, 0);
  if (required <= 0 || required > kMaximumLabelUnits) {
    return std::nullopt;
  }
  std::wstring output(static_cast<size_t>(required), L'\0');
  if (::MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, input.data(),
                            static_cast<int>(input.size()), output.data(),
                            required) != required) {
    return std::nullopt;
  }
  return output;
}
const flutter::EncodableMap* AsMap(const flutter::EncodableValue* value) {
  return value == nullptr ? nullptr : std::get_if<flutter::EncodableMap>(value);
}
const flutter::EncodableValue* Find(const flutter::EncodableMap& map,
                                    const char* key) {
  const auto iterator = map.find(flutter::EncodableValue(std::string(key)));
  return iterator == map.end() ? nullptr : &iterator->second;
}
std::optional<int64_t> ExactInteger(const flutter::EncodableValue* value) {
  if (value == nullptr) {
    return std::nullopt;
  }
  if (const auto number = std::get_if<int32_t>(value)) {
    return *number;
  }
  if (const auto number = std::get_if<int64_t>(value)) {
    return *number;
  }
  return std::nullopt;
}
std::optional<std::wstring> Label(const flutter::EncodableMap& map,
                                  const char* key) {
  const auto value = Find(map, key);
  const auto text = value == nullptr ? nullptr : std::get_if<std::string>(value);
  return text == nullptr ? std::nullopt : Utf16FromUtf8(*text);
}
bool HasExactKeys(const flutter::EncodableMap& map,
                  const std::vector<std::string>& keys) {
  if (map.size() != keys.size()) {
    return false;
  }
  for (const auto& key : keys) {
    if (Find(map, key.c_str()) == nullptr) {
      return false;
    }
  }
  return true;
}
std::optional<PromptConfiguration> DecodePrompt(
    const flutter::EncodableValue* arguments, bool payload) {
  std::vector<std::string> keys = {
      "protocolVersion", "title",        "message",     "confirmLabel",
      "cancelLabel",     "invalidLabel", "maxUtf8Bytes", "allowEmpty"};
  if (payload) {
    keys.push_back("pasteLabel");
  }
  const auto map = AsMap(arguments);
  if (map == nullptr || !HasExactKeys(*map, keys) ||
      ExactInteger(Find(*map, "protocolVersion")) != kProtocolVersion) {
    return std::nullopt;
  }
  const auto title = Label(*map, "title");
  const auto message = Label(*map, "message");
  const auto confirm = Label(*map, "confirmLabel");
  const auto cancel = Label(*map, "cancelLabel");
  const auto invalid = Label(*map, "invalidLabel");
  const auto maximum = ExactInteger(Find(*map, "maxUtf8Bytes"));
  const auto allow_empty = std::get_if<bool>(Find(*map, "allowEmpty"));
  const auto paste_label = payload ? Label(*map, "pasteLabel")
                                   : std::optional<std::wstring>(L"");
  if (!title || !message || !confirm || !cancel || !invalid || !maximum ||
      !paste_label || allow_empty == nullptr || *maximum <= 0 ||
      *maximum > kMaximumUtf8Bytes) {
    return std::nullopt;
  }
  return PromptConfiguration{*title, *message, *confirm, *cancel,
                             static_cast<int32_t>(*maximum), *allow_empty,
                             *paste_label};
}
std::optional<RevealConfiguration> DecodeReveal(
    const flutter::EncodableValue* arguments) {
  static const std::vector<std::string> keys = {
      "protocolVersion", "handle", "title", "dismissLabel", "ttlSeconds"};
  const auto map = AsMap(arguments);
  if (map == nullptr || !HasExactKeys(*map, keys) ||
      ExactInteger(Find(*map, "protocolVersion")) != kProtocolVersion) {
    return std::nullopt;
  }
  const auto handle = ExactInteger(Find(*map, "handle"));
  const auto title = Label(*map, "title");
  const auto dismiss_label = Label(*map, "dismissLabel");
  const auto ttl = ExactInteger(Find(*map, "ttlSeconds"));
  if (!handle || *handle <= 0 || !title || !dismiss_label || !ttl || *ttl <= 0 ||
      *ttl > kMaximumTtlSeconds) {
    return std::nullopt;
  }
  return RevealConfiguration{static_cast<uint64_t>(*handle), *title,
                             *dismiss_label, static_cast<int32_t>(*ttl)};
}
std::optional<ClipboardConfiguration> DecodeClipboard(
    const flutter::EncodableValue* arguments) {
  static const std::vector<std::string> keys = {"protocolVersion", "handle",
                                                "ttlSeconds"};
  const auto map = AsMap(arguments);
  if (map == nullptr || !HasExactKeys(*map, keys) ||
      ExactInteger(Find(*map, "protocolVersion")) != kProtocolVersion) {
    return std::nullopt;
  }
  const auto handle = ExactInteger(Find(*map, "handle"));
  const auto ttl = ExactInteger(Find(*map, "ttlSeconds"));
  if (!handle || *handle <= 0 || !ttl || *ttl <= 0 ||
      *ttl > kMaximumTtlSeconds) {
    return std::nullopt;
  }
  return ClipboardConfiguration{static_cast<uint64_t>(*handle),
                                static_cast<int32_t>(*ttl)};
}
std::optional<PasteConfiguration> DecodePaste(
    const flutter::EncodableValue* arguments) {
  static const std::vector<std::string> keys = {
      "protocolVersion", "handle", "startScalarOffset", "endScalarOffset",
      "maxUtf8Bytes"};
  const auto map = AsMap(arguments);
  if (map == nullptr || !HasExactKeys(*map, keys) ||
      ExactInteger(Find(*map, "protocolVersion")) != kProtocolVersion) {
    return std::nullopt;
  }
  const auto handle = ExactInteger(Find(*map, "handle"));
  const auto start = ExactInteger(Find(*map, "startScalarOffset"));
  const auto end = ExactInteger(Find(*map, "endScalarOffset"));
  const auto maximum = ExactInteger(Find(*map, "maxUtf8Bytes"));
  if (!handle || !start || !end || !maximum || *handle <= 0 || *start < 0 ||
      *end < *start || *maximum <= 0 || *maximum > kMaximumUtf8Bytes ||
      *start > INT32_MAX || *end > INT32_MAX) {
    return std::nullopt;
  }
  return PasteConfiguration{static_cast<uint64_t>(*handle),
                            static_cast<int32_t>(*start),
                            static_cast<int32_t>(*end),
                            static_cast<int32_t>(*maximum)};
}
enum class ClipboardReadStatus {
  kCompleted,
  kEmpty,
  kNonText,
  kTooLarge,
  kMalformed,
  kUnavailable,
};
ClipboardReadStatus ReadClipboardUtf16(HWND owner, int32_t maximum_utf8_bytes,
                                       std::vector<uint16_t>* output) {
  if (output == nullptr || maximum_utf8_bytes <= 0 ||
      !::OpenClipboard(owner)) {
    return ClipboardReadStatus::kUnavailable;
  }
  const bool has_text = ::IsClipboardFormatAvailable(CF_UNICODETEXT) != FALSE;
  if (!has_text) {
    const int format_count = ::CountClipboardFormats();
    ::CloseClipboard();
    return format_count == 0 ? ClipboardReadStatus::kEmpty
                             : ClipboardReadStatus::kNonText;
  }
  HANDLE data = ::GetClipboardData(CF_UNICODETEXT);
  const auto* source = data == nullptr
                           ? nullptr
                           : static_cast<const uint16_t*>(::GlobalLock(data));
  const size_t capacity = data == nullptr ? 0 : ::GlobalSize(data) / sizeof(uint16_t);
  size_t length = 0;
  while (source != nullptr && length < capacity && source[length] != 0) {
    ++length;
  }
  const bool terminated = source != nullptr && length < capacity;
  const bool too_large = terminated &&
                         length > static_cast<size_t>(maximum_utf8_bytes);
  if (terminated && !too_large && length > 0) {
    output->assign(source, source + length);
  }
  if (source != nullptr) {
    ::GlobalUnlock(data);
  }
  ::CloseClipboard();
  if (!terminated) {
    return ClipboardReadStatus::kMalformed;
  }
  if (too_large) {
    return ClipboardReadStatus::kTooLarge;
  }
  if (output->empty()) {
    return ClipboardReadStatus::kEmpty;
  }
  size_t utf8_length = 0;
  for (size_t index = 0; index < output->size(); ++index) {
    const uint16_t unit = (*output)[index];
    size_t encoded_length = 0;
    if (unit >= 0xD800 && unit <= 0xDBFF) {
      if (++index >= output->size() || (*output)[index] < 0xDC00 ||
          (*output)[index] > 0xDFFF) {
        return ClipboardReadStatus::kMalformed;
      }
      encoded_length = 4;
    } else if (unit >= 0xDC00 && unit <= 0xDFFF) {
      return ClipboardReadStatus::kMalformed;
    } else if (unit <= 0x7F) {
      encoded_length = 1;
    } else if (unit <= 0x7FF) {
      encoded_length = 2;
    } else {
      encoded_length = 3;
    }
    const size_t maximum = static_cast<size_t>(maximum_utf8_bytes);
    if (encoded_length > maximum || utf8_length > maximum - encoded_length) {
      return ClipboardReadStatus::kTooLarge;
    }
    utf8_length += encoded_length;
  }
  return ClipboardReadStatus::kCompleted;
}
PasteOutcome PasteClipboard(const PasteConfiguration& configuration, HWND owner) {
  if (!CoreApi().Load()) {
    return PasteOutcome{"unavailable"};
  }
  std::vector<uint16_t> units;
  const ClipboardReadStatus read_status = ReadClipboardUtf16(
      owner, configuration.maximum_utf8_bytes, &units);
  if (read_status != ClipboardReadStatus::kCompleted) {
    if (!units.empty()) {
      ::SecureZeroMemory(units.data(), units.size() * sizeof(uint16_t));
    }
    switch (read_status) {
      case ClipboardReadStatus::kEmpty:
        return PasteOutcome{"empty"};
      case ClipboardReadStatus::kNonText:
        return PasteOutcome{"nonText"};
      case ClipboardReadStatus::kTooLarge:
        return PasteOutcome{"tooLarge"};
      case ClipboardReadStatus::kMalformed:
        return PasteOutcome{"malformed"};
      case ClipboardReadStatus::kUnavailable:
        return PasteOutcome{"unavailable"};
      case ClipboardReadStatus::kCompleted:
        break;
    }
  }
  size_t utf16_length = 0;
  size_t scalar_length = 0;
  size_t cursor = 0;
  const int32_t status = CoreApi().edit_credential_scalar_range(
      configuration.handle, static_cast<size_t>(configuration.start_scalar_offset),
      static_cast<size_t>(configuration.end_scalar_offset), units.data(), units.size(),
      &utf16_length, &scalar_length, &cursor);
  ::SecureZeroMemory(units.data(), units.size() * sizeof(uint16_t));
  if (status != 0) {
    return status == 2 ? PasteOutcome{"tooLarge"}
                       : PasteOutcome{"invalid", {}, {}, {}, {}, status};
  }
  uint8_t kind = 0;
  uint8_t protection = 0;
  size_t utf8_length = 0;
  size_t metadata_utf16_length = 0;
  size_t metadata_scalar_length = 0;
  const int32_t metadata_status = CoreApi().credential_metadata(
      configuration.handle, &kind, &utf8_length, &metadata_utf16_length,
      &metadata_scalar_length, &protection);
  if (metadata_status != 0 || kind != 1 ||
      utf8_length > static_cast<size_t>(configuration.maximum_utf8_bytes) ||
      metadata_utf16_length != utf16_length ||
      metadata_scalar_length != scalar_length || cursor > scalar_length ||
      utf8_length > INT32_MAX || utf16_length > INT32_MAX ||
      scalar_length > INT32_MAX || cursor > INT32_MAX) {
    return PasteOutcome{"invalid", {}, {}, {}, {}, metadata_status};
  }
  return PasteOutcome{"completed", static_cast<int32_t>(utf8_length),
                      static_cast<int32_t>(utf16_length),
                      static_cast<int32_t>(scalar_length),
                      static_cast<int32_t>(cursor)};
}
int32_t ReadCredential(uint64_t handle, std::vector<wchar_t>* output) {
  if (output == nullptr || !CoreApi().Load()) {
    return 10;
  }
  size_t length = 0;
  int32_t status = CoreApi().credential_utf16_length(handle, &length);
  if (status != 0 || length > static_cast<size_t>(kMaximumUtf8Bytes)) {
    return status == 0 ? 2 : status;
  }
  output->assign(length + 1, L'\0');
  status = CoreApi().credential_write_utf16(
      handle, reinterpret_cast<uint16_t*>(output->data()), length);
  if (status != 0) {
    ::SecureZeroMemory(output->data(), output->size() * sizeof(wchar_t));
    output->clear();
  }
  return status;
}
flutter::EncodableMap Capabilities(bool request_valid) {
  return {{flutter::EncodableValue("protocolVersion"),
           flutter::EncodableValue(kProtocolVersion)},
          {flutter::EncodableValue("available"),
           flutter::EncodableValue(request_valid && CoreApi().Load())},
          {flutter::EncodableValue("maxUtf8Bytes"),
           flutter::EncodableValue(kMaximumUtf8Bytes)}};
}
flutter::EncodableValue Nullable(const std::optional<int64_t>& value) {
  return value ? flutter::EncodableValue(*value) : flutter::EncodableValue();
}
flutter::EncodableValue Nullable32(const std::optional<int32_t>& value) {
  return value ? flutter::EncodableValue(*value) : flutter::EncodableValue();
}
flutter::EncodableMap EncodeOutcome(const PromptOutcome& outcome) {
  return {{flutter::EncodableValue("protocolVersion"),
           flutter::EncodableValue(kProtocolVersion)},
          {flutter::EncodableValue("status"),
           flutter::EncodableValue(outcome.status)},
          {flutter::EncodableValue("handle"), Nullable(outcome.handle)},
          {flutter::EncodableValue("utf16Length"),
           Nullable32(outcome.utf16_length)},
          {flutter::EncodableValue("protection"),
           Nullable32(outcome.protection)},
          {flutter::EncodableValue("nativeCode"),
           Nullable32(outcome.native_code)}};
}
flutter::EncodableMap EncodeAction(const ActionOutcome& outcome) {
  return {{flutter::EncodableValue("protocolVersion"),
           flutter::EncodableValue(kProtocolVersion)},
          {flutter::EncodableValue("status"),
           flutter::EncodableValue(outcome.status)},
          {flutter::EncodableValue("nativeCode"),
           Nullable32(outcome.native_code)}};
}
flutter::EncodableMap EncodePaste(const PasteOutcome& outcome) {
  return {{flutter::EncodableValue("protocolVersion"),
           flutter::EncodableValue(kProtocolVersion)},
          {flutter::EncodableValue("status"),
           flutter::EncodableValue(outcome.status)},
          {flutter::EncodableValue("utf8Length"),
           Nullable32(outcome.utf8_length)},
          {flutter::EncodableValue("utf16Length"),
           Nullable32(outcome.utf16_length)},
          {flutter::EncodableValue("scalarLength"),
           Nullable32(outcome.scalar_length)},
          {flutter::EncodableValue("cursorScalarOffset"),
           Nullable32(outcome.cursor_scalar_offset)},
          {flutter::EncodableValue("nativeCode"),
           Nullable32(outcome.native_code)}};
}
class SecurePromptWindow {
 public:
  SecurePromptWindow(HWND owner, HWND focus_target,
                     PromptInputMode input_mode,
                     PromptConfiguration configuration)
      : owner_(owner),
        focus_target_(focus_target),
        input_mode_(input_mode),
        configuration_(std::move(configuration)) {}
  ~SecurePromptWindow() { Complete(); }
  PromptOutcome Run() {
    if (!RegisterWindowClass() || !CoreApi().Load()) {
      outcome_.status = "unavailable";
      return outcome_;
    }
    if (!CreateProtectedCredential()) {
      return outcome_;
    }
    ::EnableWindow(owner_, FALSE);
    window_ = ::CreateWindowExW(
        WS_EX_DLGMODALFRAME, kPromptWindowClass, configuration_.title.c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 500,
        230, owner_, nullptr, ::GetModuleHandleW(nullptr), this);
    if (window_ == nullptr) {
      RestoreOwnerFocus(owner_, focus_target_);
      outcome_.status = "unavailable";
      return outcome_;
    }
    CreateControls();
    if (editor_ == nullptr) {
      outcome_.status = "unavailable";
      Complete();
      return outcome_;
    }
    if (!SecureDisplayGuard::RegisterWindow(window_) ||
        !SecureDisplayGuard::RegisterBoundaryObserver(this, &OnBoundary) ||
        !SecureDisplayGuard::VerifyWindow(window_)) {
      outcome_.status = "unavailable";
      outcome_.native_code = kDisplayProtectionFailureCode;
      Complete();
      RestoreOwnerFocus(owner_, focus_target_);
      return outcome_;
    }
    ::ShowWindow(window_, SW_SHOW);
    ::SetForegroundWindow(window_);
    ::SetFocus(editor_);
    RunMessageLoop();
    RestoreOwnerFocus(owner_, focus_target_);
    return outcome_;
  }
 private:
  static void OnBoundary(void* context, SecurityBoundaryKind) noexcept {
    auto* state = static_cast<SecurePromptWindow*>(context);
    if (state != nullptr) {
      state->Cancel();
    }
  }
  static bool RegisterWindowClass() {
    static std::once_flag once;
    static bool registered = false;
    std::call_once(once, [] {
      WNDCLASSW window_class{};
      window_class.lpfnWndProc = WindowProcedure;
      window_class.hInstance = ::GetModuleHandleW(nullptr);
      window_class.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
      window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
      window_class.lpszClassName = kPromptWindowClass;
      registered = ::RegisterClassW(&window_class) != 0 ||
                   ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    });
    return registered;
  }
  static LRESULT CALLBACK WindowProcedure(HWND window, UINT message,
                                          WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<SecurePromptWindow*>(
        ::GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      const auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      state = static_cast<SecurePromptWindow*>(create->lpCreateParams);
      ::SetWindowLongPtrW(window, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(state));
    }
    if (state == nullptr) {
      return ::DefWindowProcW(window, message, wparam, lparam);
    }
    if (message == WM_COMMAND) {
      const int identifier = LOWORD(wparam);
      if (identifier == kConfirmId) {
        state->Submit();
        return 0;
      }
      if (identifier == kCancelId) {
        state->Cancel();
        return 0;
      }
      if (identifier == kPasteId && !state->configuration_.paste_label.empty()) {
        ::SetFocus(state->editor_);
        state->HandlePaste();
        return 0;
      }
    }
    if (message == WM_CLOSE) {
      state->Cancel();
      return 0;
    }
    if (message == WM_ACTIVATEAPP && wparam == FALSE) {
      state->Cancel();
      return 0;
    }
    if (message == WM_ACTIVATE && LOWORD(wparam) == WA_INACTIVE) {
      state->Cancel();
      return 0;
    }
    return ::DefWindowProcW(window, message, wparam, lparam);
  }
  static LRESULT CALLBACK EditorProcedure(HWND window, UINT message,
                                          WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<SecurePromptWindow*>(
        ::GetWindowLongPtrW(window, GWLP_USERDATA));
    if (state == nullptr || state->editor_procedure_ == nullptr) {
      return ::DefWindowProcW(window, message, wparam, lparam);
    }
    return state->HandleEditorMessage(window, message, wparam, lparam);
  }
  void CreateControls() {
    ::CreateWindowExW(0, L"STATIC", configuration_.message.c_str(),
                      WS_CHILD | WS_VISIBLE, 24, 20, 440, 44, window_, nullptr,
                      ::GetModuleHandleW(nullptr), nullptr);
    editor_ = ::CreateWindowExW(
        WS_EX_CLIENTEDGE, L"EDIT", L"",
        PromptEditorStyle(input_mode_), 24, 76, 440, 30, window_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kEditorId)),
        ::GetModuleHandleW(nullptr), nullptr);
    if (editor_ == nullptr) {
      return;
    }
    ConfigurePromptInputScope(editor_, input_mode_);
    ::SendMessageW(editor_, EM_SETLIMITTEXT, configuration_.maximum_utf8_bytes,
                   0);
    ::SetWindowLongPtrW(editor_, GWLP_USERDATA,
                        reinterpret_cast<LONG_PTR>(this));
    editor_procedure_ = reinterpret_cast<WNDPROC>(::SetWindowLongPtrW(
        editor_, GWLP_WNDPROC, reinterpret_cast<LONG_PTR>(EditorProcedure)));
    if (!configuration_.paste_label.empty()) {
      ::CreateWindowExW(0, L"BUTTON", configuration_.paste_label.c_str(),
                        WS_CHILD | WS_VISIBLE | WS_TABSTOP, 24, 132, 120, 32,
                        window_, reinterpret_cast<HMENU>(
                                     static_cast<INT_PTR>(kPasteId)),
                        ::GetModuleHandleW(nullptr), nullptr);
    }
    ::CreateWindowExW(0, L"BUTTON", configuration_.confirm_label.c_str(),
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON,
                      270, 132, 90, 32, window_,
                      reinterpret_cast<HMENU>(
                          static_cast<INT_PTR>(kConfirmId)),
                      ::GetModuleHandleW(nullptr), nullptr);
    ::CreateWindowExW(0, L"BUTTON", configuration_.cancel_label.c_str(),
                      WS_CHILD | WS_VISIBLE | WS_TABSTOP, 374, 132, 90, 32,
                      window_, reinterpret_cast<HMENU>(
                                   static_cast<INT_PTR>(kCancelId)),
                      ::GetModuleHandleW(nullptr), nullptr);
  }
  void RunMessageLoop() {
    MSG message{};
    while (!done_ && ::GetMessageW(&message, nullptr, 0, 0) > 0) {
      if (!::IsDialogMessageW(window_, &message)) {
        ::TranslateMessage(&message);
        ::DispatchMessageW(&message);
      }
    }
  }
  bool CreateProtectedCredential() {
    const int32_t status = CoreApi().create_credential(
        nullptr, 0, configuration_.maximum_utf8_bytes, &credential_handle_,
        &protection_);
    if (status == 0 && credential_handle_ != 0 &&
        credential_handle_ <= INT64_MAX) {
      return true;
    }
    if (credential_handle_ != 0) {
      CoreApi().destroy_secret(credential_handle_);
      credential_handle_ = 0;
    }
    outcome_.status =
        status == kMemoryLockUnavailableCode ? "lockUnavailable" : "invalid";
    outcome_.native_code = status == 0 ? 4 : status;
    return false;
  }
  LRESULT HandleEditorMessage(HWND window, UINT message, WPARAM wparam,
                              LPARAM lparam) {
    if (message == WM_SETTEXT || message == EM_REPLACESEL) {
      return updating_mask_
                 ? ::CallWindowProcW(editor_procedure_, window, message, wparam,
                                     lparam)
                 : FALSE;
    }
    if (message == WM_CHAR) {
      return HandleCharacter(wparam);
    }
    if (message == WM_UNICHAR) {
      return HandleUnicodeCharacter(wparam);
    }
    if (message == WM_KEYDOWN && wparam == VK_DELETE) {
      DeleteRelative(false);
      return 0;
    }
    if (message == WM_PASTE) {
      HandlePaste();
      return 0;
    }
    if (input_mode_ == PromptInputMode::kNaturalLanguagePayload) {
      if (message == WM_CONTEXTMENU) {
        ShowPayloadPasteMenu(lparam);
        return 0;
      }
      if ((message == WM_KEYDOWN || message == WM_SYSKEYDOWN) &&
          (wparam == VK_APPS ||
           (wparam == VK_F10 && (::GetKeyState(VK_SHIFT) & 0x8000)))) {
        ShowPayloadPasteMenu(MAKELPARAM(-1, -1));
        return 0;
      }
      if (message == WM_KEYDOWN &&
          ((wparam == 'V' && (::GetKeyState(VK_CONTROL) & 0x8000)) ||
           (wparam == VK_INSERT && (::GetKeyState(VK_SHIFT) & 0x8000)))) {
        ::SendMessageW(window, WM_PASTE, 0, 0);
        return 0;
      }
    }
    if (message == WM_CUT || message == WM_CLEAR) {
      DeleteSelection();
      return 0;
    }
    if (message == WM_COPY || message == WM_IME_CHAR ||
        message == WM_IME_STARTCOMPOSITION ||
        message == WM_IME_ENDCOMPOSITION) {
      return 0;
    }
    if (message == WM_IME_COMPOSITION) {
      HandleImeComposition(lparam);
      return 0;
    }
    return ::CallWindowProcW(editor_procedure_, window, message, wparam,
                             lparam);
  }
  LRESULT HandleCharacter(WPARAM value) {
    const wchar_t unit = static_cast<wchar_t>(value);
    if (unit == L'\b') {
      pending_high_surrogate_ = L'\0';
      DeleteRelative(true);
      return 0;
    }
    if (unit == L'\r') {
      pending_high_surrogate_ = L'\0';
      Submit();
      return 0;
    }
    if (unit < 0x20) {
      return 0;
    }
    if (unit >= 0xD800 && unit <= 0xDBFF) {
      pending_high_surrogate_ = unit;
      return 0;
    }
    if (unit >= 0xDC00 && unit <= 0xDFFF) {
      if (pending_high_surrogate_ == L'\0') {
        ::MessageBeep(MB_ICONWARNING);
        return 0;
      }
      std::array<uint16_t, 2> units{
          static_cast<uint16_t>(pending_high_surrogate_),
          static_cast<uint16_t>(unit)};
      pending_high_surrogate_ = L'\0';
      ReplaceSelection(units.data(), units.size());
      ::SecureZeroMemory(units.data(), sizeof(units));
      return 0;
    }
    pending_high_surrogate_ = L'\0';
    uint16_t replacement = static_cast<uint16_t>(unit);
    ReplaceSelection(&replacement, 1);
    ::SecureZeroMemory(&replacement, sizeof(replacement));
    return 0;
  }
  LRESULT HandleUnicodeCharacter(WPARAM value) {
    if (value == UNICODE_NOCHAR) {
      return TRUE;
    }
    if (value > 0x10FFFF || (value >= 0xD800 && value <= 0xDFFF)) {
      ::MessageBeep(MB_ICONWARNING);
      return 0;
    }
    std::array<uint16_t, 2> units{};
    size_t length = 1;
    if (value <= 0xFFFF) {
      units[0] = static_cast<uint16_t>(value);
    } else {
      const uint32_t scalar = static_cast<uint32_t>(value - 0x10000);
      units[0] = static_cast<uint16_t>(0xD800 + (scalar >> 10));
      units[1] = static_cast<uint16_t>(0xDC00 + (scalar & 0x3FF));
      length = 2;
    }
    ReplaceSelection(units.data(), length);
    ::SecureZeroMemory(units.data(), sizeof(units));
    return 0;
  }
  void ShowPayloadPasteMenu(LPARAM coordinates) {
    if (done_ || configuration_.paste_label.empty()) {
      return;
    }
    POINT anchor{GET_X_LPARAM(coordinates), GET_Y_LPARAM(coordinates)};
    if (anchor.x == -1 && anchor.y == -1) {
      anchor = POINT{0, 0};
      ::GetCaretPos(&anchor);
      ::ClientToScreen(editor_, &anchor);
    }
    HMENU menu = ::CreatePopupMenu();
    if (menu == nullptr) {
      return;
    }
    if (::AppendMenuW(menu, MF_STRING, kPasteId,
                      configuration_.paste_label.c_str()) &&
        ::TrackPopupMenuEx(menu, TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                           anchor.x, anchor.y, window_, nullptr) == kPasteId &&
        !done_ && ::GetForegroundWindow() == window_) {
      ::SetFocus(editor_);
      HandlePaste();
    }
    ::DestroyMenu(menu);
  }
  void HandlePaste() {
    if (done_ || (input_mode_ == PromptInputMode::kNaturalLanguagePayload &&
                  configuration_.paste_label.empty())) {
      return;
    }
    std::vector<uint16_t> units;
    const ClipboardReadStatus status = ReadClipboardUtf16(
        editor_, configuration_.maximum_utf8_bytes, &units);
    if (status == ClipboardReadStatus::kCompleted) {
      ReplaceSelection(units.data(), units.size());
    } else if (status != ClipboardReadStatus::kEmpty) {
      ::MessageBeep(MB_ICONWARNING);
    }
    if (!units.empty()) {
      ::SecureZeroMemory(units.data(), units.size() * sizeof(uint16_t));
    }
  }
  void HandleImeComposition(LPARAM flags) {
    if ((flags & GCS_RESULTSTR) == 0) {
      return;
    }
    HIMC context = ::ImmGetContext(editor_);
    if (context == nullptr) {
      return;
    }
    const LONG byte_count =
        ::ImmGetCompositionStringW(context, GCS_RESULTSTR, nullptr, 0);
    if (byte_count <= 0 || byte_count % sizeof(uint16_t) != 0 ||
        static_cast<size_t>(byte_count) / sizeof(uint16_t) >
            static_cast<size_t>(configuration_.maximum_utf8_bytes)) {
      ::ImmReleaseContext(editor_, context);
      ::MessageBeep(MB_ICONWARNING);
      return;
    }
    std::vector<uint16_t> units(
        static_cast<size_t>(byte_count) / sizeof(uint16_t));
    const LONG copied = ::ImmGetCompositionStringW(
        context, GCS_RESULTSTR, units.data(), byte_count);
    ::ImmReleaseContext(editor_, context);
    if (copied == byte_count && copied > 0) {
      ReplaceSelection(units.data(), units.size());
    }
    if (!units.empty()) {
      ::SecureZeroMemory(units.data(), units.size() * sizeof(uint16_t));
    }
  }
  void ReplaceSelection(const uint16_t* replacement, size_t replacement_len) {
    DWORD start = 0;
    DWORD end = 0;
    ::SendMessageW(editor_, EM_GETSEL, reinterpret_cast<WPARAM>(&start),
                   reinterpret_cast<LPARAM>(&end));
    ApplyEdit(static_cast<size_t>(start), static_cast<size_t>(end), replacement,
              replacement_len);
  }
  void DeleteSelection() { ReplaceSelection(nullptr, 0); }
  void DeleteRelative(bool before_cursor) {
    DWORD start = 0;
    DWORD end = 0;
    ::SendMessageW(editor_, EM_GETSEL, reinterpret_cast<WPARAM>(&start),
                   reinterpret_cast<LPARAM>(&end));
    if (start == end) {
      if (before_cursor && start > 0) {
        --start;
      } else if (!before_cursor && end < scalar_length_) {
        ++end;
      } else {
        return;
      }
    }
    ApplyEdit(start, end, nullptr, 0);
  }
  void ApplyEdit(size_t start, size_t end, const uint16_t* replacement,
                 size_t replacement_len) {
    size_t next_utf16_length = 0;
    size_t next_scalar_length = 0;
    size_t next_cursor = 0;
    const int32_t status = CoreApi().edit_credential_scalar_range(
        credential_handle_, start, end, replacement, replacement_len,
        &next_utf16_length, &next_scalar_length, &next_cursor);
    if (status != 0 || next_scalar_length > kMaximumUtf8Bytes ||
        next_cursor > next_scalar_length) {
      ::MessageBeep(MB_ICONWARNING);
      return;
    }
    utf16_length_ = next_utf16_length;
    scalar_length_ = next_scalar_length;
    const std::wstring mask(next_scalar_length, L'\u2022');
    updating_mask_ = true;
    ::SetWindowTextW(editor_, mask.c_str());
    updating_mask_ = false;
    ::SendMessageW(editor_, EM_SETSEL, next_cursor, next_cursor);
  }
  void Submit() {
    if ((!configuration_.allow_empty && utf16_length_ == 0) ||
        utf16_length_ > static_cast<size_t>(INT32_MAX)) {
      outcome_.status = "invalid";
      outcome_.native_code = 2;
      Complete();
      return;
    }
    outcome_.status = "accepted";
    outcome_.handle = static_cast<int64_t>(credential_handle_);
    outcome_.utf16_length = static_cast<int32_t>(utf16_length_);
    outcome_.protection = protection_;
    credential_handle_ = 0;
    Complete();
  }
  void Cancel() {
    if (done_) {
      return;
    }
    outcome_.status = "cancelled";
    Complete();
  }
  void Complete() {
    if (done_) {
      return;
    }
    done_ = true;
    SecureDisplayGuard::UnregisterBoundaryObserver(this);
    SecureDisplayGuard::UnregisterWindow(window_);
    if (editor_ != nullptr) {
      updating_mask_ = true;
      ::SetWindowTextW(editor_, L"");
      updating_mask_ = false;
    }
    if (credential_handle_ != 0 && CoreApi().destroy_secret != nullptr) {
      CoreApi().destroy_secret(credential_handle_);
      credential_handle_ = 0;
    }
    if (window_ != nullptr) {
      ::DestroyWindow(window_);
      window_ = nullptr;
    }
  }
  HWND owner_ = nullptr;
  HWND focus_target_ = nullptr;
  HWND window_ = nullptr;
  HWND editor_ = nullptr;
  WNDPROC editor_procedure_ = nullptr;
  PromptInputMode input_mode_ = PromptInputMode::kCredential;
  PromptConfiguration configuration_;
  PromptOutcome outcome_;
  uint64_t credential_handle_ = 0;
  size_t utf16_length_ = 0;
  size_t scalar_length_ = 0;
  uint8_t protection_ = 0;
  wchar_t pending_high_surrogate_ = L'\0';
  bool updating_mask_ = false;
  bool done_ = false;
};
class SecureRevealWindow {
 public:
  SecureRevealWindow(HWND owner, HWND focus_target,
                     RevealConfiguration configuration,
                     std::vector<wchar_t> characters)
      : owner_(owner),
        focus_target_(focus_target),
        configuration_(std::move(configuration)),
        characters_(std::move(characters)) {}
  ~SecureRevealWindow() { Complete(); }
  ActionOutcome Run() {
    if (!RegisterWindowClass()) {
      return ActionOutcome{"unavailable", kRevealWindowClassFailureCode};
    }
    ::EnableWindow(owner_, FALSE);
    window_ = ::CreateWindowExW(
        WS_EX_DLGMODALFRAME, kRevealWindowClass, configuration_.title.c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU, CW_USEDEFAULT, CW_USEDEFAULT, 560,
        300, owner_, nullptr, ::GetModuleHandleW(nullptr), this);
    if (window_ == nullptr) {
      RestoreOwnerFocus(owner_, focus_target_);
      return ActionOutcome{"unavailable", kRevealWindowCreateFailureCode};
    }
    const auto control_failure = CreateControls();
    if (control_failure) {
      outcome_ = ActionOutcome{"unavailable", *control_failure};
      Complete();
      RestoreOwnerFocus(owner_, focus_target_);
      return outcome_;
    }
    if (!SecureDisplayGuard::RegisterWindow(window_) ||
        !SecureDisplayGuard::RegisterBoundaryObserver(this, &OnBoundary) ||
        !SecureDisplayGuard::VerifyWindow(window_)) {
      outcome_ = ActionOutcome{"unavailable", kDisplayProtectionFailureCode};
      Complete();
      RestoreOwnerFocus(owner_, focus_target_);
      return outcome_;
    }
    timer_ = ::SetTimer(window_, 1,
                        static_cast<UINT>(configuration_.ttl_seconds * 1000),
                        nullptr);
    if (timer_ == 0) {
      outcome_.status = "unavailable";
      outcome_.native_code = kRevealTimerFailureCode;
      Complete();
    } else {
      ::ShowWindow(window_, SW_SHOW);
      ::SetForegroundWindow(window_);
      ::SetFocus(dismiss_button_);
      RunMessageLoop();
    }
    RestoreOwnerFocus(owner_, focus_target_);
    return outcome_;
  }
 private:
  static void OnBoundary(void* context, SecurityBoundaryKind) noexcept {
    auto* state = static_cast<SecureRevealWindow*>(context);
    if (state != nullptr) {
      state->Finish("cancelled");
    }
  }
  static bool RegisterWindowClass() {
    static std::once_flag once;
    static bool registered = false;
    std::call_once(once, [] {
      WNDCLASSW window_class{};
      window_class.lpfnWndProc = WindowProcedure;
      window_class.hInstance = ::GetModuleHandleW(nullptr);
      window_class.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
      window_class.hbrBackground = reinterpret_cast<HBRUSH>(COLOR_WINDOW + 1);
      window_class.lpszClassName = kRevealWindowClass;
      registered = ::RegisterClassW(&window_class) != 0 ||
                   ::GetLastError() == ERROR_CLASS_ALREADY_EXISTS;
    });
    return registered;
  }
  static LRESULT CALLBACK WindowProcedure(HWND window, UINT message,
                                          WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<SecureRevealWindow*>(
        ::GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      const auto* create = reinterpret_cast<CREATESTRUCTW*>(lparam);
      state = static_cast<SecureRevealWindow*>(create->lpCreateParams);
      ::SetWindowLongPtrW(window, GWLP_USERDATA,
                          reinterpret_cast<LONG_PTR>(state));
    }
    if (state == nullptr) {
      return ::DefWindowProcW(window, message, wparam, lparam);
    }
    if (message == WM_COMMAND && LOWORD(wparam) == kConfirmId) {
      state->Finish("completed");
      return 0;
    }
    if (message == WM_TIMER || message == WM_CLOSE) {
      state->Finish(message == WM_TIMER ? "completed" : "cancelled");
      return 0;
    }
    if (message == WM_ACTIVATEAPP && wparam == FALSE) {
      state->Finish("cancelled");
      return 0;
    }
    if (message == WM_ACTIVATE && LOWORD(wparam) == WA_INACTIVE) {
      state->Finish("cancelled");
      return 0;
    }
    return ::DefWindowProcW(window, message, wparam, lparam);
  }
  std::optional<int32_t> CreateControls() {
    value_ = ::CreateWindowExW(
        WS_EX_CLIENTEDGE, L"STATIC", characters_.data(),
        WS_CHILD | WS_VISIBLE | SS_LEFT, 24, 24, 500, 170, window_, nullptr,
        ::GetModuleHandleW(nullptr), nullptr);
    if (value_ == nullptr) {
      return kRevealValueControlFailureCode;
    }
    dismiss_button_ = ::CreateWindowExW(
        0, L"BUTTON", configuration_.dismiss_label.c_str(),
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON, 418, 214, 106,
        32, window_,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(kConfirmId)),
        ::GetModuleHandleW(nullptr), nullptr);
    return dismiss_button_ == nullptr
               ? std::optional<int32_t>(kRevealDismissControlFailureCode)
               : std::nullopt;
  }
  void RunMessageLoop() {
    MSG message{};
    while (!done_ && ::GetMessageW(&message, nullptr, 0, 0) > 0) {
      if (!::IsDialogMessageW(window_, &message)) {
        ::TranslateMessage(&message);
        ::DispatchMessageW(&message);
      }
    }
  }
  void Finish(const char* status) {
    outcome_.status = status;
    Complete();
  }
  void Complete() {
    if (done_) {
      return;
    }
    done_ = true;
    SecureDisplayGuard::UnregisterBoundaryObserver(this);
    SecureDisplayGuard::UnregisterWindow(window_);
    if (timer_ != 0 && window_ != nullptr) {
      ::KillTimer(window_, timer_);
      timer_ = 0;
    }
    if (value_ != nullptr) {
      ::SetWindowTextW(value_, L"");
      value_ = nullptr;
    }
    dismiss_button_ = nullptr;
    if (!characters_.empty()) {
      ::SecureZeroMemory(characters_.data(),
                         characters_.size() * sizeof(wchar_t));
      characters_.clear();
    }
    if (window_ != nullptr) {
      ::DestroyWindow(window_);
      window_ = nullptr;
    }
  }
  HWND owner_ = nullptr;
  HWND focus_target_ = nullptr;
  HWND window_ = nullptr;
  HWND value_ = nullptr;
  HWND dismiss_button_ = nullptr;
  UINT_PTR timer_ = 0;
  RevealConfiguration configuration_;
  std::vector<wchar_t> characters_;
  ActionOutcome outcome_{"cancelled"};
  bool done_ = false;
};
bool IsProtocolVersionOnlyRequestValid(
    const flutter::EncodableValue* arguments) {
  const auto map = AsMap(arguments);
  return map != nullptr && map->size() == 1 &&
         ExactInteger(Find(*map, "protocolVersion")) == kProtocolVersion;
}
struct SensitiveWindowCloseContext {
  HWND owner = nullptr;
};
BOOL CALLBACK CloseSensitiveWindow(HWND window, LPARAM raw_context) {
  auto* context = reinterpret_cast<SensitiveWindowCloseContext*>(raw_context);
  if (context == nullptr || ::GetWindow(window, GW_OWNER) != context->owner) {
    return TRUE;
  }
  std::array<wchar_t, 64> class_name{};
  if (::GetClassNameW(window, class_name.data(),
                      static_cast<int>(class_name.size())) <= 0) {
    return TRUE;
  }
  if (::lstrcmpW(class_name.data(), kPromptWindowClass) == 0 ||
      ::lstrcmpW(class_name.data(), kRevealWindowClass) == 0 ||
      ::lstrcmpW(class_name.data(), kSecureCommunicationRevealWindowClass) == 0) {
    ::SendMessageW(window, WM_CLOSE, 0, 0);
  }
  return TRUE;
}
void CloseOwnedSensitiveWindow(HWND owner) {
  SensitiveWindowCloseContext context{owner};
  ::EnumThreadWindows(::GetCurrentThreadId(), &CloseSensitiveWindow,
                      reinterpret_cast<LPARAM>(&context));
}
std::optional<bool> DecodeHighRiskBoundaryMode(
    const flutter::EncodableValue* arguments) {
  static const std::vector<std::string> keys = {"protocolVersion",
                                                "highRiskMode"};
  const auto map = AsMap(arguments);
  if (map == nullptr || !HasExactKeys(*map, keys) ||
      ExactInteger(Find(*map, "protocolVersion")) != kProtocolVersion) {
    return std::nullopt;
  }
  const auto high_risk = std::get_if<bool>(Find(*map, "highRiskMode"));
  return high_risk == nullptr ? std::nullopt
                              : std::optional<bool>(*high_risk);
}
}  // namespace
SecureSecretChannel::SecureSecretChannel(flutter::BinaryMessenger* messenger,
                                         HWND owner, HWND focus_target,
                                         SecureClipboardLease& clipboard_lease)
    : owner_(owner),
      focus_target_(focus_target),
      clipboard_lease_(clipboard_lease),
      channel_(
          std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
              messenger, kChannelName,
              &flutter::StandardMethodCodec::GetInstance())) {
  if (!SecureDisplayGuard::RegisterBoundaryObserver(this,
                                                     &OnSecurityBoundary)) {
    boundary_configuration_valid_ = false;
    configuration_failure_ = BoundaryFailure::kConfigurationRejected;
    configuration_failure_code_ = ERROR_NOT_READY;
    SecureDisplayGuard::NotifySecurityBoundary(SecurityBoundaryKind::kHard);
  }
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                  result) {
        if (call.method_name() == "configureSecurityBoundary") {
          ConfigureSecurityBoundary(call.arguments());
          result->Success(
              flutter::EncodableValue(EncodeSecurityBoundaryState()));
          return;
        }
        if (call.method_name() == "getCapabilities") {
          result->Success(flutter::EncodableValue(
              Capabilities(IsProtocolVersionOnlyRequestValid(call.arguments()) &&
                           CanStartSensitiveAction())));
          return;
        }
        if (call.method_name() == "promptCredential" ||
            call.method_name() == "promptPayloadCredential") {
          const bool allow_system_ime =
              call.method_name() == "promptPayloadCredential";
          const PromptInputMode input_mode =
              allow_system_ime ? PromptInputMode::kNaturalLanguagePayload
                               : PromptInputMode::kCredential;
          const bool prompt_allowed = allow_system_ime
                                          ? CanStartSystemImePayloadPrompt()
                                          : CanStartPlatformNativePrompt();
          if (sensitive_action_active_ || !prompt_allowed) {
            result->Success(flutter::EncodableValue(
                EncodeOutcome(PromptOutcome{sensitive_action_active_
                                                ? "busy"
                                                : "unavailable"})));
            return;
          }
          const auto configuration =
              DecodePrompt(call.arguments(), allow_system_ime);
          sensitive_action_active_ = true;
          const PromptOutcome outcome = configuration
                                             ? SecurePromptWindow(
                                                   owner_, focus_target_,
                                                   input_mode,
                                                    *configuration)
                                                    .Run()
                                             : PromptOutcome{"unavailable"};
          sensitive_action_active_ = false;
          result->Success(flutter::EncodableValue(EncodeOutcome(outcome)));
          return;
        }
        if (call.method_name() == "revealCredential" || call.method_name() == "revealCommunicationMessage") {
          if (sensitive_action_active_ || !CanStartSensitiveAction()) {
            result->Success(flutter::EncodableValue(
                EncodeAction(ActionOutcome{sensitive_action_active_
                                               ? "busy"
                                               : "unavailable"})));
            return;
          }
          const auto configuration = DecodeReveal(call.arguments());
          if (!configuration) {
            result->Success(flutter::EncodableValue(
                EncodeAction(ActionOutcome{"unavailable",
                                           kRevealDecodeFailureCode})));
            return;
          }
          sensitive_action_active_ = true;
          if (call.method_name() == "revealCommunicationMessage") {
            const auto status = RevealSecureCommunicationMessage(owner_, configuration->handle,
                configuration->title, configuration->dismiss_label, configuration->ttl_seconds);
            sensitive_action_active_ = false;
            result->Success(flutter::EncodableValue(EncodeAction(ActionOutcome{status})));
            return;
          }
          std::vector<wchar_t> characters;
          const int32_t status =
              ReadCredential(configuration->handle, &characters);
          const ActionOutcome outcome =
              status == 0
                   ? SecureRevealWindow(owner_, focus_target_, *configuration,
                                        std::move(characters))
                         .Run()
                   : ActionOutcome{"invalid", status};
          sensitive_action_active_ = false;
          result->Success(flutter::EncodableValue(EncodeAction(outcome)));
          return;
        }
        if (call.method_name() == "cancelActiveSensitiveAction") {
          ActionOutcome outcome{"invalid"};
          if (IsProtocolVersionOnlyRequestValid(call.arguments())) {
            CloseOwnedSensitiveWindow(owner_);
            outcome.status = "completed";
          }
          result->Success(flutter::EncodableValue(EncodeAction(outcome)));
          return;
        }
        if (call.method_name() == "copyCredentialToClipboard") {
          if (sensitive_action_active_ || !CanStartSensitiveAction()) {
            result->Success(flutter::EncodableValue(
                EncodeAction(ActionOutcome{sensitive_action_active_
                                               ? "busy"
                                               : "unavailable"})));
            return;
          }
          const auto configuration = DecodeClipboard(call.arguments());
          if (!configuration) {
            result->Success(flutter::EncodableValue(
                EncodeAction(ActionOutcome{"unavailable"})));
            return;
          }
          sensitive_action_active_ = true;
          std::vector<wchar_t> characters;
          const int32_t status =
              ReadCredential(configuration->handle, &characters);
          SecureClipboardWriteOutcome clipboard_outcome;
          if (status == 0 && characters.size() > 1) {
            clipboard_outcome = clipboard_lease_.Write(
                characters.data(), characters.size() - 1,
                configuration->ttl_seconds, true);
            if (!clipboard_outcome.ownership_id.empty()) {
              clipboard_ownership_id_ = clipboard_outcome.ownership_id;
            }
          }
          if (!characters.empty()) {
            ::SecureZeroMemory(characters.data(),
                               characters.size() * sizeof(wchar_t));
          }
          const auto disposition =
              clipboard_lease_.FinishCredentialWrite(clipboard_outcome);
          ActionOutcome outcome{"invalid"};
          if (disposition == SecureClipboardWriteStatus::kWritten) {
            outcome.status = "completed";
          } else if (disposition == SecureClipboardWriteStatus::kIndeterminate) {
            outcome.status = "clipboardUnconfirmed";
          } else if (status != 0) {
            outcome.native_code = status;
          }
          sensitive_action_active_ = false;
          result->Success(flutter::EncodableValue(EncodeAction(outcome)));
          return;
        }
        if (call.method_name() == "pasteCredential") {
          if (sensitive_action_active_ || !CanStartSensitiveAction()) {
            result->Success(flutter::EncodableValue(
                EncodePaste(PasteOutcome{sensitive_action_active_
                                             ? "busy"
                                             : "unavailable"})));
            return;
          }
          const auto configuration = DecodePaste(call.arguments());
          if (!configuration) {
            result->Success(flutter::EncodableValue(
                EncodePaste(PasteOutcome{"unavailable"})));
            return;
          }
          sensitive_action_active_ = true;
          const PasteOutcome outcome = PasteClipboard(*configuration, owner_);
          sensitive_action_active_ = false;
          result->Success(flutter::EncodableValue(EncodePaste(outcome)));
          return;
        }
        if (call.method_name() == "clearOwnedClipboard") {
          ActionOutcome outcome{"invalid"};
          if (IsProtocolVersionOnlyRequestValid(call.arguments())) {
            ClearCredentialClipboard();
            outcome.status = "completed";
          }
          result->Success(flutter::EncodableValue(EncodeAction(outcome)));
          return;
        }
        result->NotImplemented();
      });
}
SecureSecretChannel::~SecureSecretChannel() {
  SecureDisplayGuard::UnregisterBoundaryObserver(this);
  ClearCredentialClipboard();
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
}
void SecureSecretChannel::ClearCredentialClipboard() noexcept {
  if (clipboard_ownership_id_.empty()) {
    return;
  }
  clipboard_lease_.ClearOwned(clipboard_ownership_id_);
  clipboard_ownership_id_.clear();
}
void SecureSecretChannel::PublishSecurityBoundary(
    SecurityBoundaryKind kind) noexcept {
  const bool escalates =
      latest_boundary_kind_ == SecurityBoundaryKind::kSoft &&
      kind == SecurityBoundaryKind::kHard;
  if (!latest_boundary_kind_ || escalates) {
    if (!latest_boundary_kind_) {
      boundary_generation_ += 1;
    }
    latest_boundary_kind_ = kind;
  }
  SendSecurityBoundaryState();
}
void SecureSecretChannel::SendSecurityBoundaryState() noexcept {
  if (!channel_ ||
      (!high_risk_mode_.has_value() && boundary_configuration_valid_)) {
    return;
  }
  channel_->InvokeMethod(
      "securityBoundary",
      std::make_unique<flutter::EncodableValue>(
          EncodeSecurityBoundaryState()));
}
bool SecureSecretChannel::ConfigureSecurityBoundary(
    const flutter::EncodableValue* arguments) noexcept {
  const auto requested_mode = DecodeHighRiskBoundaryMode(arguments);
  if (!requested_mode) {
    boundary_configuration_valid_ = false;
    configuration_failure_ = BoundaryFailure::kConfigurationRejected;
    configuration_failure_code_ = ERROR_INVALID_DATA;
    return false;
  }
  if (high_risk_mode_ && *high_risk_mode_ != *requested_mode) {
    boundary_configuration_valid_ = false;
    configuration_failure_ = BoundaryFailure::kConfigurationRejected;
    configuration_failure_code_ = ERROR_INVALID_STATE;
    return false;
  }
  if (!high_risk_mode_) {
    high_risk_mode_ = *requested_mode;
  }
  if (*requested_mode &&
      !SecureDisplayGuard::HasSessionNotificationRegistration()) {
    boundary_configuration_valid_ = false;
    configuration_failure_ =
        BoundaryFailure::kSessionNotificationsUnavailable;
    configuration_failure_code_ =
        SecureDisplayGuard::SessionNotificationFailureCode();
  } else if (*requested_mode && !CoreApi().Load()) {
    boundary_configuration_valid_ = false;
    configuration_failure_ = BoundaryFailure::kNativeCoreIntegrity;
    configuration_failure_code_ = CoreApi().last_error();
  }
  return boundary_configuration_valid_;
}
flutter::EncodableMap SecureSecretChannel::EncodeSecurityBoundaryState() const {
  const char* boundary_kind = "none";
  if (latest_boundary_kind_ == SecurityBoundaryKind::kSoft) {
    boundary_kind = "soft";
  } else if (latest_boundary_kind_ == SecurityBoundaryKind::kHard) {
    boundary_kind = "hard";
  }
  const BoundaryFailure failure = CurrentBoundaryFailure();
  const char* failure_reason = "none";
  switch (failure) {
    case BoundaryFailure::kNone:
      break;
    case BoundaryFailure::kConfigurationRejected:
      failure_reason = "configurationRejected";
      break;
    case BoundaryFailure::kHostInactive:
      failure_reason = "hostInactive";
      break;
    case BoundaryFailure::kDisplayProtectionUnavailable:
      failure_reason = "displayProtectionUnavailable";
      break;
    case BoundaryFailure::kRemoteSession:
      failure_reason = "remoteSession";
      break;
    case BoundaryFailure::kSessionNotificationsUnavailable:
      failure_reason = "sessionNotificationsUnavailable";
      break;
    case BoundaryFailure::kNativeCoreIntegrity:
      failure_reason = "nativeCoreIntegrity";
      break;
  }
  const auto failure_code = BoundaryFailureCode(failure);
  return {{flutter::EncodableValue("protocolVersion"),
           flutter::EncodableValue(kProtocolVersion)},
          {flutter::EncodableValue("generation"),
           flutter::EncodableValue(boundary_generation_)},
          {flutter::EncodableValue("sensitiveSurfaceAllowed"),
           flutter::EncodableValue(failure == BoundaryFailure::kNone)},
          {flutter::EncodableValue("boundaryKind"),
           flutter::EncodableValue(boundary_kind)},
          {flutter::EncodableValue("failureReason"),
           flutter::EncodableValue(failure_reason)},
          {flutter::EncodableValue("nativeCode"),
           failure_code ? flutter::EncodableValue(*failure_code)
                        : flutter::EncodableValue()}};
}
SecureSecretChannel::BoundaryFailure
SecureSecretChannel::CurrentBoundaryFailure() const noexcept {
  if (!boundary_configuration_valid_) {
    return configuration_failure_ == BoundaryFailure::kNone
               ? BoundaryFailure::kConfigurationRejected
               : configuration_failure_;
  }
  if (!high_risk_mode_) {
    return BoundaryFailure::kConfigurationRejected;
  }
  if (!SecureDisplayGuard::IsCachedHealthy() || owner_ == nullptr ||
      !::IsWindow(owner_)) {
    return BoundaryFailure::kDisplayProtectionUnavailable;
  }
  if (!host_active_) {
    return BoundaryFailure::kHostInactive;
  }
  if (*high_risk_mode_ &&
      !SecureDisplayGuard::HasSessionNotificationRegistration()) {
    return BoundaryFailure::kSessionNotificationsUnavailable;
  }
  if (*high_risk_mode_ && ::GetSystemMetrics(SM_REMOTESESSION) != 0) {
    return BoundaryFailure::kRemoteSession;
  }
  return BoundaryFailure::kNone;
}
std::optional<int64_t> SecureSecretChannel::BoundaryFailureCode(
    BoundaryFailure failure) const noexcept {
  DWORD code = ERROR_SUCCESS;
  if (failure == BoundaryFailure::kConfigurationRejected ||
      failure == BoundaryFailure::kNativeCoreIntegrity ||
      failure == BoundaryFailure::kSessionNotificationsUnavailable) {
    if (configuration_failure_code_) {
      return configuration_failure_code_;
    }
  }
  if (failure == BoundaryFailure::kDisplayProtectionUnavailable) {
    code = SecureDisplayGuard::LastFailureCode();
  } else if (failure == BoundaryFailure::kSessionNotificationsUnavailable) {
    code = SecureDisplayGuard::SessionNotificationFailureCode();
  }
  return code == ERROR_SUCCESS
             ? std::nullopt
             : std::optional<int64_t>(static_cast<int64_t>(code));
}
bool SecureSecretChannel::IsSensitiveSurfaceAllowedWithoutVerification()
    const noexcept {
  return CurrentBoundaryFailure() == BoundaryFailure::kNone;
}
bool SecureSecretChannel::CanStartSensitiveAction() const noexcept {
  return IsSensitiveSurfaceAllowedWithoutVerification() &&
         SecureDisplayGuard::VerifyWindow(owner_);
}
bool SecureSecretChannel::CanStartPlatformNativePrompt() const noexcept {
  return high_risk_mode_ && !*high_risk_mode_ && CanStartSensitiveAction();
}
bool SecureSecretChannel::CanStartSystemImePayloadPrompt() const noexcept {
  return high_risk_mode_.has_value() && CanStartSensitiveAction();
}
