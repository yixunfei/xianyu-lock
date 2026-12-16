#include "reveal_tests.h"
#include <array>
#include <stdexcept>
#include "secure_communication_reveal_window.h"
#include "secure_secret_native_core.h"
#include "secure_communication_text_layout.h"

namespace {
struct Observation {
  UINT event;
  bool checked = false;
  bool valid = false;
};
Observation* active = nullptr;

void CALLBACK Observe(HWND, UINT, UINT_PTR timer, DWORD) {
  const HWND window = ::FindWindowW(L"CVT_COMMUNICATION_REVEAL_V1", nullptr);
  if (!window || !active) return;
  ::KillTimer(nullptr, timer);
  DWORD affinity = 0;
  std::array<wchar_t, 128> text{};
  active->checked = true;
  active->valid = ::IsWindowVisible(window) && ::GetForegroundWindow() == window &&
      ::GetWindowDisplayAffinity(window, &affinity) && affinity == 0x11 &&
      ::SendMessageW(window, WM_GETTEXT, text.size(), reinterpret_cast<LPARAM>(text.data())) == 0 &&
      ::SendMessageW(window, WM_GETTEXTLENGTH, 0, 0) == 0 &&
      ::SendMessageW(window, WM_GETOBJECT, 0, OBJID_CLIENT) == 0;
  if (active->event == WM_KEYDOWN) ::SendMessageW(window, WM_KEYDOWN, VK_RETURN, 0);
  else if (active->event != 0) ::SendMessageW(window, active->event, 0, 0);
}

void Verify(HWND owner, HWND content, uint64_t source, UINT event, const char* expected) {
  ::SetForegroundWindow(owner);
  ::SetFocus(content);
  Observation observation{event};
  active = &observation;
  const UINT_PTR timer = ::SetTimer(nullptr, 0, 350, Observe);
  if (!timer) throw std::runtime_error("reveal observation timer unavailable");
  const auto status = RevealSecureCommunicationMessage(owner, source, L"Protected message verification", L"Close", 1);
  ::KillTimer(nullptr, timer);
  active = nullptr;
  if (!observation.checked || !observation.valid || status != expected ||
      ::FindWindowW(L"CVT_COMMUNICATION_REVEAL_V1", nullptr) || ::GetFocus() != content) {
    throw std::runtime_error("protected reveal lifecycle failed: status=" + status +
        " event=" + std::to_string(event) + " checked=" + std::to_string(observation.checked) +
        " valid=" + std::to_string(observation.valid));
  }
  size_t length = 0;
  if (CoreApi().credential_utf16_length(source, &length) != 0 || length == 0) {
    throw std::runtime_error("reveal consumed the caller-owned source");
  }
}
}  // namespace

void VerifyCommunicationReveal(HWND owner) {
  const HWND content = ::CreateWindowExW(0, L"STATIC", L"", WS_CHILD | WS_VISIBLE,
      0, 0, 10, 10, owner, nullptr, ::GetModuleHandleW(nullptr), nullptr);
  if (!content) throw std::runtime_error("reveal focus target unavailable");
  const HDC dc = ::GetDC(owner);
  const std::wstring unbroken(64, L'f');
  TEXTMETRICW metrics{};
  ::GetTextMetricsW(dc, &metrics);
  const int height = LayoutCommunicationText(dc, unbroken.data(), unbroken.size(), {0, 0, 180, 200}, false);
  ::ReleaseDC(owner, dc);
  if (height <= metrics.tmHeight) throw std::runtime_error("long invitation key did not wrap");
  auto& core = CoreApi();
  if (!core.Load()) throw std::runtime_error("credential core unavailable");
  const std::wstring sample = L"Native protected communication verification";
  uint64_t source = 0;
  uint8_t protection = 0;
  if (core.create_credential(reinterpret_cast<const uint16_t*>(sample.data()), sample.size(),
      1024, &source, &protection) != 0 || protection != 1) {
    if (source) core.destroy_secret(source);
    throw std::runtime_error("locked source unavailable");
  }
  try {
    Verify(owner, content, source, WM_KEYDOWN, "completed");
    Verify(owner, content, source, 0, "completed");
    Verify(owner, content, source, WM_SETTINGCHANGE, "cancelled");
    Verify(owner, content, source, WM_ACTIVATEAPP, "cancelled");
    Verify(owner, content, source, WM_INPUTLANGCHANGE, "cancelled");
    Verify(owner, content, source, WM_CLOSE, "cancelled");
  } catch (...) {
    core.destroy_secret(source);
    ::DestroyWindow(content);
    throw;
  }
  ::DestroyWindow(content);
  if (core.destroy_secret(source) != 0) throw std::runtime_error("source cleanup failed");
}
