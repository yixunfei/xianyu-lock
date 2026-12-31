#include "secure_communication_pairing_window.h"

#include <imm.h>
#include <windowsx.h>
#include <algorithm>
#include <string_view>
#include <utility>

#include "secure_communication_pairing_native.h"
#include "win32_window.h"

namespace {
constexpr wchar_t kClass[] = L"CVT_NATIVE_PAIRING_V1";
constexpr wchar_t kDigits[] = L"0123456789ABCDEF";

bool LocalInputDesktop() noexcept {
  if (::GetSystemMetrics(SM_REMOTESESSION) != 0) return false;
  const HDESK desktop = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
  if (desktop == nullptr) return false;
  std::array<wchar_t, 64> name{};
  DWORD needed = 0;
  const bool valid = ::GetUserObjectInformationW(desktop, UOI_NAME, name.data(),
      static_cast<DWORD>(sizeof(name)), &needed) && ::lstrcmpW(name.data(), L"Default") == 0;
  ::CloseDesktop(desktop);
  return valid;
}

bool NoAssistiveInput() noexcept {
  BOOL reader = TRUE;
  return ::SystemParametersInfoW(SPI_GETSCREENREADER, 0, &reader, 0) && !reader;
}

bool ForegroundOwnedBy(HWND owner) noexcept {
  for (HWND current = ::GetForegroundWindow(); current != nullptr;
       current = ::GetWindow(current, GW_OWNER)) {
    if (current == owner) return true;
  }
  return false;
}

std::array<wchar_t, 40> FormatCode(const std::array<uint8_t, 16>& code, size_t digits) {
  std::array<wchar_t, 40> output{};
  size_t cursor = 0;
  for (size_t index = 0; index < digits; ++index) {
    if (index != 0 && index % 4 == 0) output[cursor++] = L' ';
    const uint8_t byte = code[index / 2];
    output[cursor++] = kDigits[index % 2 == 0 ? byte >> 4 : byte & 15];
  }
  return output;
}
}  // namespace

bool SecureCommunicationPairingEnvironment(HWND owner) noexcept {
  return owner != nullptr && ::IsWindow(owner) && ::IsWindowVisible(owner) &&
      !::IsIconic(owner) && ForegroundOwnedBy(owner) && LocalInputDesktop() &&
      NoAssistiveInput() && SecureDisplayGuard::HasSessionNotificationRegistration() &&
      SecureDisplayGuard::VerifyWindow(owner);
}

SecureCommunicationPairingWindow::SecureCommunicationPairingWindow(
    HWND owner, uint64_t handle, std::array<uint8_t, 16> local_code, Completion completion)
    : owner_(owner), focus_(owner), handle_(handle), local_code_(local_code), completion_(std::move(completion)) {}

SecureCommunicationPairingWindow::~SecureCommunicationPairingWindow() { Cancel(); }

void SecureCommunicationPairingWindow::Show() {
  if (finished_ || !SecureCommunicationPairingEnvironment(owner_)) {
    Finish("unavailable");
    return;
  }
  WNDCLASSW cls{};
  cls.lpfnWndProc = WindowProcedure;
  cls.hInstance = ::GetModuleHandleW(nullptr);
  cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
  cls.lpszClassName = kClass;
  if (::RegisterClassW(&cls) == 0 && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
    Finish("unavailable");
    return;
  }
  scale_ = static_cast<double>(::GetDpiForWindow(owner_)) / 96.0;
  RECT owner_rect{};
  ::GetWindowRect(owner_, &owner_rect);
  RECT bounds{0, 0, static_cast<LONG>(480 * scale_), static_cast<LONG>(535 * scale_)};
  MONITORINFO monitor{};
  monitor.cbSize = sizeof(monitor);
  if (!::GetMonitorInfoW(::MonitorFromWindow(owner_, MONITOR_DEFAULTTONEAREST), &monitor)) {
    Finish("unavailable");
    return;
  }
  constexpr DWORD style = WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VSCROLL;
  ::AdjustWindowRectExForDpi(&bounds, style, FALSE, WS_EX_DLGMODALFRAME, ::GetDpiForWindow(owner_));
  const RECT work = monitor.rcWork;
  const LONG width = std::min(bounds.right - bounds.left +
      ::GetSystemMetricsForDpi(SM_CXVSCROLL, ::GetDpiForWindow(owner_)), work.right - work.left);
  const LONG height = std::min(bounds.bottom - bounds.top, work.bottom - work.top);
  const LONG left = std::clamp(owner_rect.left + 20, work.left, work.right - width);
  const LONG top = std::clamp(owner_rect.top + 20, work.top, work.bottom - height);
  window_ = ::CreateWindowExW(WS_EX_DLGMODALFRAME, kClass, L"Trusted pairing",
      style, left, top, width, height, owner_, nullptr, cls.hInstance, this);
  if (window_ == nullptr || !SecureDisplayGuard::RegisterWindow(window_)) {
    Finish("unavailable");
    return;
  }
  RECT client{};
  ::GetClientRect(window_, &client);
  if (client.right <= 0 || client.bottom <= 0) { Finish("unavailable"); return; }
  scale_ = std::min(scale_, client.right / 480.0);
  const int content = static_cast<int>(535 * scale_);
  max_scroll_ = std::max(0, content - static_cast<int>(client.bottom));
  SCROLLINFO info{sizeof(SCROLLINFO), SIF_RANGE | SIF_PAGE | SIF_POS, 0,
      content - 1, static_cast<UINT>(client.bottom), 0, 0};
  ::SetScrollInfo(window_, SB_VERT, &info, TRUE);
  ::ImmAssociateContextEx(window_, nullptr, 0);
  started_ = ::GetTickCount64();
  if (::SetTimer(window_, 1, 100, nullptr) == 0) { Finish("unavailable"); return; }
  ::ShowWindow(window_, SW_SHOW);
  ::SetForegroundWindow(window_);
  ::SetFocus(window_);
  // Move focus into the owned blank window before disabling the owner, so
  // the transition does not revoke the newly created confirmation receipt.
  ::EnableWindow(owner_, FALSE);
}

bool SecureCommunicationPairingWindow::Check() noexcept {
  return !finished_ && window_ != nullptr && ::GetForegroundWindow() == window_ &&
      ::GetTickCount64() - started_ < 120000 &&
      SecureCommunicationPairingEnvironment(owner_) &&
      SecureDisplayGuard::VerifyWindow(window_);
}

void SecureCommunicationPairingWindow::Cancel() { Finish("cancelled"); }

void SecureCommunicationPairingWindow::Finish(const char* status) {
  if (finished_) return;
  finished_ = true;
  admitted_ = false;
  const bool confirmed = std::string_view(status) == "completed";
  const uint64_t proof = confirmed ? handle_ : 0;
  if (!confirmed) SecureCommunicationPairingNative::Instance().Destroy(handle_);
  handle_ = 0;
  ::SecureZeroMemory(local_code_.data(), local_code_.size());
  ::SecureZeroMemory(entered_.data(), entered_.size());
  focus_.Restore(window_);
  if (window_ != nullptr) {
    const HWND window = window_;
    window_ = nullptr;
    ::KillTimer(window, 1);
    ::ShowWindow(window, SW_HIDE);
    SecureDisplayGuard::UnregisterWindow(window);
    ::DestroyWindow(window);
  }
  if (completion_) completion_(status, proof);
}

void SecureCommunicationPairingWindow::Paint() {
  const HWND window = window_;
  PAINTSTRUCT paint{};
  const HDC dc = ::BeginPaint(window, &paint);
  RECT client{};
  ::GetClientRect(window_, &client);
  ::FillRect(dc, &client, ::GetSysColorBrush(COLOR_WINDOW));
  if (admitted_ && Check()) {
    ::SetViewportOrgEx(dc, 0, -scroll_, nullptr);
    const HFONT font = ::CreateFontW(static_cast<int>(-18 * scale_), 0, 0, 0,
        FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY,
        FIXED_PITCH, L"Consolas");
    const HGDIOBJ previous = ::SelectObject(dc, font);
    ::SetBkMode(dc, TRANSPARENT);
    ::SetTextColor(dc, ::GetSysColor(COLOR_WINDOWTEXT));
    const auto text = [&](int x, int y, const wchar_t* value) {
      ::TextOutW(dc, static_cast<int>(x * scale_), static_cast<int>(y * scale_), value, ::lstrlenW(value));
    };
    text(24, 22, L"Local safety code");
    auto local = FormatCode(local_code_, 32);
    text(24, 55, local.data());
    text(24, 105, L"Peer safety code");
    auto entered = FormatCode(entered_, digits_);
    text(24, 138, entered.data());
    for (int i = 0; i < 16; ++i) {
      const int x = 24 + (i % 4) * 108;
      const int y = 192 + (i / 4) * 54;
      ::Rectangle(dc, static_cast<int>(x * scale_), static_cast<int>(y * scale_),
          static_cast<int>((x + 98) * scale_), static_cast<int>((y + 44) * scale_));
      const wchar_t digit[] = {kDigits[i], 0};
      text(x + 42, y + 12, digit);
    }
    text(24, 430, L"Backspace");
    text(260, 430, L"Confirm pairing");
    text(24, 488, L"Cancel");
    if (focused_ >= 0) {
      RECT focus = ControlRect(focused_);
      ::InflateRect(&focus, -3, -3);
      ::DrawFocusRect(dc, &focus);
    }
    ::SetViewportOrgEx(dc, 0, 0, nullptr);
    ::SecureZeroMemory(local.data(), sizeof(local));
    ::SecureZeroMemory(entered.data(), sizeof(entered));
    ::SelectObject(dc, previous);
    if (font != nullptr) ::DeleteObject(font);
  }
  ::EndPaint(window, &paint);
}

RECT SecureCommunicationPairingWindow::ControlRect(int index) const {
  RECT box{};
  if (index < 16) {
    const int left = 24 + (index % 4) * 108;
    const int top = 192 + (index / 4) * 54;
    box = {left, top, left + 98, top + 44};
  } else if (index == 16) box = {24, 420, 225, 466};
  else if (index == 17) box = {250, 420, 456, 466};
  else box = {24, 480, 180, 530};
  return {static_cast<LONG>(box.left * scale_), static_cast<LONG>(box.top * scale_),
          static_cast<LONG>(box.right * scale_), static_cast<LONG>(box.bottom * scale_)};
}

void SecureCommunicationPairingWindow::Scroll(int offset) {
  scroll_ = std::clamp(scroll_ + offset, 0, max_scroll_);
  ::SetScrollPos(window_, SB_VERT, scroll_, TRUE);
  ::InvalidateRect(window_, nullptr, TRUE);
}

void SecureCommunicationPairingWindow::Key(WPARAM key) {
  if (key == VK_ESCAPE) { Cancel(); return; }
  if (!admitted_ || !Check()) return;
  RECT client{};
  ::GetClientRect(window_, &client);
  if (key == VK_TAB) {
    const bool reverse = (::GetKeyState(VK_SHIFT) & 0x8000) != 0;
    focused_ = (focused_ < 0) ? (reverse ? 18 : 0) : (focused_ + (reverse ? 18 : 1)) % 19;
    const RECT box = ControlRect(focused_);
    Scroll(box.top < scroll_ ? box.top - scroll_ :
        std::max(0L, box.bottom - client.bottom - scroll_));
  } else if (key == VK_PRIOR || key == VK_NEXT || key == VK_UP || key == VK_DOWN) {
    focused_ = -1;
    Scroll(key == VK_PRIOR ? -client.bottom : key == VK_NEXT ? client.bottom : key == VK_UP ? -32 : 32);
  } else if (key == VK_BACK) {
    Activate(16);
  } else if ((key == VK_RETURN || key == VK_SPACE) && focused_ >= 0) {
    const RECT box = ControlRect(focused_);
    if (box.top >= scroll_ && box.bottom <= scroll_ + client.bottom) Activate(focused_);
  }
}

void SecureCommunicationPairingWindow::Click(int x, int y) {
  for (int index = 0; index < 19; ++index) {
    const RECT box = ControlRect(index);
    if (::PtInRect(&box, POINT{x, y + scroll_})) {
      focused_ = index;
      Activate(index);
      return;
    }
  }
}

void SecureCommunicationPairingWindow::Activate(int index) {
  if (!admitted_ || !Check()) { Finish("unavailable"); return; }
  if (index >= 0 && index < 16 && digits_ < 32) {
    const auto digit = static_cast<uint8_t>(index);
    if (digits_ % 2 == 0) entered_[digits_ / 2] = static_cast<uint8_t>(digit << 4);
    else entered_[digits_ / 2] |= digit;
    ++digits_;
  } else if (index == 16 && digits_ > 0) {
    --digits_;
    entered_[digits_ / 2] &= digits_ % 2 == 0 ? 0 : 0xf0;
  } else if (index == 17 && digits_ == 32) {
    const bool confirmed = SecureCommunicationPairingNative::Instance().Confirm(handle_, entered_);
    if (!Check()) { Finish("unavailable"); return; }
    Finish(confirmed ? "completed" : "mismatch");
    return;
  } else if (index == 18) { Cancel(); return; }
  ::InvalidateRect(window_, nullptr, TRUE);
}

LRESULT CALLBACK SecureCommunicationPairingWindow::WindowProcedure(
    HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
  auto* state = reinterpret_cast<SecureCommunicationPairingWindow*>(::GetWindowLongPtrW(window, GWLP_USERDATA));
  if (message == WM_NCCREATE) {
    state = static_cast<SecureCommunicationPairingWindow*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
    ::SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
  }
  if (state == nullptr || state->finished_) return ::DefWindowProcW(window, message, wparam, lparam);
  switch (message) {
    case WM_GETOBJECT: case WM_GETTEXT: case WM_GETTEXTLENGTH:
    case WM_COPY: case WM_CUT: case WM_PASTE: case WM_PRINT: case WM_PRINTCLIENT:
      return 0;
    case WM_INPUTLANGCHANGE: case WM_SETTINGCHANGE: case WM_IME_STARTCOMPOSITION:
    case WM_WTSSESSION_CHANGE: case WM_DISPLAYCHANGE: case WM_DPICHANGED:
      state->Finish("unavailable"); return 0;
    case WM_ACTIVATEAPP:
      if (wparam == FALSE) state->Finish("unavailable");
      return 0;
    case WM_ACTIVATE:
      if (LOWORD(wparam) == WA_INACTIVE) state->Finish("unavailable");
      return 0;
    case WM_TIMER:
      if (!state->Check()) { state->Finish("unavailable"); return 0; }
      if (!state->admitted_) { state->admitted_ = true; ::InvalidateRect(window, nullptr, TRUE); }
      return 0;
    case WM_PAINT: state->Paint(); return 0;
    case WM_LBUTTONUP:
      state->Click(GET_X_LPARAM(lparam), GET_Y_LPARAM(lparam)); return 0;
    case WM_CLOSE: state->Cancel(); return 0;
    case WM_KEYDOWN:
      if ((lparam & (1LL << 30)) == 0 || (wparam != VK_RETURN && wparam != VK_SPACE))
        state->Key(wparam);
      return 0;
    case WM_MOUSEWHEEL:
      state->focused_ = -1;
      state->wheel_remainder_ -= GET_WHEEL_DELTA_WPARAM(wparam) * 60;
      state->Scroll(state->wheel_remainder_ / WHEEL_DELTA);
      state->wheel_remainder_ %= WHEEL_DELTA;
      return 0;
    case WM_VSCROLL: {
      SCROLLINFO info{sizeof(SCROLLINFO), SIF_TRACKPOS | SIF_PAGE};
      if (!::GetScrollInfo(window, SB_VERT, &info)) return 0;
      state->focused_ = -1;
      switch (LOWORD(wparam)) {
        case SB_LINEUP: state->Scroll(-32); break;
        case SB_LINEDOWN: state->Scroll(32); break;
        case SB_PAGEUP: state->Scroll(-static_cast<int>(info.nPage)); break;
        case SB_PAGEDOWN: state->Scroll(static_cast<int>(info.nPage)); break;
        case SB_THUMBTRACK: case SB_THUMBPOSITION:
          state->Scroll(info.nTrackPos - state->scroll_); break;
      }
    }
      return 0;
    case WM_CHAR: case WM_IME_CHAR: case WM_IME_COMPOSITION: return 0;
  }
  return ::DefWindowProcW(window, message, wparam, lparam);
}
