#include "secure_communication_reveal_window.h"

#include <imm.h>
#include <windowsx.h>
#include <algorithm>
#include "secure_communication_pairing_window.h"
#include "secure_communication_storage_probe.h"
#include "secure_secret_native_core.h"
#include "secure_communication_text_layout.h"
#include "secure_communication_window_focus.h"
#include "win32_window.h"

namespace {
constexpr auto kClass = kSecureCommunicationRevealWindowClass;
constexpr UINT_PTR kTimer = 1;

class RevealWindow final {
 public:
  RevealWindow(HWND owner, uint64_t source, const std::wstring& dismiss, uint32_t seconds)
      : owner_(owner), focus_(owner), source_(source), dismiss_(dismiss), duration_(seconds * 1000ULL) {}
  ~RevealWindow() { Finish("cancelled"); }

  std::string Run(const std::wstring& title) {
    if (!SecureCommunicationPairingEnvironment(owner_) || !CoreApi().Load()) return "unavailable";
    WNDCLASSW cls{};
    cls.lpfnWndProc = Procedure;
    cls.hInstance = ::GetModuleHandleW(nullptr);
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = kClass;
    if (::RegisterClassW(&cls) == 0 && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return "unavailable";
    RECT owner_bounds{};
    ::GetWindowRect(owner_, &owner_bounds);
    scale_ = static_cast<double>(::GetDpiForWindow(owner_)) / 96.0;
    window_ = ::CreateWindowExW(WS_EX_DLGMODALFRAME, kClass, title.c_str(),
        WS_POPUP | WS_CAPTION | WS_SYSMENU | WS_VSCROLL, owner_bounds.left + 20,
        owner_bounds.top + 20, static_cast<int>(560 * scale_), static_cast<int>(400 * scale_),
        owner_, nullptr, cls.hInstance, this);
    if (!window_ || !SecureDisplayGuard::RegisterWindow(window_)) {
      Finish("unavailable"); return status_;
    }
    ::ImmAssociateContextEx(window_, nullptr, 0);
    started_ = ::GetTickCount64();
    if (!::SetTimer(window_, kTimer, 50, nullptr)) { Finish("unavailable"); return status_; }
    ::ShowWindow(window_, SW_SHOW);
    ::SetForegroundWindow(window_);
    ::SetFocus(window_);
    ::EnableWindow(owner_, FALSE);
    // Disabling the owner can briefly clear focus. No secret has been read;
    // admit the now-focused blank surface before subscribing to later changes.
    if (!Check() || !SecureDisplayGuard::RegisterBoundaryObserver(this, Boundary)) {
      Finish("unavailable"); return status_;
    }
    while (!finished_) {
      MSG message{};
      const BOOL result = ::GetMessageW(&message, nullptr, 0, 0);
      if (result <= 0) {
        Finish("cancelled");
        if (result == 0) ::PostQuitMessage(static_cast<int>(message.wParam));
        break;
      }
      ::TranslateMessage(&message);
      ::DispatchMessageW(&message);
    }
    return status_;
  }

 private:
  bool Check() const {
    return window_ && ::GetForegroundWindow() == window_ &&
        SecureCommunicationPairingEnvironment(owner_) && SecureDisplayGuard::VerifyWindow(window_);
  }

  bool Read() {
    auto& core = CoreApi();
    using Duplicate = int32_t (*)(uint64_t, uint64_t*, uint8_t*);
    auto duplicate = reinterpret_cast<Duplicate>(::GetProcAddress(core.module, "cvt_crypto_protected_secret_duplicate"));
    uint8_t protection = 0;
    if (!duplicate || duplicate(source_, &copy_, &protection) != 0 || protection != 1 || !copy_ ||
        core.credential_utf16_length(copy_, &length_) != 0 || length_ == 0 || length_ > 65536) return false;
    bytes_ = (length_ + 1) * sizeof(wchar_t);
    characters_ = static_cast<wchar_t*>(::VirtualAlloc(nullptr, bytes_, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
    if (!characters_ || !::VirtualLock(characters_, bytes_)) return false;
    return core.credential_write_utf16(copy_, reinterpret_cast<uint16_t*>(characters_), length_) == 0;
  }

  static void Boundary(void* context, SecurityBoundaryKind) noexcept {
    static_cast<RevealWindow*>(context)->Finish("cancelled");
  }

  void Finish(const char* status) {
    if (finished_) return;
    finished_ = true;
    admitted_ = false;
    status_ = status;
    SecureDisplayGuard::UnregisterBoundaryObserver(this);
    focus_.Restore(window_);
    if (window_) ::ShowWindow(window_, SW_HIDE);
    if (characters_) {
      ::SecureZeroMemory(characters_, bytes_);
      ::VirtualUnlock(characters_, bytes_);
      ::VirtualFree(characters_, 0, MEM_RELEASE);
      characters_ = nullptr;
    }
    if (copy_) { CoreApi().destroy_secret(copy_); copy_ = 0; }
    if (window_) {
      const HWND window = window_;
      window_ = nullptr;
      ::KillTimer(window, kTimer);
      SecureDisplayGuard::UnregisterWindow(window);
      ::DestroyWindow(window);
    }
  }

  void Tick() {
    if (!Check()) { RevokeSecureCommunicationRuntime(); Finish("cancelled"); return; }
    if (::GetTickCount64() - started_ >= duration_) {
      Finish(admitted_ ? "completed" : "unavailable"); return;
    }
    if (!admitted_) {
      if (!Read() || !Check()) { Finish("unavailable"); return; }
      admitted_ = true;
      ::InvalidateRect(window_, nullptr, TRUE);
    }
  }

  void Paint() {
    PAINTSTRUCT paint{};
    const HWND window = window_;
    const HDC dc = ::BeginPaint(window, &paint);
    RECT bounds{};
    ::GetClientRect(window, &bounds);
    ::FillRect(dc, &bounds, ::GetSysColorBrush(COLOR_WINDOW));
    if (admitted_ && Check()) {
      const HFONT font = ::CreateFontW(static_cast<int>(-17 * scale_), 0, 0, 0, FW_NORMAL,
          FALSE, FALSE, FALSE, DEFAULT_CHARSET, 0, 0, CLEARTYPE_QUALITY, 0, L"Segoe UI");
      const auto old = ::SelectObject(dc, font);
      ::SetBkMode(dc, TRANSPARENT);
      ::SetTextColor(dc, ::GetSysColor(COLOR_WINDOWTEXT));
      const int padding = static_cast<int>(20 * scale_);
      RECT text{padding, padding - scroll_, bounds.right - padding, bounds.bottom - padding - 48};
      const int height = LayoutCommunicationText(dc, characters_, length_, text, false);
      maximum_scroll_ = std::max(0, height - (static_cast<int>(bounds.bottom) - 2 * padding - 60));
      SCROLLINFO info{sizeof(SCROLLINFO), SIF_RANGE | SIF_POS, 0, maximum_scroll_, 0, scroll_, 0};
      ::SetScrollInfo(window, SB_VERT, &info, TRUE);
      const int saved = ::SaveDC(dc);
      ::IntersectClipRect(dc, padding, padding, bounds.right - padding, bounds.bottom - 60);
      LayoutCommunicationText(dc, characters_, length_, text, true);
      ::RestoreDC(dc, saved);
      RECT button{padding, bounds.bottom - 48, bounds.right - padding, bounds.bottom - 12};
      ::DrawTextW(dc, dismiss_.c_str(), static_cast<int>(dismiss_.size()), &button, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
      ::SelectObject(dc, old);
      if (font) ::DeleteObject(font);
    }
    ::EndPaint(window, &paint);
  }

  void Scroll(int delta) {
    scroll_ = std::clamp(scroll_ + delta, 0, maximum_scroll_);
    ::InvalidateRect(window_, nullptr, TRUE);
  }

  static LRESULT CALLBACK Procedure(HWND window, UINT message, WPARAM wparam, LPARAM lparam) {
    auto* state = reinterpret_cast<RevealWindow*>(::GetWindowLongPtrW(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
      state = static_cast<RevealWindow*>(reinterpret_cast<CREATESTRUCTW*>(lparam)->lpCreateParams);
      ::SetWindowLongPtrW(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
    }
    if (!state || state->finished_) return ::DefWindowProcW(window, message, wparam, lparam);
    switch (message) {
      case WM_GETOBJECT: case WM_GETTEXT: case WM_GETTEXTLENGTH: case WM_PRINT: case WM_PRINTCLIENT:
      case WM_COPY: case WM_CUT: case WM_PASTE: return 0;
      case WM_PAINT: state->Paint(); return 0;
      case WM_TIMER: state->Tick(); return 0;
      case WM_MOUSEWHEEL:
        state->wheel_remainder_ -= GET_WHEEL_DELTA_WPARAM(wparam) * 60;
        state->Scroll(state->wheel_remainder_ / WHEEL_DELTA);
        state->wheel_remainder_ %= WHEEL_DELTA;
        return 0;
      case WM_VSCROLL:
        if (LOWORD(wparam) == SB_LINEUP) state->Scroll(-24);
        else if (LOWORD(wparam) == SB_LINEDOWN) state->Scroll(24);
        else if (LOWORD(wparam) == SB_PAGEUP) state->Scroll(-200);
        else if (LOWORD(wparam) == SB_PAGEDOWN) state->Scroll(200);
        else if (LOWORD(wparam) == SB_THUMBTRACK) {
          SCROLLINFO info{sizeof(SCROLLINFO), SIF_TRACKPOS};
          if (::GetScrollInfo(window, SB_VERT, &info)) state->Scroll(info.nTrackPos - state->scroll_);
        }
        return 0;
      case WM_LBUTTONUP: {
        RECT bounds{}; ::GetClientRect(window, &bounds);
        if (state->admitted_ && state->Check() && GET_Y_LPARAM(lparam) >= bounds.bottom - 48) state->Finish("completed");
        return 0;
      }
      case WM_KEYDOWN:
        if (wparam == VK_ESCAPE) state->Finish("cancelled");
        else if (wparam == VK_RETURN && state->admitted_ && state->Check()) state->Finish("completed");
        return 0;
      case WM_CLOSE: state->Finish("cancelled"); return 0;
      case WM_ACTIVATE:
        if (LOWORD(wparam) != WA_INACTIVE) return 0;
        break;
      case WM_ACTIVATEAPP:
        if (wparam != FALSE) return 0;
        break;
      case WM_SETTINGCHANGE: case WM_INPUTLANGCHANGE: case WM_IME_STARTCOMPOSITION:
      case WM_WTSSESSION_CHANGE: case WM_DISPLAYCHANGE: case WM_DPICHANGED: break;
      default: return ::DefWindowProcW(window, message, wparam, lparam);
    }
    RevokeSecureCommunicationRuntime();
    state->Finish("cancelled");
    return 0;
  }

  HWND owner_;
  SecureCommunicationWindowFocus focus_;
  HWND window_ = nullptr;
  uint64_t source_;
  uint64_t copy_ = 0;
  std::wstring dismiss_;
  ULONGLONG duration_;
  ULONGLONG started_ = 0;
  wchar_t* characters_ = nullptr;
  size_t length_ = 0;
  size_t bytes_ = 0;
  double scale_ = 1;
  int scroll_ = 0;
  int wheel_remainder_ = 0;
  int maximum_scroll_ = 0;
  bool admitted_ = false;
  bool finished_ = false;
  std::string status_ = "unavailable";
};
}  // namespace

std::string RevealSecureCommunicationMessage(HWND owner, uint64_t source,
    const std::wstring& title, const std::wstring& dismiss, uint32_t seconds) {
  if (seconds == 0 || seconds > 600 || source == 0) return "unavailable";
  return RevealWindow(owner, source, dismiss, seconds).Run(title);
}
