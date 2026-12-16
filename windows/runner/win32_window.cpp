#include "win32_window.h"

#include <dwmapi.h>
#include <flutter_windows.h>
#include <wtsapi32.h>

#include <algorithm>
#include <mutex>
#include <optional>
#include <utility>
#include <vector>

#include "resource.h"

namespace {

/// Window attribute that enables dark mode window decorations.
///
/// Redefined in case the developer's machine has a Windows SDK older than
/// version 10.0.22000.0.
/// See: https://docs.microsoft.com/windows/win32/api/dwmapi/ne-dwmapi-dwmwindowattribute
#ifndef DWMWA_USE_IMMERSIVE_DARK_MODE
#define DWMWA_USE_IMMERSIVE_DARK_MODE 20
#endif

#ifndef WDA_EXCLUDEFROMCAPTURE
#define WDA_EXCLUDEFROMCAPTURE 0x00000011
#endif

constexpr const wchar_t kWindowClassName[] = L"FLUTTER_RUNNER_WIN32_WINDOW";

/// Registry key for app theme preference.
///
/// A value of 0 indicates apps should use dark mode. A non-zero or missing
/// value indicates apps should use light mode.
constexpr const wchar_t kGetPreferredBrightnessRegKey[] =
  L"Software\\Microsoft\\Windows\\CurrentVersion\\Themes\\Personalize";
constexpr const wchar_t kGetPreferredBrightnessRegValue[] = L"AppsUseLightTheme";

// The number of Win32Window objects that currently exist.
static int g_active_window_count = 0;

using EnableNonClientDpiScaling = BOOL __stdcall(HWND hwnd);

struct BoundaryObserverRegistration {
  void* context = nullptr;
  SecureDisplayGuard::BoundaryObserver observer = nullptr;
};

struct DisplayGuardState {
  std::mutex mutex;
  std::vector<HWND> windows;
  std::vector<BoundaryObserverRegistration> observers;
  bool healthy = true;
  DWORD failure_code = ERROR_SUCCESS;
  HWND session_notification_window = nullptr;
  DWORD session_notification_failure_code = ERROR_SUCCESS;
};

DisplayGuardState& GuardState() {
  static DisplayGuardState state;
  return state;
}

HWND RootWindow(HWND window) {
  return window == nullptr ? nullptr : ::GetAncestor(window, GA_ROOT);
}

HWND AffinityWindow(HWND window) {
  if (window == nullptr) {
    return nullptr;
  }
  // Child controls inherit the top-level boundary. Owned modal popups are
  // separate capture surfaces and therefore retain their own affinity.
  const LONG style = ::GetWindowLongW(window, GWL_STYLE);
  return (style & WS_CHILD) != 0 ? RootWindow(window) : window;
}

bool IsCurrentProcessWindow(HWND window) {
  DWORD process_id = 0;
  return window != nullptr && ::IsWindow(window) &&
         ::GetWindowThreadProcessId(window, &process_id) != 0 &&
         process_id == ::GetCurrentProcessId();
}

bool HasExpectedDisplayAffinity(HWND window) {
  DWORD affinity = WDA_NONE;
  if (::GetWindowDisplayAffinity(window, &affinity) == FALSE) {
    return false;
  }
  if (affinity != WDA_EXCLUDEFROMCAPTURE) {
    ::SetLastError(ERROR_INVALID_DATA);
    return false;
  }
  return true;
}

bool ApplyAndVerifyDisplayAffinity(HWND window) {
  if (::SetWindowDisplayAffinity(window, WDA_EXCLUDEFROMCAPTURE) == FALSE) {
    return false;
  }
  return HasExpectedDisplayAffinity(window);
}

DWORD LastErrorOr(DWORD fallback) {
  const DWORD error = ::GetLastError();
  return error == ERROR_SUCCESS ? fallback : error;
}

void HideRegisteredWindows() noexcept {
  std::vector<HWND> windows;
  {
    auto& state = GuardState();
    std::lock_guard<std::mutex> lock(state.mutex);
    windows = state.windows;
  }
  for (const HWND window : windows) {
    if (::IsWindow(window)) {
      ::ShowWindow(window, SW_HIDE);
    }
  }
}

bool IsOwnedBy(HWND candidate, HWND owner) {
  for (HWND current = candidate; current != nullptr;
       current = ::GetWindow(current, GW_OWNER)) {
    if (current == owner) {
      return true;
    }
  }
  return false;
}

bool IsWithinWindowBoundary(HWND current, HWND target) {
  if (target == nullptr) {
    return false;
  }
  const HWND root = RootWindow(current);
  const HWND target_root = RootWindow(target);
  return target_root == root || IsOwnedBy(target_root, root);
}

std::optional<SecurityBoundaryKind> SecurityBoundaryForMessage(
    HWND current_window, UINT message, WPARAM wparam, LPARAM lparam) {
  switch (message) {
    case WM_ACTIVATEAPP:
      return wparam == FALSE
                 ? std::optional<SecurityBoundaryKind>(
                       SecurityBoundaryKind::kSoft)
                 : std::nullopt;
    case WM_ACTIVATE:
      return LOWORD(wparam) == WA_INACTIVE &&
                     !IsWithinWindowBoundary(
                         current_window, reinterpret_cast<HWND>(lparam))
                 ? std::optional<SecurityBoundaryKind>(
                       SecurityBoundaryKind::kSoft)
                 : std::nullopt;
    case WM_KILLFOCUS:
      return !IsWithinWindowBoundary(current_window,
                                     reinterpret_cast<HWND>(wparam))
                 ? std::optional<SecurityBoundaryKind>(
                       SecurityBoundaryKind::kSoft)
                 : std::nullopt;
    case WM_WTSSESSION_CHANGE:
      // Lock, unlock, connect and disconnect all invalidate an in-flight
      // secret operation; the specific WTS event is intentionally ignored.
    case WM_QUERYENDSESSION:
      return SecurityBoundaryKind::kHard;
    case WM_ENDSESSION:
      return wparam != FALSE
                 ? std::optional<SecurityBoundaryKind>(
                       SecurityBoundaryKind::kHard)
                 : std::nullopt;
    case WM_POWERBROADCAST:
      return wparam == PBT_APMQUERYSUSPEND || wparam == PBT_APMSUSPEND ||
                     wparam == PBT_APMSTANDBY
                 ? std::optional<SecurityBoundaryKind>(
                       SecurityBoundaryKind::kHard)
                 : std::nullopt;
    default:
      return std::nullopt;
  }
}

// Scale helper to convert logical scaler values to physical using passed in
// scale factor
int Scale(int source, double scale_factor) {
  return static_cast<int>(source * scale_factor);
}

// Dynamically loads the |EnableNonClientDpiScaling| from the User32 module.
// This API is only needed for PerMonitor V1 awareness mode.
void EnableFullDpiSupportIfAvailable(HWND hwnd) {
  HMODULE user32_module = ::GetModuleHandleW(L"user32.dll");
  if (!user32_module) {
    return;
  }
  auto enable_non_client_dpi_scaling =
      reinterpret_cast<EnableNonClientDpiScaling*>(
          GetProcAddress(user32_module, "EnableNonClientDpiScaling"));
  if (enable_non_client_dpi_scaling != nullptr) {
    enable_non_client_dpi_scaling(hwnd);
  }
}

}  // namespace

bool SecureDisplayGuard::RegisterWindow(HWND window) noexcept {
  const HWND root = AffinityWindow(window);
  auto& state = GuardState();
  bool failed = false;
  {
    std::lock_guard<std::mutex> lock(state.mutex);
    if (!state.healthy) {
      failed = true;
    } else if (!IsCurrentProcessWindow(root)) {
      state.healthy = false;
      state.failure_code = ERROR_INVALID_WINDOW_HANDLE;
      failed = true;
    } else if (!ApplyAndVerifyDisplayAffinity(root)) {
      state.healthy = false;
      state.failure_code = LastErrorOr(ERROR_ACCESS_DENIED);
      failed = true;
    } else if (std::find(state.windows.begin(), state.windows.end(), root) ==
               state.windows.end()) {
      state.windows.push_back(root);
    }
  }
  if (failed) {
    HideRegisteredWindows();
    NotifySecurityBoundary(SecurityBoundaryKind::kHard);
    return false;
  }
  return true;
}

void SecureDisplayGuard::UnregisterWindow(HWND window) noexcept {
  const HWND root = AffinityWindow(window);
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  state.windows.erase(
      std::remove(state.windows.begin(), state.windows.end(), root),
      state.windows.end());
}

bool SecureDisplayGuard::VerifyWindow(HWND window) noexcept {
  const HWND root = AffinityWindow(window);
  auto& state = GuardState();
  bool failed = false;
  {
    std::lock_guard<std::mutex> lock(state.mutex);
    const bool registered =
        std::find(state.windows.begin(), state.windows.end(), root) !=
        state.windows.end();
    if (!state.healthy) {
      failed = true;
    } else if (!registered || !IsCurrentProcessWindow(root)) {
      state.healthy = false;
      state.failure_code = ERROR_INVALID_WINDOW_HANDLE;
      failed = true;
    } else if (!HasExpectedDisplayAffinity(root)) {
      state.healthy = false;
      state.failure_code = LastErrorOr(ERROR_ACCESS_DENIED);
      failed = true;
    }
  }
  if (failed) {
    HideRegisteredWindows();
    NotifySecurityBoundary(SecurityBoundaryKind::kHard);
    return false;
  }
  return true;
}

bool SecureDisplayGuard::IsHealthy() noexcept {
  auto& state = GuardState();
  bool failed = false;
  {
    std::lock_guard<std::mutex> lock(state.mutex);
    if (!state.healthy) {
      failed = true;
    } else {
      for (const HWND window : state.windows) {
        if (!IsCurrentProcessWindow(window) ||
            !HasExpectedDisplayAffinity(window)) {
          state.healthy = false;
          state.failure_code = IsCurrentProcessWindow(window)
                                   ? LastErrorOr(ERROR_ACCESS_DENIED)
                                   : ERROR_INVALID_WINDOW_HANDLE;
          failed = true;
          break;
        }
      }
    }
  }
  if (failed) {
    HideRegisteredWindows();
    NotifySecurityBoundary(SecurityBoundaryKind::kHard);
    return false;
  }
  return true;
}

bool SecureDisplayGuard::IsCachedHealthy() noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  return state.healthy;
}

DWORD SecureDisplayGuard::LastFailureCode() noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  return state.failure_code;
}

void SecureDisplayGuard::SetSessionNotificationRegistration(
    HWND window, bool registered, DWORD failure_code) noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  if (registered) {
    state.session_notification_window =
        IsCurrentProcessWindow(window) ? window : nullptr;
    state.session_notification_failure_code =
        state.session_notification_window == nullptr
            ? ERROR_INVALID_WINDOW_HANDLE
            : ERROR_SUCCESS;
  } else if (state.session_notification_window == window) {
    state.session_notification_window = nullptr;
    state.session_notification_failure_code = failure_code;
  } else if (state.session_notification_window == nullptr) {
    state.session_notification_failure_code = failure_code;
  }
}

bool SecureDisplayGuard::HasSessionNotificationRegistration() noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  return IsCurrentProcessWindow(state.session_notification_window);
}

DWORD SecureDisplayGuard::SessionNotificationFailureCode() noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  return state.session_notification_failure_code;
}

bool SecureDisplayGuard::RegisterBoundaryObserver(
    void* context, BoundaryObserver observer) noexcept {
  if (context == nullptr || observer == nullptr) {
    return false;
  }
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  const auto existing = std::find_if(
      state.observers.begin(), state.observers.end(),
      [context](const auto& entry) { return entry.context == context; });
  if (existing == state.observers.end()) {
    state.observers.push_back({context, observer});
  } else {
    existing->observer = observer;
  }
  return true;
}

void SecureDisplayGuard::UnregisterBoundaryObserver(void* context) noexcept {
  auto& state = GuardState();
  std::lock_guard<std::mutex> lock(state.mutex);
  state.observers.erase(
      std::remove_if(state.observers.begin(), state.observers.end(),
                     [context](const auto& entry) {
                       return entry.context == context;
                     }),
      state.observers.end());
}

void SecureDisplayGuard::NotifySecurityBoundary(
    SecurityBoundaryKind kind) noexcept {
  auto& state = GuardState();
  std::vector<BoundaryObserverRegistration> observers;
  {
    std::lock_guard<std::mutex> lock(state.mutex);
    observers = state.observers;
  }
  for (const auto& entry : observers) {
    entry.observer(entry.context, kind);
  }
}

// Manages the Win32Window's window class registration.
class WindowClassRegistrar {
 public:
  ~WindowClassRegistrar() = default;

  // Returns the singleton registrar instance.
  static WindowClassRegistrar* GetInstance() {
    if (!instance_) {
      instance_ = new WindowClassRegistrar();
    }
    return instance_;
  }

  // Returns the name of the window class, registering the class if it hasn't
  // previously been registered.
  const wchar_t* GetWindowClass();

  // Unregisters the window class. Should only be called if there are no
  // instances of the window.
  void UnregisterWindowClass();

 private:
  WindowClassRegistrar() = default;

  static WindowClassRegistrar* instance_;

  bool class_registered_ = false;
};

WindowClassRegistrar* WindowClassRegistrar::instance_ = nullptr;

const wchar_t* WindowClassRegistrar::GetWindowClass() {
  if (!class_registered_) {
    WNDCLASS window_class{};
    window_class.hCursor = LoadCursor(nullptr, IDC_ARROW);
    window_class.lpszClassName = kWindowClassName;
    window_class.style = CS_HREDRAW | CS_VREDRAW;
    window_class.cbClsExtra = 0;
    window_class.cbWndExtra = 0;
    window_class.hInstance = GetModuleHandle(nullptr);
    window_class.hIcon =
        LoadIcon(window_class.hInstance, MAKEINTRESOURCE(IDI_APP_ICON));
    window_class.hbrBackground = 0;
    window_class.lpszMenuName = nullptr;
    window_class.lpfnWndProc = Win32Window::WndProc;
    RegisterClass(&window_class);
    class_registered_ = true;
  }
  return kWindowClassName;
}

void WindowClassRegistrar::UnregisterWindowClass() {
  UnregisterClass(kWindowClassName, nullptr);
  class_registered_ = false;
}

Win32Window::Win32Window() {
  ++g_active_window_count;
}

Win32Window::~Win32Window() {
  --g_active_window_count;
  Destroy();
}

bool Win32Window::Create(const std::wstring& title,
                         const Point& origin,
                         const Size& size) {
  Destroy();
  display_protection_ready_ = false;

  const wchar_t* window_class =
      WindowClassRegistrar::GetInstance()->GetWindowClass();

  const POINT target_point = {static_cast<LONG>(origin.x),
                              static_cast<LONG>(origin.y)};
  HMONITOR monitor = MonitorFromPoint(target_point, MONITOR_DEFAULTTONEAREST);
  UINT dpi = FlutterDesktopGetDpiForMonitor(monitor);
  double scale_factor = dpi / 96.0;

  HWND window = CreateWindow(
      window_class, title.c_str(), WS_OVERLAPPEDWINDOW,
      Scale(origin.x, scale_factor), Scale(origin.y, scale_factor),
      Scale(size.width, scale_factor), Scale(size.height, scale_factor),
      nullptr, nullptr, GetModuleHandle(nullptr), this);

  if (!window) {
    return false;
  }

  // The window is still hidden here. Establish and verify capture exclusion
  // before any subclass creates or displays sensitive child content.
  if (!SecureDisplayGuard::RegisterWindow(window)) {
    Destroy();
    return false;
  }
  display_protection_ready_ = true;
  // Standard mode remains usable when WTS registration is unavailable. The
  // high-risk boundary reads this process-level result and fails closed.
  RegisterSessionNotifications();

  UpdateTheme(window);

  if (!OnCreate()) {
    Destroy();
    return false;
  }
  return display_protection_ready_ &&
         SecureDisplayGuard::VerifyWindow(window_handle_);
}

bool Win32Window::Show() {
  if (!display_protection_ready_ || window_handle_ == nullptr ||
      !SecureDisplayGuard::VerifyWindow(window_handle_)) {
    FailClosedDisplayProtection();
    return false;
  }
  ::ShowWindow(window_handle_, SW_SHOWNORMAL);
  ::UpdateWindow(window_handle_);
  if (::IsWindowVisible(window_handle_) == FALSE ||
      !SecureDisplayGuard::VerifyWindow(window_handle_)) {
    FailClosedDisplayProtection();
    return false;
  }
  return true;
}

// static
LRESULT CALLBACK Win32Window::WndProc(HWND const window,
                                      UINT const message,
                                      WPARAM const wparam,
                                      LPARAM const lparam) noexcept {
  if (message == WM_NCCREATE) {
    auto window_struct = reinterpret_cast<CREATESTRUCT*>(lparam);
    SetWindowLongPtr(window, GWLP_USERDATA,
                     reinterpret_cast<LONG_PTR>(window_struct->lpCreateParams));

    auto that = static_cast<Win32Window*>(window_struct->lpCreateParams);
    EnableFullDpiSupportIfAvailable(window);
    that->window_handle_ = window;
  } else if (Win32Window* that = GetThisFromHandle(window)) {
    const auto boundary =
        SecurityBoundaryForMessage(window, message, wparam, lparam);
    if (boundary) {
      SecureDisplayGuard::NotifySecurityBoundary(*boundary);
    }
    return that->MessageHandler(window, message, wparam, lparam);
  }

  return DefWindowProc(window, message, wparam, lparam);
}

LRESULT
Win32Window::MessageHandler(HWND hwnd,
                            UINT const message,
                            WPARAM const wparam,
                            LPARAM const lparam) noexcept {
  switch (message) {
    case WM_DESTROY:
      SecureDisplayGuard::UnregisterWindow(hwnd);
      if (!destroying_) {
        destroying_ = true;
        OnDestroy();
        UnregisterSessionNotifications();
        display_protection_ready_ = false;
        destroying_ = false;
      }
      window_handle_ = nullptr;
      if (quit_on_close_) {
        PostQuitMessage(0);
      }
      return 0;

    case WM_DPICHANGED: {
      auto newRectSize = reinterpret_cast<RECT*>(lparam);
      LONG newWidth = newRectSize->right - newRectSize->left;
      LONG newHeight = newRectSize->bottom - newRectSize->top;

      SetWindowPos(hwnd, nullptr, newRectSize->left, newRectSize->top, newWidth,
                   newHeight, SWP_NOZORDER | SWP_NOACTIVATE);

      return 0;
    }
    case WM_SIZE: {
      RECT rect = GetClientArea();
      if (child_content_ != nullptr) {
        // Size and position the child window.
        MoveWindow(child_content_, rect.left, rect.top, rect.right - rect.left,
                   rect.bottom - rect.top, TRUE);
      }
      return 0;
    }

    case WM_ACTIVATEAPP:
      if (wparam != FALSE && !SecureDisplayGuard::VerifyWindow(hwnd)) {
        FailClosedDisplayProtection();
      }
      return 0;

    case WM_ACTIVATE:
      if (LOWORD(wparam) != WA_INACTIVE && child_content_ != nullptr) {
        SetFocus(child_content_);
      }
      return 0;

    case WM_KILLFOCUS:
      return 0;

    case WM_WTSSESSION_CHANGE:
      return 0;

    case WM_POWERBROADCAST:
      return TRUE;

    case WM_QUERYENDSESSION:
    case WM_ENDSESSION:
      return TRUE;

    case WM_DWMCOLORIZATIONCOLORCHANGED:
      UpdateTheme(hwnd);
      return 0;
  }

  return DefWindowProc(window_handle_, message, wparam, lparam);
}

void Win32Window::Destroy() {
  if (destroying_) {
    return;
  }
  destroying_ = true;
  OnDestroy();

  UnregisterSessionNotifications();

  const HWND window = window_handle_;
  if (window) {
    SecureDisplayGuard::UnregisterWindow(window);
    DestroyWindow(window);
    window_handle_ = nullptr;
  }
  if (g_active_window_count == 0) {
    WindowClassRegistrar::GetInstance()->UnregisterWindowClass();
  }
  display_protection_ready_ = false;
  destroying_ = false;
}

bool Win32Window::RegisterSessionNotifications() {
  if (window_handle_ == nullptr || session_notifications_registered_) {
    return window_handle_ != nullptr;
  }
  ::SetLastError(ERROR_SUCCESS);
  session_notifications_registered_ =
      ::WTSRegisterSessionNotification(window_handle_,
                                       NOTIFY_FOR_THIS_SESSION) != FALSE;
  const DWORD failure_code = session_notifications_registered_
                                 ? ERROR_SUCCESS
                                 : LastErrorOr(ERROR_NOT_SUPPORTED);
  if (session_notifications_registered_) {
    session_notification_window_ = window_handle_;
  }
  SecureDisplayGuard::SetSessionNotificationRegistration(
      window_handle_, session_notifications_registered_, failure_code);
  return session_notifications_registered_;
}

void Win32Window::UnregisterSessionNotifications() {
  if (!session_notifications_registered_ ||
      session_notification_window_ == nullptr) {
    SecureDisplayGuard::SetSessionNotificationRegistration(
        session_notification_window_, false, ERROR_SUCCESS);
    session_notifications_registered_ = false;
    session_notification_window_ = nullptr;
    return;
  }
  SecureDisplayGuard::SetSessionNotificationRegistration(
      session_notification_window_, false, ERROR_SUCCESS);
  ::WTSUnRegisterSessionNotification(session_notification_window_);
  session_notifications_registered_ = false;
  session_notification_window_ = nullptr;
}

void Win32Window::FailClosedDisplayProtection() noexcept {
  display_protection_ready_ = false;
  SecureDisplayGuard::NotifySecurityBoundary(SecurityBoundaryKind::kHard);
  if (window_handle_ == nullptr) {
    return;
  }
  ::ShowWindow(window_handle_, SW_HIDE);
  if (!::PostMessageW(window_handle_, WM_CLOSE, 0, 0)) {
    Destroy();
  }
}

Win32Window* Win32Window::GetThisFromHandle(HWND const window) noexcept {
  return reinterpret_cast<Win32Window*>(
      GetWindowLongPtr(window, GWLP_USERDATA));
}

void Win32Window::SetChildContent(HWND content) {
  child_content_ = content;
  SetParent(content, window_handle_);
  // A child surface is covered by the already protected top-level HWND. Avoid
  // applying top-level-only affinity APIs directly to the Flutter child.
  if (!SecureDisplayGuard::VerifyWindow(window_handle_)) {
    FailClosedDisplayProtection();
    return;
  }
  RECT frame = GetClientArea();

  MoveWindow(content, frame.left, frame.top, frame.right - frame.left,
             frame.bottom - frame.top, true);

  SetFocus(child_content_);
}

RECT Win32Window::GetClientArea() {
  RECT frame;
  GetClientRect(window_handle_, &frame);
  return frame;
}

HWND Win32Window::GetHandle() {
  return window_handle_;
}

void Win32Window::SetQuitOnClose(bool quit_on_close) {
  quit_on_close_ = quit_on_close;
}

bool Win32Window::OnCreate() {
  // No-op; provided for subclasses.
  return true;
}

void Win32Window::OnDestroy() {
  // No-op; provided for subclasses.
}

void Win32Window::UpdateTheme(HWND const window) {
  DWORD light_mode;
  DWORD light_mode_size = sizeof(light_mode);
  LSTATUS result = RegGetValue(HKEY_CURRENT_USER, kGetPreferredBrightnessRegKey,
                               kGetPreferredBrightnessRegValue,
                               RRF_RT_REG_DWORD, nullptr, &light_mode,
                               &light_mode_size);

  if (result == ERROR_SUCCESS) {
    BOOL enable_dark_mode = light_mode == 0;
    DwmSetWindowAttribute(window, DWMWA_USE_IMMERSIVE_DARK_MODE,
                          &enable_dark_mode, sizeof(enable_dark_mode));
  }
}
