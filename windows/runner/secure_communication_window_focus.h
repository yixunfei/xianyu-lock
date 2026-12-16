#ifndef RUNNER_SECURE_COMMUNICATION_WINDOW_FOCUS_H_
#define RUNNER_SECURE_COMMUNICATION_WINDOW_FOCUS_H_

#include <windows.h>

// Preserve the actual content window, not just its top-level owner. Restoring
// only the owner leaves Flutter inactive even though the application is visible.
class SecureCommunicationWindowFocus final {
 public:
  explicit SecureCommunicationWindowFocus(HWND owner)
      : owner_(owner), content_(::GetFocus()) {}

  void Restore(HWND dialog) const noexcept {
    if (!::IsWindow(owner_)) return;
    ::EnableWindow(owner_, TRUE);
    if (!dialog || ::GetForegroundWindow() != dialog) return;
    ::SetForegroundWindow(owner_);
    if (::IsWindow(content_) && ::IsChild(owner_, content_)) {
      ::SetFocus(content_);
    }
  }

 private:
  HWND owner_;
  HWND content_;
};

#endif
