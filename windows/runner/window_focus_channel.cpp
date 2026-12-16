#include "window_focus_channel.h"

#include <string>
#include <utility>

#include <flutter/standard_method_codec.h>

namespace {

constexpr char kChannelName[] =
    "app.vocabulary.cipher_vault_toolbox/window_focus";
constexpr char kRestoreMethod[] = "restoreAndConfirmForeground";

bool IsOwnedBy(HWND candidate, HWND expected_owner) {
  for (HWND current = candidate; current != nullptr;
       current = ::GetWindow(current, GW_OWNER)) {
    if (current == expected_owner) {
      return true;
    }
  }
  return false;
}

}  // namespace

WindowFocusChannel::WindowFocusChannel(flutter::BinaryMessenger* messenger,
                                       HWND platform_window,
                                       HWND flutter_view,
                                       std::function<void()> on_foreground_confirmed)
    : platform_window_(platform_window),
      flutter_view_(flutter_view),
      on_foreground_confirmed_(std::move(on_foreground_confirmed)),
      channel_(
          std::make_unique<flutter::MethodChannel<flutter::EncodableValue>>(
              messenger, kChannelName,
              &flutter::StandardMethodCodec::GetInstance())) {
  channel_->SetMethodCallHandler(
      [this](const flutter::MethodCall<flutter::EncodableValue>& call,
             std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>>
                 result) {
        if (call.method_name() != kRestoreMethod) {
          result->NotImplemented();
          return;
        }
        result->Success(
            flutter::EncodableValue(RestoreAndConfirmForeground()));
      });
}

WindowFocusChannel::~WindowFocusChannel() {
  if (channel_) {
    channel_->SetMethodCallHandler(nullptr);
  }
}

bool WindowFocusChannel::RestoreAndConfirmForeground() const {
  if (!::IsWindow(platform_window_) || !::IsWindow(flutter_view_)) {
    return false;
  }
  const HWND root = ::GetAncestor(platform_window_, GA_ROOT);
  if (root == nullptr || !::IsWindowVisible(root) || ::IsIconic(root)) {
    return false;
  }

  const HWND foreground = ::GetForegroundWindow();
  if (foreground == nullptr ||
      (foreground != root && !IsOwnedBy(foreground, root))) {
    // Never steal focus from an unrelated foreground application.
    return false;
  }

  if (foreground != root && !::SetForegroundWindow(root) &&
      ::GetForegroundWindow() != root) {
    return false;
  }
  ::SetActiveWindow(root);
  ::SetFocus(flutter_view_);

  const HWND confirmed_focus = ::GetFocus();
  const bool confirmed =
      ::GetForegroundWindow() == root &&
      (confirmed_focus == flutter_view_ ||
       (confirmed_focus != nullptr &&
        ::IsChild(flutter_view_, confirmed_focus)));
  if (confirmed && on_foreground_confirmed_) {
    // Repair security-boundary state when Windows omits or delays the matching
    // activation notification. The foreground check above prevents this path
    // from authorizing a different application.
    on_foreground_confirmed_();
  }
  return confirmed;
}
