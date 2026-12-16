#ifndef RUNNER_WINDOW_FOCUS_CHANNEL_H_
#define RUNNER_WINDOW_FOCUS_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <functional>
#include <memory>

class WindowFocusChannel {
 public:
  WindowFocusChannel(flutter::BinaryMessenger* messenger, HWND platform_window,
                     HWND flutter_view,
                     std::function<void()> on_foreground_confirmed);
  ~WindowFocusChannel();

  WindowFocusChannel(const WindowFocusChannel&) = delete;
  WindowFocusChannel& operator=(const WindowFocusChannel&) = delete;

 private:
  bool RestoreAndConfirmForeground() const;

  HWND platform_window_ = nullptr;
  HWND flutter_view_ = nullptr;
  std::function<void()> on_foreground_confirmed_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_WINDOW_FOCUS_CHANNEL_H_
