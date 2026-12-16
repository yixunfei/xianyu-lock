#ifndef RUNNER_SECURE_FILE_HANDLE_CHANNEL_H_
#define RUNNER_SECURE_FILE_HANDLE_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

class SecureFileHandleChannel {
 public:
  static constexpr UINT kPlatformDispatchMessage = WM_APP + 0x5C1;

  SecureFileHandleChannel(flutter::BinaryMessenger* messenger,
                          HWND platform_window);
  ~SecureFileHandleChannel();

  SecureFileHandleChannel(const SecureFileHandleChannel&) = delete;
  SecureFileHandleChannel& operator=(const SecureFileHandleChannel&) = delete;

  void DrainPlatformTasks();

 private:
  class Store;
  class Worker;

  std::unique_ptr<Worker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_SECURE_FILE_HANDLE_CHANNEL_H_
