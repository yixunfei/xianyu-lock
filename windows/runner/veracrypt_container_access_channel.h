#ifndef RUNNER_VERACRYPT_CONTAINER_ACCESS_CHANNEL_H_
#define RUNNER_VERACRYPT_CONTAINER_ACCESS_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

// Owns stable, non-replaceable Windows handles used for VeraCrypt container
// random-access I/O. A lease never changes the file's original length.
class VeraCryptContainerAccessChannel {
 public:
  static constexpr UINT kPlatformDispatchMessage = WM_APP + 0x5C3;

  VeraCryptContainerAccessChannel(flutter::BinaryMessenger* messenger,
                                  HWND platform_window);
  ~VeraCryptContainerAccessChannel();

  VeraCryptContainerAccessChannel(
      const VeraCryptContainerAccessChannel&) = delete;
  VeraCryptContainerAccessChannel& operator=(
      const VeraCryptContainerAccessChannel&) = delete;

  void DrainPlatformTasks();

 private:
  class Store;
  class Worker;

  std::unique_ptr<Worker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_VERACRYPT_CONTAINER_ACCESS_CHANNEL_H_
