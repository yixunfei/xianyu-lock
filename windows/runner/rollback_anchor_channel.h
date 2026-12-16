#ifndef RUNNER_ROLLBACK_ANCHOR_CHANNEL_H_
#define RUNNER_ROLLBACK_ANCHOR_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>

#include "secure_communication_checkpoint_host.h"

class RollbackAnchorChannel {
 public:
  static constexpr UINT kPlatformDispatchMessage = WM_APP + 0x5C2;

  RollbackAnchorChannel(flutter::BinaryMessenger* messenger,
                        HWND platform_window);
  ~RollbackAnchorChannel();

  RollbackAnchorChannel(const RollbackAnchorChannel&) = delete;
  RollbackAnchorChannel& operator=(const RollbackAnchorChannel&) = delete;

  void DrainPlatformTasks();

 private:
  class Worker;

  SecureCommunicationCheckpointHost* checkpoint_host_ = nullptr;
  std::unique_ptr<Worker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_ROLLBACK_ANCHOR_CHANNEL_H_
