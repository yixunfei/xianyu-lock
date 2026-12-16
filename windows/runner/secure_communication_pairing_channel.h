#ifndef RUNNER_SECURE_COMMUNICATION_PAIRING_CHANNEL_H_
#define RUNNER_SECURE_COMMUNICATION_PAIRING_CHANNEL_H_

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>
#include <deque>
#include <memory>

#include "secure_communication_pairing_window.h"
#include "secure_communication_worker.h"
#include "win32_window.h"

class SecureCommunicationPairingChannel final {
 public:
  static constexpr UINT kPlatformDispatchMessage = WM_APP + 0x5C6;
  SecureCommunicationPairingChannel(flutter::BinaryMessenger* messenger, HWND owner);
  ~SecureCommunicationPairingChannel();
  void DrainPlatformTasks();
  bool Available() const noexcept;

 private:
  using Result = flutter::MethodResult<flutter::EncodableValue>;
  static void Boundary(void*, SecurityBoundaryKind) noexcept;
  void Cancel();
  void Handle(const flutter::MethodCall<flutter::EncodableValue>& call,
              std::unique_ptr<Result> result);
  void Confirm(uint64_t local, uint64_t peer, std::shared_ptr<Result> result);
  HWND owner_;
  uint64_t generation_ = 0;
  bool registered_ = false;
  bool closed_ = false;
  std::deque<uint64_t> issued_;
  std::unique_ptr<SecureCommunicationPairingWindow> dialog_;
  std::unique_ptr<SecureCommunicationWorker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif
