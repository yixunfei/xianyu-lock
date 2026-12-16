#ifndef RUNNER_SECURE_COMMUNICATION_PLATFORM_SECURITY_CHANNEL_H_
#define RUNNER_SECURE_COMMUNICATION_PLATFORM_SECURITY_CHANNEL_H_

#include <windows.h>

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>

#include <memory>
#include <functional>
#include "secure_communication_worker.h"
#include "win32_window.h"

class SecureCommunicationPlatformSecurityChannel final {
 public:
  static constexpr UINT kPlatformDispatchMessage = WM_APP + 0x5C5;
  SecureCommunicationPlatformSecurityChannel(
      flutter::BinaryMessenger* messenger, HWND platform_window,
      std::function<bool()> pairing_available);
  ~SecureCommunicationPlatformSecurityChannel();
  void DrainPlatformTasks();

  SecureCommunicationPlatformSecurityChannel(
      const SecureCommunicationPlatformSecurityChannel&) = delete;
  SecureCommunicationPlatformSecurityChannel& operator=(
      const SecureCommunicationPlatformSecurityChannel&) = delete;

 private:
  static void Boundary(void*, SecurityBoundaryKind) noexcept;
  uint64_t generation_ = 0;
  bool observer_registered_ = false;
  HWND platform_window_ = nullptr;
  std::function<bool()> pairing_available_;
  std::unique_ptr<SecureCommunicationWorker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_SECURE_COMMUNICATION_PLATFORM_SECURITY_CHANNEL_H_
