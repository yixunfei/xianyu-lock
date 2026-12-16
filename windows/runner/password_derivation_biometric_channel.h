#ifndef RUNNER_PASSWORD_DERIVATION_BIOMETRIC_CHANNEL_H_
#define RUNNER_PASSWORD_DERIVATION_BIOMETRIC_CHANNEL_H_
#include <flutter/method_channel.h>
#include <flutter/encodable_value.h>
#include <memory>
#include "secure_communication_worker.h"
#include "password_derivation_hello.h"
#include "win32_window.h"

class PasswordDerivationBiometricChannel final {
 public:
  static constexpr UINT kDispatchMessage = WM_APP + 0x5CA;
  PasswordDerivationBiometricChannel(flutter::BinaryMessenger* messenger, HWND window);
  ~PasswordDerivationBiometricChannel();
  void Drain();
 private:
  static void Boundary(void* context, SecurityBoundaryKind kind) noexcept;
  void Handle(const flutter::MethodCall<flutter::EncodableValue>& call,
      std::unique_ptr<flutter::MethodResult<flutter::EncodableValue>> result);
  std::shared_ptr<PasswordDerivationHelloOperation> active_;
  bool registered_ = false;
  std::unique_ptr<SecureCommunicationWorker> worker_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};
#endif
