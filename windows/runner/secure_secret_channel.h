#ifndef RUNNER_SECURE_SECRET_CHANNEL_H_
#define RUNNER_SECURE_SECRET_CHANNEL_H_

#include <flutter/binary_messenger.h>
#include <flutter/encodable_value.h>
#include <flutter/method_channel.h>
#include <windows.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <string>

#include "secure_clipboard_lease.h"
#include "win32_window.h"

class SecureSecretChannel {
 public:
  static constexpr UINT kRevalidateSoftBoundaryMessage = WM_APP + 0x5C4;

  SecureSecretChannel(flutter::BinaryMessenger* messenger, HWND owner,
                      HWND focus_target, SecureClipboardLease& clipboard_lease);
  ~SecureSecretChannel();

  SecureSecretChannel(const SecureSecretChannel&) = delete;
  SecureSecretChannel& operator=(const SecureSecretChannel&) = delete;

  void OnHostActivated() noexcept;
  void RevalidateSoftBoundary() noexcept;

 private:
  enum class BoundaryFailure {
    kNone,
    kConfigurationRejected,
    kHostInactive,
    kDisplayProtectionUnavailable,
    kRemoteSession,
    kSessionNotificationsUnavailable,
    kNativeCoreIntegrity,
  };

  static void OnSecurityBoundary(void* context,
                                 SecurityBoundaryKind kind) noexcept;
  void PublishSecurityBoundary(SecurityBoundaryKind kind) noexcept;
  void SendSecurityBoundaryState() noexcept;
  bool ConfigureSecurityBoundary(
      const flutter::EncodableValue* arguments) noexcept;
  flutter::EncodableMap EncodeSecurityBoundaryState() const;
  BoundaryFailure CurrentBoundaryFailure() const noexcept;
  std::optional<int64_t> BoundaryFailureCode(
      BoundaryFailure failure) const noexcept;
  bool IsSensitiveSurfaceAllowedWithoutVerification() const noexcept;
  bool CanStartPlatformNativePrompt() const noexcept;
  bool CanStartSystemImePayloadPrompt() const noexcept;
  bool CanStartSensitiveAction() const noexcept;
  void ClearCredentialClipboard() noexcept;

  HWND owner_;
  HWND focus_target_;
  SecureClipboardLease& clipboard_lease_;
  std::string clipboard_ownership_id_;
  bool sensitive_action_active_ = false;
  bool host_active_ = true;
  std::optional<bool> high_risk_mode_;
  bool boundary_configuration_valid_ = true;
  BoundaryFailure configuration_failure_ = BoundaryFailure::kNone;
  std::optional<int64_t> configuration_failure_code_;
  int64_t boundary_generation_ = 0;
  std::optional<SecurityBoundaryKind> latest_boundary_kind_;
  std::unique_ptr<flutter::MethodChannel<flutter::EncodableValue>> channel_;
};

#endif  // RUNNER_SECURE_SECRET_CHANNEL_H_
