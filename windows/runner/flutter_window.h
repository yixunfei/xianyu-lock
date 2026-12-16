#ifndef RUNNER_FLUTTER_WINDOW_H_
#define RUNNER_FLUTTER_WINDOW_H_

#include <flutter/dart_project.h>
#include <flutter/flutter_view_controller.h>

#include <memory>

#include "rollback_anchor_channel.h"
#include "password_derivation_biometric_channel.h"
#include "secure_clipboard_channel.h"
#include "secure_file_handle_channel.h"
#include "secure_keyboard_signal_channel.h"
#include "secure_communication_platform_security_channel.h"
#include "secure_communication_pairing_channel.h"
#include "secure_secret_channel.h"
#include "veracrypt_container_access_channel.h"
#include "window_focus_channel.h"
#include "win32_window.h"

// A window that does nothing but host a Flutter view.
class FlutterWindow : public Win32Window {
 public:
  // Creates a new FlutterWindow hosting a Flutter view running |project|.
  explicit FlutterWindow(const flutter::DartProject& project);
  virtual ~FlutterWindow();

 protected:
  // Win32Window:
  bool OnCreate() override;
  void OnDestroy() override;
  LRESULT MessageHandler(HWND window, UINT const message, WPARAM const wparam,
                         LPARAM const lparam) noexcept override;

 private:
  // The project to run.
  flutter::DartProject project_;

  // The Flutter instance hosted by this window.
  std::unique_ptr<flutter::FlutterViewController> flutter_controller_;
  std::unique_ptr<RollbackAnchorChannel> rollback_anchor_channel_;
  std::unique_ptr<PasswordDerivationBiometricChannel> password_derivation_biometric_channel_;
  std::unique_ptr<SecureClipboardLease> secure_clipboard_lease_;
  std::unique_ptr<SecureClipboardChannel> secure_clipboard_channel_;
  std::unique_ptr<SecureFileHandleChannel> secure_file_handle_channel_;
  std::unique_ptr<SecureKeyboardSignalChannel> secure_keyboard_signal_channel_;
  std::unique_ptr<SecureCommunicationPlatformSecurityChannel>
      secure_communication_platform_security_channel_;
  std::unique_ptr<SecureCommunicationPairingChannel> secure_communication_pairing_channel_;
  std::unique_ptr<SecureSecretChannel> secure_secret_channel_;
  std::unique_ptr<VeraCryptContainerAccessChannel>
      veracrypt_container_access_channel_;
  std::unique_ptr<WindowFocusChannel> window_focus_channel_;
};

#endif  // RUNNER_FLUTTER_WINDOW_H_
