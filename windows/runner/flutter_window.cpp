#include "flutter_window.h"

#include <optional>

#include "flutter/generated_plugin_registrant.h"

FlutterWindow::FlutterWindow(const flutter::DartProject& project)
    : project_(project) {}

FlutterWindow::~FlutterWindow() {}

bool FlutterWindow::OnCreate() {
  if (!Win32Window::OnCreate()) {
    return false;
  }

  RECT frame = GetClientArea();

  // The size here must match the window dimensions to avoid unnecessary surface
  // creation / destruction in the startup path.
  flutter_controller_ = std::make_unique<flutter::FlutterViewController>(
      frame.right - frame.left, frame.bottom - frame.top, project_);
  // Ensure that basic setup of the controller was successful.
  if (!flutter_controller_->engine() || !flutter_controller_->view()) {
    return false;
  }
  RegisterPlugins(flutter_controller_->engine());
  const HWND flutter_view = flutter_controller_->view()->GetNativeWindow();
  password_derivation_biometric_channel_ = std::make_unique<PasswordDerivationBiometricChannel>(
      flutter_controller_->engine()->messenger(), GetHandle());
  rollback_anchor_channel_ = std::make_unique<RollbackAnchorChannel>(
      flutter_controller_->engine()->messenger(), GetHandle());
  secure_communication_pairing_channel_ = std::make_unique<SecureCommunicationPairingChannel>(
      flutter_controller_->engine()->messenger(), GetHandle());
  secure_communication_platform_security_channel_ =
      std::make_unique<SecureCommunicationPlatformSecurityChannel>(
          flutter_controller_->engine()->messenger(), GetHandle(),
          [this] { return secure_communication_pairing_channel_ && secure_communication_pairing_channel_->Available(); });
  secure_clipboard_lease_ =
      std::make_unique<SecureClipboardLease>(GetHandle());
  secure_clipboard_channel_ = std::make_unique<SecureClipboardChannel>(
      flutter_controller_->engine()->messenger(), *secure_clipboard_lease_);
  secure_file_handle_channel_ = std::make_unique<SecureFileHandleChannel>(
      flutter_controller_->engine()->messenger(), GetHandle());
  secure_keyboard_signal_channel_ =
      std::make_unique<SecureKeyboardSignalChannel>(
          flutter_controller_->engine()->messenger());
  secure_secret_channel_ = std::make_unique<SecureSecretChannel>(
      flutter_controller_->engine()->messenger(), GetHandle(), flutter_view,
      *secure_clipboard_lease_);
  veracrypt_container_access_channel_ =
      std::make_unique<VeraCryptContainerAccessChannel>(
          flutter_controller_->engine()->messenger(), GetHandle());
  SetChildContent(flutter_view);
  window_focus_channel_ = std::make_unique<WindowFocusChannel>(
      flutter_controller_->engine()->messenger(), GetHandle(), flutter_view,
      [this]() {
        if (secure_secret_channel_) {
          secure_secret_channel_->OnHostActivated();
        }
      });

  flutter_controller_->engine()->SetNextFrameCallback([&]() {
    this->Show();
  });

  // Flutter can complete the first frame before the "show window" callback is
  // registered. The following call ensures a frame is pending to ensure the
  // window is shown. It is a no-op if the first frame hasn't completed yet.
  flutter_controller_->ForceRedraw();

  return true;
}

void FlutterWindow::OnDestroy() {
  if (flutter_controller_) {
    password_derivation_biometric_channel_.reset();
    rollback_anchor_channel_.reset();
    secure_communication_platform_security_channel_.reset();
    secure_communication_pairing_channel_.reset();
    secure_clipboard_channel_.reset();
    secure_file_handle_channel_.reset();
    secure_keyboard_signal_channel_.reset();
    window_focus_channel_.reset();
    secure_secret_channel_.reset();
    secure_clipboard_lease_.reset();
    veracrypt_container_access_channel_.reset();
    flutter_controller_ = nullptr;
  }

  Win32Window::OnDestroy();
}

LRESULT
FlutterWindow::MessageHandler(HWND hwnd, UINT const message,
                              WPARAM const wparam,
                              LPARAM const lparam) noexcept {
  const bool host_activated =
      (message == WM_ACTIVATEAPP && wparam != FALSE) ||
      (message == WM_ACTIVATE && LOWORD(wparam) != WA_INACTIVE);
  if (message == PasswordDerivationBiometricChannel::kDispatchMessage) {
    if (password_derivation_biometric_channel_) password_derivation_biometric_channel_->Drain();
    return 0;
  }
  if (host_activated && secure_secret_channel_) {
    secure_secret_channel_->OnHostActivated();
  }
  if (message == SecureSecretChannel::kRevalidateSoftBoundaryMessage) {
    if (secure_secret_channel_) {
      secure_secret_channel_->RevalidateSoftBoundary();
    }
    return 0;
  }
  if (message == SecureCommunicationPlatformSecurityChannel::kPlatformDispatchMessage) {
    if (secure_communication_platform_security_channel_) {
      secure_communication_platform_security_channel_->DrainPlatformTasks();
    }
    return 0;
  }
  if (message == SecureCommunicationPairingChannel::kPlatformDispatchMessage) {
    if (secure_communication_pairing_channel_) secure_communication_pairing_channel_->DrainPlatformTasks();
    return 0;
  }
  if (message == SecureFileHandleChannel::kPlatformDispatchMessage) {
    if (secure_file_handle_channel_) {
      secure_file_handle_channel_->DrainPlatformTasks();
    }
    return 0;
  }
  if (secure_clipboard_lease_ &&
      secure_clipboard_lease_->HandleWindowMessage(message, wparam)) {
    return 0;
  }
  if (message == RollbackAnchorChannel::kPlatformDispatchMessage) {
    if (rollback_anchor_channel_) {
      rollback_anchor_channel_->DrainPlatformTasks();
    }
    return 0;
  }
  if (message ==
      VeraCryptContainerAccessChannel::kPlatformDispatchMessage) {
    if (veracrypt_container_access_channel_) {
      veracrypt_container_access_channel_->DrainPlatformTasks();
    }
    return 0;
  }

  // Give Flutter, including plugins, an opportunity to handle window messages.
  if (flutter_controller_) {
    std::optional<LRESULT> result =
        flutter_controller_->HandleTopLevelWindowProc(hwnd, message, wparam,
                                                      lparam);
    if (result) {
      return *result;
    }
  }

  switch (message) {
    case WM_FONTCHANGE:
      flutter_controller_->engine()->ReloadSystemFonts();
      break;
  }

  return Win32Window::MessageHandler(hwnd, message, wparam, lparam);
}
