import Cocoa
import FlutterMacOS

// Read back AppKit's capture exclusion so callers can refuse presentation if
// the setting did not stick.
enum MacSecureDisplayGuard {
  static func protect(_ window: NSWindow) -> Bool {
    window.sharingType = .none
    return window.sharingType == .none
  }
}

class MainFlutterWindow: NSWindow {
  override func awakeFromNib() {
    guard MacSecureDisplayGuard.protect(self) else {
      NSLog(
        "Secure display protection unavailable; refusing to create Flutter view"
      )
      orderOut(nil)
      super.awakeFromNib()
      orderOut(nil)
      return
    }

    let flutterViewController = FlutterViewController()
    let windowFrame = self.frame
    self.contentViewController = flutterViewController
    self.setFrame(windowFrame, display: true)

    RegisterGeneratedPlugins(registry: flutterViewController)
    SecureSecretInputPlugin.register(
      with: flutterViewController.registrar(forPlugin: "SecureSecretInputPlugin")
    )
    SecureCommunicationPlatformSecurityPlugin.register(
      with: flutterViewController.registrar(
        forPlugin: "SecureCommunicationPlatformSecurityPlugin"
      )
    )
    PasswordVaultRollbackAnchorPlugin.register(
      with: flutterViewController.registrar(
        forPlugin: "PasswordVaultRollbackAnchorPlugin"
      )
    )
    SecureCommunicationAttachmentSourcePlugin.register(
      with: flutterViewController.registrar(
        forPlugin: "SecureCommunicationAttachmentSourcePlugin"
      )
    )

    super.awakeFromNib()
  }
}
