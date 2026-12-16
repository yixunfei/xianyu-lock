import Cocoa

struct SecureSecretPromptConfiguration {
  let title: String
  let message: String
  let confirmLabel: String
  let cancelLabel: String
  let invalidLabel: String
  let maximumUtf8Bytes: Int
  let allowEmpty: Bool
  let pasteLabel: String?
}

private final class PayloadFieldCellWithoutPaste: NSSecureTextFieldCell {
  private lazy var editor: NSTextView = {
    let view = PayloadFieldEditorWithoutPaste(frame: .zero)
    view.isFieldEditor = true
    view.isRichText = false
    return view
  }()

  override func fieldEditor(for controlView: NSView) -> NSTextView? {
    editor
  }
}

private final class PayloadFieldEditorWithoutPaste: NSTextView {
  override var readablePasteboardTypes: [NSPasteboard.PasteboardType] { [] }
  override var writablePasteboardTypes: [NSPasteboard.PasteboardType] { [] }

  override func readSelection(
    from pasteboard: NSPasteboard,
    type: NSPasteboard.PasteboardType
  ) -> Bool {
    false
  }
}

final class SecureSecretPromptSession: NSObject, NSTextFieldDelegate {
  typealias Completion = (_ response: [String: Any]) -> Void

  private let configuration: SecureSecretPromptConfiguration
  private weak var owner: NSWindow?
  private let completion: Completion
  private var credential: SecureSecretNativeCredential?
  private var alert: NSAlert?
  private weak var invalidLabel: NSTextField?
  private var completed = false
  private var updatingMask = false
  private var observers: [NSObjectProtocol] = []

  init(
    configuration: SecureSecretPromptConfiguration,
    owner: NSWindow,
    completion: @escaping Completion
  ) {
    self.configuration = configuration
    self.owner = owner
    self.completion = completion
  }

  func start() {
    let creation = SecureSecretNativeCredential.create(
      maximumUtf8Bytes: configuration.maximumUtf8Bytes
    )
    guard let credential = creation.credential else {
      finish(
        status: creation.statusCode == 11 ? "lockUnavailable" : "invalid",
        nativeCode: creation.statusCode
      )
      return
    }
    self.credential = credential
    presentEditor()
  }

  func cancel() { finish(status: "cancelled") }

  var sensitiveWindow: NSWindow? { alert?.window }

  func control(
    _ control: NSControl,
    textView: NSTextView,
    shouldChangeCharactersIn affectedCharRange: NSRange,
    replacementString: String?
  ) -> Bool {
    if updatingMask { return true }
    guard let credential else { return false }
    let replacement = replacementString ?? ""
    let outcome = credential.editScalarRange(
      range: affectedCharRange,
      with: replacement
    )
    guard outcome.statusCode == 0 else {
      invalidLabel?.isHidden = false
      return false
    }

    let mask = String(repeating: "•", count: outcome.scalarLength)
    updatingMask = true
    textView.string = mask
    textView.setSelectedRange(
      NSRange(location: outcome.cursorScalarOffset, length: 0)
    )
    updatingMask = false
    invalidLabel?.isHidden = true
    return false
  }

  func controlTextDidBeginEditing(_ notification: Notification) {
    guard let editor = notification.userInfo?["NSFieldEditor"] as? NSTextView else {
      return
    }
    editor.isAutomaticQuoteSubstitutionEnabled = false
    editor.isAutomaticDashSubstitutionEnabled = false
    editor.isAutomaticSpellingCorrectionEnabled = false
    editor.isAutomaticTextReplacementEnabled = false
  }

  private func presentEditor() {
    guard let owner else {
      finish(status: "unavailable")
      return
    }
    let alert = NSAlert()
    alert.messageText = configuration.title
    alert.informativeText = configuration.message
    alert.alertStyle = .informational
    alert.addButton(withTitle: configuration.confirmLabel)
    alert.addButton(withTitle: configuration.cancelLabel)

    let stack = NSStackView()
    stack.orientation = .vertical
    stack.spacing = 8
    stack.translatesAutoresizingMaskIntoConstraints = false
    let field = NSSecureTextField(
      frame: NSRect(x: 0, y: 0, width: 360, height: 24)
    )
    if configuration.pasteLabel == "" {
      field.cell = PayloadFieldCellWithoutPaste(textCell: "")
      field.isEditable = true
      field.isSelectable = true
      field.isBezeled = true
      field.drawsBackground = true
    }
    field.delegate = self
    field.allowsEditingTextAttributes = false
    field.isAutomaticTextCompletionEnabled = false
    let invalid = NSTextField(labelWithString: configuration.invalidLabel)
    invalid.textColor = .systemRed
    invalid.isHidden = true
    stack.addArrangedSubview(field)
    stack.addArrangedSubview(invalid)
    stack.widthAnchor.constraint(equalToConstant: 360).isActive = true
    alert.accessoryView = stack
    alert.window.initialFirstResponder = field
    self.alert = alert
    invalidLabel = invalid
    guard
      MacSecureDisplayGuard.protect(owner),
      MacSecureDisplayGuard.protect(alert.window)
    else {
      finish(status: "unavailable")
      return
    }
    installObservers(for: alert.window)

    alert.beginSheetModal(for: owner) { [weak self] response in
      guard let self else { return }
      if response == .alertFirstButtonReturn {
        self.accept()
      } else {
        self.finish(status: "cancelled")
      }
    }
  }

  private func accept() {
    guard let credential else {
      finish(status: "invalid")
      return
    }
    guard configuration.allowEmpty || credential.utf16Length != 0 else {
      finish(status: "invalid", nativeCode: 2)
      return
    }
    let utf16Length = credential.utf16Length
    let protection = credential.protectionCode
    let handle = credential.transferHandle()
    finish(
      status: "accepted",
      handle: handle,
      utf16Length: utf16Length,
      protection: protection
    )
  }

  private func installObservers(for window: NSWindow) {
    let center = NotificationCenter.default
    observers.append(
      center.addObserver(
        forName: NSApplication.didResignActiveNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.finish(status: "cancelled") }
    )
    observers.append(
      center.addObserver(
        forName: NSApplication.didHideNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.finish(status: "cancelled") }
    )
    observers.append(
      center.addObserver(
        forName: NSWindow.didResignKeyNotification,
        object: window,
        queue: .main
      ) { [weak self] _ in self?.finish(status: "cancelled") }
    )
  }

  private func finish(
    status: String,
    handle: UInt64? = nil,
    utf16Length: Int? = nil,
    protection: UInt8? = nil,
    nativeCode: Int32? = nil
  ) {
    guard !completed else { return }
    completed = true
    credential?.destroy()
    credential = nil
    for observer in observers {
      NotificationCenter.default.removeObserver(observer)
    }
    observers.removeAll()
    if let alert, alert.window.sheetParent != nil {
      alert.window.sheetParent?.endSheet(alert.window)
    }
    self.alert = nil
    completion([
      "protocolVersion": 1,
      "status": status,
      "handle": handle.map { NSNumber(value: $0) as Any } ?? NSNull(),
      "utf16Length": utf16Length.map { $0 as Any } ?? NSNull(),
      "protection": protection.map { Int($0) as Any } ?? NSNull(),
      "nativeCode": nativeCode.map { Int($0) as Any } ?? NSNull(),
    ])
  }
}
