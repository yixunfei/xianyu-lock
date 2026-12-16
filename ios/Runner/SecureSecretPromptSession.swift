import UIKit

struct SecureSecretPromptConfiguration {
  let title: String
  let message: String
  let confirmLabel: String
  let cancelLabel: String
  let maximumUtf8Bytes: Int
  let allowEmpty: Bool
  let pasteLabel: String?
}

final class SecureSecretPromptSession: NSObject, UITextFieldDelegate, UITextPasteDelegate {
  typealias Completion = (_ response: [String: Any]) -> Void

  private let configuration: SecureSecretPromptConfiguration
  private let presenter: UIViewController
  private let completion: Completion
  private var credential: SecureSecretNativeCredential?
  private weak var alert: UIAlertController?
  private weak var textField: UITextField?
  private var completed = false
  private var observers: [NSObjectProtocol] = []

  init(
    configuration: SecureSecretPromptConfiguration,
    presenter: UIViewController,
    completion: @escaping Completion
  ) {
    self.configuration = configuration
    self.presenter = presenter
    self.completion = completion
  }

  func start() {
    guard !UIScreen.main.isCaptured else {
      finish(status: "unavailable")
      return
    }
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
    installObservers()
    presentEditor()
  }

  func cancel() {
    finish(status: "cancelled")
  }

  func textPasteConfigurationSupporting(
    _ textPasteConfigurationSupporting: UITextPasteConfigurationSupporting,
    transform item: UITextPasteItem
  ) {
    item.setNoResult()
  }

  func textField(
    _ textField: UITextField,
    shouldChangeCharactersIn range: NSRange,
    replacementString string: String
  ) -> Bool {
    guard let credential else { return false }
    let outcome = credential.editScalarRange(range: range, with: string)
    if outcome.statusCode != 0 {
      finish(status: "invalid", nativeCode: outcome.statusCode)
      return false
    }
    let mask = String(repeating: "\u{2022}", count: outcome.scalarLength)
    textField.text = mask
    setCursor(textField, scalarOffset: outcome.cursorScalarOffset)
    return false
  }

  private func setCursor(_ field: UITextField, scalarOffset: Int) {
    guard
      let position = field.position(
        from: field.beginningOfDocument,
        offset: scalarOffset
      )
    else { return }
    field.selectedTextRange = field.textRange(from: position, to: position)
  }

  private func presentEditor() {
    let alert = UIAlertController(
      title: configuration.title,
      message: configuration.message,
      preferredStyle: .alert
    )
    alert.addTextField { [weak self] field in
      guard let self else { return }
      let secureField = field as UITextField
      // The UIKit-owned buffer contains only mask glyphs. Rust protected
      // memory is the sole persistent owner of the real credential.
      secureField.isSecureTextEntry = true
      secureField.autocorrectionType = .no
      secureField.spellCheckingType = .no
      secureField.smartDashesType = .no
      secureField.smartQuotesType = .no
      secureField.smartInsertDeleteType = .no
      secureField.textContentType = nil
      secureField.delegate = self
      if configuration.pasteLabel == "" {
        secureField.pasteConfiguration = UIPasteConfiguration(
          acceptableTypeIdentifiers: []
        )
        secureField.pasteDelegate = self
      }
      self.textField = secureField
    }
    alert.addAction(
      UIAlertAction(title: configuration.cancelLabel, style: .cancel) {
        [weak self] _ in self?.finish(status: "cancelled")
      }
    )
    alert.addAction(
      UIAlertAction(title: configuration.confirmLabel, style: .default) {
        [weak self] _ in self?.accept()
      }
    )
    self.alert = alert
    presenter.present(alert, animated: true)
  }

  private func accept() {
    guard let credential else {
      finish(status: "invalid")
      return
    }
    if !configuration.allowEmpty && credential.utf16Length == 0 {
      finish(status: "invalid", nativeCode: 2)
      return
    }
    let handle = credential.transferHandle()
    finish(
      status: "accepted",
      handle: handle,
      utf16Length: credential.utf16Length,
      protection: credential.protectionCode
    )
  }

  private func installObservers() {
    let center = NotificationCenter.default
    observers.append(
      center.addObserver(
        forName: UIApplication.didEnterBackgroundNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in self?.finish(status: "cancelled") }
    )
    observers.append(
      center.addObserver(
        forName: UIScreen.capturedDidChangeNotification,
        object: nil,
        queue: .main
      ) { [weak self] _ in
        if UIScreen.main.isCaptured {
          self?.finish(status: "unavailable")
        }
      }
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
    textField?.text = nil
    textField?.delegate = nil
    credential?.destroy()
    credential = nil
    for observer in observers {
      NotificationCenter.default.removeObserver(observer)
    }
    observers.removeAll()
    alert?.dismiss(animated: false)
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
