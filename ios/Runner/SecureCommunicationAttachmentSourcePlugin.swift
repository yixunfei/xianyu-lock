import Foundation
import Flutter
import UIKit

/// Resolves a document picker URL into an app-private, bounded source file.
///
/// The security-scoped URL and file bytes never cross the Flutter channel. A
/// short-lived request owns the picker and the copy; callers must release the
/// returned source after Rust has finished preparing the attachment.
final class SecureCommunicationAttachmentSourcePlugin: NSObject,
  FlutterPlugin,
  UIDocumentPickerDelegate
{
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/communication_attachment_source"
  private static let copyBufferBytes = 256 * 1024
  private static let maximumFileBytes: Int64 = 1024 * 1024 * 1024
  private static let maximumIdLength = 128
  private static let maximumUriLength = 4096

  private var pending: Request?
  private var picker: UIDocumentPickerViewController?
  private var sources: [String: URL] = [:]

  override init() {
    super.init()
    Self.cleanupStaleSources()
  }

  deinit {
    pending?.cancelIfMatching(pending?.id ?? "")
    picker?.dismiss(animated: false)
    for source in sources.values {
      try? FileManager.default.removeItem(at: source)
    }
  }

  static func register(with registrar: FlutterPluginRegistrar) {
    let instance = SecureCommunicationAttachmentSourcePlugin()
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger()
    )
    registrar.addMethodCallDelegate(instance, channel: channel)
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard let arguments = call.arguments as? [String: Any],
      let id = arguments["id"] as? String,
      Self.validId(id)
    else {
      result(FlutterError(code: "invalid", message: "Invalid source request", details: nil))
      return
    }

    switch call.method {
    case "pick":
      pick(id: id, arguments: arguments, result: result)
    case "release":
      guard Set(arguments.keys) == Set<String>(["id"]) else {
        result(FlutterError(code: "invalid", message: "Invalid source release", details: nil))
        return
      }
      if let source = sources.removeValue(forKey: id) {
        try? FileManager.default.removeItem(at: source)
      }
      result(Self.response(id: id, status: "released"))
    case "cancel":
      guard Set(arguments.keys) == Set<String>(["id"]) else {
        result(FlutterError(code: "invalid", message: "Invalid source cancellation", details: nil))
        return
      }
      if let source = sources.removeValue(forKey: id) {
        try? FileManager.default.removeItem(at: source)
      }
      if let request = pending, request.id == id {
        request.cancelIfMatching(id)
        picker?.dismiss(animated: false)
        picker = nil
        finish(request, value: Self.response(id: id, status: "cancelled"))
      }
      result(Self.response(id: id, status: "cancelled"))
    default:
      result(FlutterMethodNotImplemented)
    }
  }

  private func pick(
    id: String,
    arguments: [String: Any],
    result: @escaping FlutterResult
  ) {
    guard Set(arguments.keys) == Set<String>(["id", "maxBytes"]),
      let maxBytes = Self.exactInt64(arguments["maxBytes"]),
      maxBytes > 0,
      maxBytes <= Self.maximumFileBytes
    else {
      result(FlutterError(code: "invalid", message: "Invalid source limit", details: nil))
      return
    }
    guard pending == nil, sources[id] == nil else {
      result(Self.response(id: id, status: "busy"))
      return
    }
    guard let presenter = Self.activePresenter() else {
      result(Self.response(id: id, status: "unavailable"))
      return
    }

    let request = Request(id: id, maxBytes: maxBytes, result: result)
    pending = request
    let picker = UIDocumentPickerViewController(
      documentTypes: ["public.item"],
      in: .import
    )
    picker.delegate = self
    picker.allowsMultipleSelection = false
    self.picker = picker
    presenter.present(picker, animated: true)
  }

  func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
    guard controller === picker, let request = pending else { return }
    picker = nil
    guard let url = urls.first,
      url.absoluteString.count <= Self.maximumUriLength
    else {
      finish(request, value: Self.response(id: request.id, status: "invalid"))
      return
    }
    let scoped = url.startAccessingSecurityScopedResource()
    guard scoped || url.isFileURL else {
      finish(request, value: Self.response(id: request.id, status: "invalid"))
      return
    }
    DispatchQueue.global(qos: .userInitiated).async { [weak self] in
      let materialized = Self.copySource(url: url, request: request)
      if scoped { url.stopAccessingSecurityScopedResource() }
      DispatchQueue.main.async {
        guard let self else {
          materialized.url.map { try? FileManager.default.removeItem(at: $0) }
          return
        }
        if request.isCancelled || self.pending !== request {
          materialized.url.map { try? FileManager.default.removeItem(at: $0) }
          if self.pending === request { self.pending = nil }
          return
        }
        if let source = materialized.url {
          self.sources[request.id] = source
        }
        self.finish(request, value: materialized.response)
      }
    }
  }

  func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
    guard controller === picker, let request = pending else { return }
    picker = nil
    finish(request, value: Self.response(id: request.id, status: "cancelled"))
  }

  private func finish(_ request: Request, value: [String: Any?]) {
    if pending === request { pending = nil }
    request.complete(value)
  }

  private static func copySource(url: URL, request: Request) -> Materialized {
    let target = FileManager.default.temporaryDirectory
      .appendingPathComponent("cvt-\(request.id)-\(UUID().uuidString).source", isDirectory: false)
    var committed = false
    var input: InputStream?
    var output: OutputStream?
    defer {
      input?.close()
      output?.close()
      if !committed { try? FileManager.default.removeItem(at: target) }
    }
    do {
      input = InputStream(url: url)
      output = OutputStream(url: target, append: false)
      guard let input, let output else { throw CopyError.invalid }
      input.open()
      output.open()
      var buffer = [UInt8](repeating: 0, count: copyBufferBytes)
      var length: Int64 = 0
      while true {
        if request.isCancelled { return Materialized(response: response(id: request.id, status: "cancelled")) }
        let read = buffer.withUnsafeMutableBufferPointer { pointer in
          input.read(pointer.baseAddress!, maxLength: pointer.count)
        }
        if read < 0 { throw input.streamError ?? CopyError.invalid }
        if read == 0 { break }
        if length > request.maxBytes - Int64(read) { return Materialized(response: response(id: request.id, status: "tooLarge")) }
        var offset = 0
        while offset < read {
          let written = buffer.withUnsafeBufferPointer { pointer in
            output.write(
              pointer.baseAddress!.advanced(by: offset),
              maxLength: read - offset
            )
          }
          if written <= 0 { throw output.streamError ?? CopyError.invalid }
          offset += written
        }
        length += Int64(read)
      }
      guard !request.isCancelled else {
        return Materialized(response: response(id: request.id, status: "cancelled"))
      }
      guard length > 0 else {
        return Materialized(response: response(id: request.id, status: "empty"))
      }
      try FileManager.default.setAttributes(
        [.protectionKey: FileProtectionType.complete],
        ofItemAtPath: target.path
      )
      committed = true
      return Materialized(
        response: response(id: request.id, status: "selected", path: target.path, length: length),
        url: target
      )
    } catch {
      return Materialized(response: response(id: request.id, status: request.isCancelled ? "cancelled" : "invalid"))
    }
  }

  private static func activePresenter() -> UIViewController? {
    let scenes = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }
    let window = scenes.first(where: { $0.activationState == .foregroundActive })?.windows
      .first(where: { $0.isKeyWindow })
    var presenter = window?.rootViewController
    while let presented = presenter?.presentedViewController { presenter = presented }
    return presenter
  }

  private static func cleanupStaleSources() {
    let directory = FileManager.default.temporaryDirectory
    let urls = (try? FileManager.default.contentsOfDirectory(
      at: directory, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey]
    )) ?? []
    for url in urls {
      let name = url.deletingPathExtension().lastPathComponent
      guard url.pathExtension == "source", name.hasPrefix("cvt-"), name.count >= 42,
            UUID(uuidString: String(name.suffix(36))) != nil,
            name.dropLast(36).last == "-",
            validId(String(name.dropFirst(4).dropLast(37))),
            let attributes = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
            attributes.isRegularFile == true, attributes.isSymbolicLink != true else { continue }
      try? FileManager.default.removeItem(at: url)
    }
  }

  private static func validId(_ id: String) -> Bool {
    !id.isEmpty && id.count <= maximumIdLength && id.allSatisfy {
      $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-" || $0 == "_")
    }
  }

  private static func exactInt64(_ value: Any?) -> Int64? {
    if let value = value as? Int { return Int64(value) }
    if let value = value as? Int64 { return value }
    if let value = value as? NSNumber,
      CFGetTypeID(value) != CFBooleanGetTypeID(),
      value.doubleValue.isFinite,
      value.doubleValue.rounded(.towardZero) == value.doubleValue,
      value.int64Value >= 0,
      value.int64Value <= Self.maximumFileBytes,
      NSNumber(value: value.int64Value) == value
    { return value.int64Value }
    return nil
  }

  private static func response(id: String, status: String, path: String? = nil, length: Int64? = nil) -> [String: Any?] {
    ["id": id, "status": status, "path": path, "length": length]
  }

  private final class Request {
    let id: String
    let maxBytes: Int64
    let result: FlutterResult
    private let lock = NSLock()
    private var cancelled = false
    private var completed = false

    init(id: String, maxBytes: Int64, result: @escaping FlutterResult) {
      self.id = id
      self.maxBytes = maxBytes
      self.result = result
    }

    var isCancelled: Bool { lock.lock(); defer { lock.unlock() }; return cancelled }

    func cancelIfMatching(_ id: String) {
      guard self.id == id else { return }
      lock.lock(); cancelled = true; lock.unlock()
    }

    func complete(_ value: [String: Any?]) {
      lock.lock()
      guard !completed else { lock.unlock(); return }
      completed = true
      lock.unlock()
      result(value)
    }
  }

  private struct Materialized {
    let response: [String: Any?]
    let url: URL?

    init(response: [String: Any?], url: URL? = nil) {
      self.response = response
      self.url = url
    }
  }

  private enum CopyError: Error { case invalid }
}
