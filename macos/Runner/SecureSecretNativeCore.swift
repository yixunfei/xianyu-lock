import Darwin
import Foundation

private typealias CreateCredentialFunction = @convention(c) (
  UnsafePointer<UInt16>?, Int, Int, UnsafeMutablePointer<UInt64>?,
  UnsafeMutablePointer<UInt8>?
) -> Int32

private typealias EditCredentialScalarRangeFunction = @convention(c) (
  UInt64, Int, Int, UnsafePointer<UInt16>?, Int,
  UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<Int>?
) -> Int32

private typealias DestroySecretFunction = @convention(c) (UInt64) -> Int32
private typealias CredentialMetadataFunction = @convention(c) (
  UInt64, UnsafeMutablePointer<UInt8>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<UInt8>?
) -> Int32
private typealias CredentialUtf16LengthFunction = @convention(c) (
  UInt64, UnsafeMutablePointer<Int>?
) -> Int32
private typealias CredentialWriteUtf16Function = @convention(c) (
  UInt64, UnsafeMutablePointer<UInt16>?, Int
) -> Int32
private typealias SecureZeroFunction = @convention(c) (
  UnsafeMutablePointer<UInt8>?, Int
) -> Int32

private struct SecureSecretNativeApi {
  let createCredential: CreateCredentialFunction
  let editCredentialScalarRange: EditCredentialScalarRangeFunction
  let destroySecret: DestroySecretFunction
  let credentialMetadata: CredentialMetadataFunction
  let credentialUtf16Length: CredentialUtf16LengthFunction
  let credentialWriteUtf16: CredentialWriteUtf16Function
  let secureZero: SecureZeroFunction
}

final class SecureSecretNativeCore {
  static let shared = SecureSecretNativeCore()

  private let lock = NSLock()
  private var api: SecureSecretNativeApi?
  private var retainedModules: [UnsafeMutableRawPointer] = []

  private init() {}

  func load() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    if api != nil { return true }

    if let process = dlopen(nil, RTLD_NOW | RTLD_LOCAL) {
      if let resolved = resolve(from: process) {
        api = resolved
        retainedModules.append(process)
        return true
      }
      dlclose(process)
    }
    for path in candidateLibraryPaths() {
      guard let module = dlopen(path, RTLD_NOW | RTLD_LOCAL) else { continue }
      guard let resolved = resolve(from: module) else {
        dlclose(module)
        continue
      }
      api = resolved
      retainedModules.append(module)
      return true
    }
    return false
  }

  func createCredential(
    maximumUtf8Bytes: Int,
    outputHandle: UnsafeMutablePointer<UInt64>,
    outputProtection: UnsafeMutablePointer<UInt8>
  ) -> Int32 {
    guard load(), let api else { return -1 }
    return api.createCredential(
      nil, 0, maximumUtf8Bytes, outputHandle, outputProtection
    )
  }

  func editCredentialScalarRange(
    handle: UInt64,
    range: NSRange,
    replacement: UnsafeBufferPointer<UInt16>,
    outputUtf16Length: UnsafeMutablePointer<Int>,
    outputScalarLength: UnsafeMutablePointer<Int>,
    outputCursorScalarOffset: UnsafeMutablePointer<Int>
  ) -> Int32 {
    guard load(), let api else { return -1 }
    return api.editCredentialScalarRange(
      handle,
      range.location,
      range.location + range.length,
      replacement.baseAddress,
      replacement.count,
      outputUtf16Length,
      outputScalarLength,
      outputCursorScalarOffset
    )
  }

  func destroySecret(_ handle: UInt64) {
    guard handle != 0, load(), let api else { return }
    _ = api.destroySecret(handle)
  }

  func credentialMetadata(handle: UInt64) -> NativeCredentialMetadata? {
    guard handle != 0, load(), let api else { return nil }
    var kind: UInt8 = 0
    var utf8Length = 0
    var utf16Length = 0
    var scalarLength = 0
    var protection: UInt8 = 0
    let status = api.credentialMetadata(
      handle,
      &kind,
      &utf8Length,
      &utf16Length,
      &scalarLength,
      &protection
    )
    guard
      status == 0,
      kind == 1,
      utf8Length >= 0,
      utf16Length >= scalarLength,
      scalarLength >= 0,
      (UInt8(1)...UInt8(4)).contains(protection)
    else {
      return nil
    }
    return NativeCredentialMetadata(
      utf8Length: utf8Length,
      utf16Length: utf16Length,
      scalarLength: scalarLength,
      protectionCode: protection
    )
  }

  func consumeCredentialString(
    handle: UInt64,
    consumer: (String) -> Void
  ) -> Int32 {
    guard handle != 0, load(), let api else { return -1 }
    var length = 0
    var status = api.credentialUtf16Length(handle, &length)
    guard status == 0, (0...(64 * 1024)).contains(length) else {
      return status == 0 ? 2 : status
    }
    var units = [UInt16](repeating: 0, count: length)
    defer {
      units.withUnsafeMutableBytes { secureZero($0) }
    }
    status = units.withUnsafeMutableBufferPointer {
      api.credentialWriteUtf16(handle, $0.baseAddress, $0.count)
    }
    guard status == 0 else { return status }
    consumer(String(decoding: units, as: UTF16.self))
    return 0
  }

  func secureZero(_ bytes: UnsafeMutableRawBufferPointer) {
    guard !bytes.isEmpty, load(), let api,
          let baseAddress = bytes.baseAddress
    else { return }
    _ = api.secureZero(
      baseAddress.assumingMemoryBound(to: UInt8.self), bytes.count
    )
  }

  private func candidateLibraryPaths() -> [String] {
    guard let frameworks = Bundle.main.privateFrameworksURL else { return [] }
    return [
      frameworks
        .appendingPathComponent("cipher_vault_crypto_core.framework")
        .appendingPathComponent("cipher_vault_crypto_core").path,
      frameworks.appendingPathComponent("libcipher_vault_crypto_core.dylib").path,
    ]
  }

  private func resolve(
    from module: UnsafeMutableRawPointer
  ) -> SecureSecretNativeApi? {
    guard
      let create = symbol(
        "cvt_crypto_protected_secret_create_utf16", in: module,
        as: CreateCredentialFunction.self
      ),
      let editScalar = symbol(
        "cvt_crypto_protected_credential_edit_scalar_range", in: module,
        as: EditCredentialScalarRangeFunction.self
      ),
      let destroy = symbol(
        "cvt_crypto_protected_secret_destroy", in: module,
        as: DestroySecretFunction.self
      ),
      let metadata = symbol(
        "cvt_crypto_protected_secret_metadata", in: module,
        as: CredentialMetadataFunction.self
      ),
      let utf16Length = symbol(
        "cvt_crypto_protected_credential_utf16_length", in: module,
        as: CredentialUtf16LengthFunction.self
      ),
      let writeUtf16 = symbol(
        "cvt_crypto_protected_credential_write_utf16", in: module,
        as: CredentialWriteUtf16Function.self
      ),
      let zero = symbol(
        "cvt_crypto_secure_zero", in: module, as: SecureZeroFunction.self
      )
    else {
      return nil
    }
    return SecureSecretNativeApi(
      createCredential: create,
      editCredentialScalarRange: editScalar,
      destroySecret: destroy,
      credentialMetadata: metadata,
      credentialUtf16Length: utf16Length,
      credentialWriteUtf16: writeUtf16,
      secureZero: zero
    )
  }

  private func symbol<T>(
    _ name: String,
    in module: UnsafeMutableRawPointer,
    as type: T.Type
  ) -> T? {
    guard let raw = dlsym(module, name) else { return nil }
    return unsafeBitCast(raw, to: type)
  }
}

struct NativeCredentialMetadata {
  let utf8Length: Int
  let utf16Length: Int
  let scalarLength: Int
  let protectionCode: UInt8
}

struct SecureSecretNativeCredentialCreation {
  let statusCode: Int32
  let credential: SecureSecretNativeCredential?
}

struct SecureSecretNativeCredentialEditOutcome {
  let statusCode: Int32
  let utf16Length: Int
  let scalarLength: Int
  let cursorScalarOffset: Int
}

final class SecureSecretNativeCredential {
  private(set) var handle: UInt64
  let protectionCode: UInt8
  private let maximumUtf8Bytes: Int
  private(set) var utf16Length = 0
  private(set) var scalarLength = 0

  private init(handle: UInt64, protectionCode: UInt8, maximumUtf8Bytes: Int) {
    self.handle = handle
    self.protectionCode = protectionCode
    self.maximumUtf8Bytes = maximumUtf8Bytes
  }

  deinit { destroy() }

  static func create(
    maximumUtf8Bytes: Int
  ) -> SecureSecretNativeCredentialCreation {
    guard maximumUtf8Bytes > 0 else {
      return SecureSecretNativeCredentialCreation(statusCode: 2, credential: nil)
    }
    var handle: UInt64 = 0
    var protection: UInt8 = 0
    let status = SecureSecretNativeCore.shared.createCredential(
      maximumUtf8Bytes: maximumUtf8Bytes,
      outputHandle: &handle,
      outputProtection: &protection
    )
    guard status == 0, handle != 0, handle <= UInt64(Int64.max) else {
      SecureSecretNativeCore.shared.destroySecret(handle)
      return SecureSecretNativeCredentialCreation(
        statusCode: status == 0 ? 4 : status,
        credential: nil
      )
    }
    return SecureSecretNativeCredentialCreation(
      statusCode: 0,
      credential: SecureSecretNativeCredential(
        handle: handle,
        protectionCode: protection,
        maximumUtf8Bytes: maximumUtf8Bytes
      )
    )
  }

  func editScalarRange(
    range: NSRange,
    with replacement: String
  ) -> SecureSecretNativeCredentialEditOutcome {
    guard
      handle != 0,
      replacement.lengthOfBytes(using: .utf8) <= maximumUtf8Bytes,
      range.location != NSNotFound,
      range.location <= scalarLength,
      range.length <= scalarLength - range.location
    else {
      return invalidEditOutcome()
    }
    var replacementUnits = Array(replacement.utf16)
    defer {
      replacementUnits.withUnsafeMutableBytes {
        SecureSecretNativeCore.shared.secureZero($0)
      }
    }
    var nextUtf16Length = 0
    var nextScalarLength = 0
    var nextCursor = 0
    let status = replacementUnits.withUnsafeBufferPointer {
      SecureSecretNativeCore.shared.editCredentialScalarRange(
        handle: handle,
        range: range,
        replacement: $0,
        outputUtf16Length: &nextUtf16Length,
        outputScalarLength: &nextScalarLength,
        outputCursorScalarOffset: &nextCursor
      )
    }
    let outcome = SecureSecretNativeCredentialEditOutcome(
      statusCode: status,
      utf16Length: nextUtf16Length,
      scalarLength: nextScalarLength,
      cursorScalarOffset: nextCursor
    )
    guard outcome.hasValidMetadata else { return invalidEditOutcome() }
    if status == 0 {
      utf16Length = nextUtf16Length
      scalarLength = nextScalarLength
    }
    return outcome
  }

  func transferHandle() -> UInt64 {
    let transferred = handle
    handle = 0
    return transferred
  }

  func destroy() {
    guard handle != 0 else { return }
    let owned = handle
    handle = 0
    SecureSecretNativeCore.shared.destroySecret(owned)
  }

  private func invalidEditOutcome() -> SecureSecretNativeCredentialEditOutcome {
    SecureSecretNativeCredentialEditOutcome(
      statusCode: 4,
      utf16Length: utf16Length,
      scalarLength: scalarLength,
      cursorScalarOffset: 0
    )
  }
}

private extension SecureSecretNativeCredentialEditOutcome {
  var hasValidMetadata: Bool {
    statusCode != 0 ||
      (utf16Length >= scalarLength &&
        scalarLength >= 0 &&
        (0...scalarLength).contains(cursorScalarOffset))
  }
}
