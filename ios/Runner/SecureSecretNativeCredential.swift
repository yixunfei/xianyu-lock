import Foundation

struct NativeCredentialCreation {
  let statusCode: Int32
  let credential: SecureSecretNativeCredential?
}

struct NativeCredentialEditOutcome {
  let statusCode: Int32
  let utf16Length: Int
  let scalarLength: Int
  let cursorScalarOffset: Int
}

struct NativeCredentialMetadata {
  let utf8Length: Int
  let utf16Length: Int
  let scalarLength: Int
  let protectionCode: UInt8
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

  deinit {
    destroy()
  }

  static func create(maximumUtf8Bytes: Int) -> NativeCredentialCreation {
    guard maximumUtf8Bytes > 0 else {
      return NativeCredentialCreation(statusCode: 2, credential: nil)
    }
    var handle: UInt64 = 0
    var protection: UInt8 = 0
    let status = IOSSecureSecretNativeCore.shared.createCredential(
      maximumUtf8Bytes: maximumUtf8Bytes,
      outputHandle: &handle,
      outputProtection: &protection
    )
    guard status == 0, handle != 0, handle <= UInt64(Int64.max) else {
      IOSSecureSecretNativeCore.shared.destroySecret(handle)
      return NativeCredentialCreation(
        statusCode: status == 0 ? 4 : status,
        credential: nil
      )
    }
    return NativeCredentialCreation(
      statusCode: 0,
      credential: SecureSecretNativeCredential(
        handle: handle,
        protectionCode: protection,
        maximumUtf8Bytes: maximumUtf8Bytes
      )
    )
  }

  static func importUtf8(
    bytes: inout [UInt8],
    maximumUtf8Bytes: Int
  ) -> NativeCredentialCreation {
    guard maximumUtf8Bytes > 0, bytes.count <= maximumUtf8Bytes else {
      return NativeCredentialCreation(statusCode: 2, credential: nil)
    }
    var handle: UInt64 = 0
    var protection: UInt8 = 0
    let status = bytes.withUnsafeBufferPointer {
      IOSSecureSecretNativeCore.shared.createCredential(
        utf8Bytes: $0,
        maximumUtf8Bytes: maximumUtf8Bytes,
        outputHandle: &handle,
        outputProtection: &protection
      )
    }
    guard status == 0, handle != 0, handle <= UInt64(Int64.max) else {
      IOSSecureSecretNativeCore.shared.destroySecret(handle)
      return NativeCredentialCreation(
        statusCode: status == 0 ? 4 : status,
        credential: nil
      )
    }
    return NativeCredentialCreation(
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
  ) -> NativeCredentialEditOutcome {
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
    defer { secureZero(&replacementUnits) }
    var nextUtf16Length = 0
    var nextScalarLength = 0
    var nextCursor = 0
    let status = replacementUnits.withUnsafeBufferPointer {
      IOSSecureSecretNativeCore.shared.editCredentialScalarRange(
        handle: handle,
        range: range,
        replacement: $0,
        outputUtf16Length: &nextUtf16Length,
        outputScalarLength: &nextScalarLength,
        outputCursorScalarOffset: &nextCursor
      )
    }
    let outcome = NativeCredentialEditOutcome(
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
    IOSSecureSecretNativeCore.shared.destroySecret(owned)
  }

  private func secureZero(_ units: inout [UInt16]) {
    units.withUnsafeMutableBytes {
      IOSSecureSecretNativeCore.shared.secureZero($0)
    }
  }

  private func invalidEditOutcome() -> NativeCredentialEditOutcome {
    NativeCredentialEditOutcome(
      statusCode: 4,
      utf16Length: utf16Length,
      scalarLength: scalarLength,
      cursorScalarOffset: 0
    )
  }
}

private extension NativeCredentialEditOutcome {
  var hasValidMetadata: Bool {
    statusCode != 0 ||
      (utf16Length >= scalarLength &&
        scalarLength >= 0 &&
        (0...scalarLength).contains(cursorScalarOffset))
  }
}
