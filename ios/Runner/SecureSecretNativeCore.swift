import Darwin
import Foundation

private typealias IOSCreateCredentialFunction = @convention(c) (
  UnsafePointer<UInt16>?, Int, Int, UnsafeMutablePointer<UInt64>?,
  UnsafeMutablePointer<UInt8>?
) -> Int32
private typealias IOSCreateCredentialUtf8Function = @convention(c) (
  UnsafePointer<UInt8>?, Int, Int, UnsafeMutablePointer<UInt64>?,
  UnsafeMutablePointer<UInt8>?
) -> Int32

private typealias IOSEditCredentialScalarRangeFunction = @convention(c) (
  UInt64, Int, Int, UnsafePointer<UInt16>?, Int,
  UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<Int>?
) -> Int32

private typealias IOSDestroySecretFunction = @convention(c) (UInt64) -> Int32
private typealias IOSCredentialMetadataFunction = @convention(c) (
  UInt64, UnsafeMutablePointer<UInt8>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<Int>?, UnsafeMutablePointer<Int>?,
  UnsafeMutablePointer<UInt8>?
) -> Int32
private typealias IOSCredentialUtf8LengthFunction = @convention(c) (
  UInt64, UnsafeMutablePointer<Int>?
) -> Int32
private typealias IOSCredentialWriteUtf8Function = @convention(c) (
  UInt64, UnsafeMutablePointer<UInt8>?, Int
) -> Int32
private typealias IOSCredentialUtf16LengthFunction = @convention(c) (
  UInt64, UnsafeMutablePointer<Int>?
) -> Int32
private typealias IOSCredentialWriteUtf16Function = @convention(c) (
  UInt64, UnsafeMutablePointer<UInt16>?, Int
) -> Int32
private typealias IOSSecureZeroFunction = @convention(c) (
  UnsafeMutablePointer<UInt8>?, Int
) -> Int32

private struct IOSSecureSecretNativeApi {
  let createCredential: IOSCreateCredentialFunction
  let createCredentialUtf8: IOSCreateCredentialUtf8Function
  let editCredentialScalarRange: IOSEditCredentialScalarRangeFunction
  let destroySecret: IOSDestroySecretFunction
  let credentialMetadata: IOSCredentialMetadataFunction
  let credentialUtf8Length: IOSCredentialUtf8LengthFunction
  let credentialWriteUtf8: IOSCredentialWriteUtf8Function
  let credentialUtf16Length: IOSCredentialUtf16LengthFunction
  let credentialWriteUtf16: IOSCredentialWriteUtf16Function
  let secureZero: IOSSecureZeroFunction
}

final class IOSSecureSecretNativeCore {
  static let shared = IOSSecureSecretNativeCore()

  private let lock = NSLock()
  private var api: IOSSecureSecretNativeApi?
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

  func createCredential(
    utf8Bytes: UnsafeBufferPointer<UInt8>,
    maximumUtf8Bytes: Int,
    outputHandle: UnsafeMutablePointer<UInt64>,
    outputProtection: UnsafeMutablePointer<UInt8>
  ) -> Int32 {
    guard load(), let api else { return -1 }
    return api.createCredentialUtf8(
      utf8Bytes.baseAddress,
      utf8Bytes.count,
      maximumUtf8Bytes,
      outputHandle,
      outputProtection
    )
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
      utf16Length >= 0,
      scalarLength >= 0,
      utf16Length >= scalarLength,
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

  func copyCredentialBytes(
    handle: UInt64,
    maximumUtf8Bytes: Int
  ) -> [UInt8]? {
    guard
      handle != 0,
      maximumUtf8Bytes > 0,
      load(),
      let api
    else {
      return nil
    }
    var length = 0
    guard api.credentialUtf8Length(handle, &length) == 0,
          (0...maximumUtf8Bytes).contains(length)
    else { return nil }
    var bytes = [UInt8](repeating: 0, count: length)
    let status = bytes.withUnsafeMutableBufferPointer {
      api.credentialWriteUtf8(handle, $0.baseAddress, $0.count)
    }
    if status != 0 {
      bytes.withUnsafeMutableBytes { secureZero($0) }
      return nil
    }
    return bytes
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
    guard !bytes.isEmpty, let baseAddress = bytes.baseAddress else { return }
    if load(), let api,
       api.secureZero(
         baseAddress.assumingMemoryBound(to: UInt8.self), bytes.count
       ) == 0
    {
      return
    }
    cvt_darwin_secure_zero(baseAddress, bytes.count)
  }

  private func candidateLibraryPaths() -> [String] {
    guard let frameworks = Bundle.main.privateFrameworksURL else { return [] }
    return [
      frameworks
        .appendingPathComponent("cipher_vault_crypto_core.framework")
        .appendingPathComponent("cipher_vault_crypto_core").path,
    ]
  }

  private func resolve(
    from module: UnsafeMutableRawPointer
  ) -> IOSSecureSecretNativeApi? {
    guard
      let create = symbol(
        "cvt_crypto_protected_secret_create_utf16", in: module,
        as: IOSCreateCredentialFunction.self
      ),
      let editScalar = symbol(
        "cvt_crypto_protected_credential_edit_scalar_range", in: module,
        as: IOSEditCredentialScalarRangeFunction.self
      ),
      let createUtf8 = symbol(
        "cvt_crypto_protected_secret_create_utf8", in: module,
        as: IOSCreateCredentialUtf8Function.self
      ),
      let destroy = symbol(
        "cvt_crypto_protected_secret_destroy", in: module,
        as: IOSDestroySecretFunction.self
      ),
      let metadata = symbol(
        "cvt_crypto_protected_secret_metadata", in: module,
        as: IOSCredentialMetadataFunction.self
      ),
      let utf8Length = symbol(
        "cvt_crypto_protected_credential_utf8_length", in: module,
        as: IOSCredentialUtf8LengthFunction.self
      ),
      let writeUtf8 = symbol(
        "cvt_crypto_protected_credential_write_utf8", in: module,
        as: IOSCredentialWriteUtf8Function.self
      ),
      let utf16Length = symbol(
        "cvt_crypto_protected_credential_utf16_length", in: module,
        as: IOSCredentialUtf16LengthFunction.self
      ),
      let writeUtf16 = symbol(
        "cvt_crypto_protected_credential_write_utf16", in: module,
        as: IOSCredentialWriteUtf16Function.self
      ),
      let zero = symbol(
        "cvt_crypto_secure_zero", in: module,
        as: IOSSecureZeroFunction.self
      )
    else {
      return nil
    }
    return IOSSecureSecretNativeApi(
      createCredential: create,
      createCredentialUtf8: createUtf8,
      editCredentialScalarRange: editScalar,
      destroySecret: destroy,
      credentialMetadata: metadata,
      credentialUtf8Length: utf8Length,
      credentialWriteUtf8: writeUtf8,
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
