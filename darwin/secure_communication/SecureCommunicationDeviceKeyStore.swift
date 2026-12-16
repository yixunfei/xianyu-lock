import CryptoKit
import Darwin
import Foundation
import Security

enum SecureCommunicationDarwinDeviceKeyStoreOutcome {
  case ready
  case unavailable
  case corrupt
  case indeterminate
}

/// A device-only Keychain root used to derive purpose-separated wrapping keys.
///
/// This store claims OS/device-only binding, not Secure Enclave or hardware
/// binding. Derived bytes are written into the caller-owned native buffer.
final class SecureCommunicationDarwinDeviceKeyStore {
  static let keyBytes = 32

  private static let serviceName =
    "app.vocabulary.cipherVaultToolbox.secureCommunicationDeviceKey.v1"
  private static let rootAccount = "device_key_hmac_root_v1"
  private static let supportedPurposes: Set<UInt32> = [1, 2, 255]
  private static let derivationDomain = Array(
    "CVT/device-key-derive/apple-keychain-hmac-sha256/v1\0".utf8
  )

  private let lock = NSLock()

  func loadOrCreate(
    keyId: UnsafeBufferPointer<UInt8>,
    purpose: UInt32,
    output: UnsafeMutableBufferPointer<UInt8>
  ) -> SecureCommunicationDarwinDeviceKeyStoreOutcome {
    for index in output.indices {
      output[index] = 0
    }
    guard
      keyId.count == Self.keyBytes,
      keyId.contains(where: { $0 != 0 }),
      Self.supportedPurposes.contains(purpose),
      output.count == Self.keyBytes
    else {
      return .unavailable
    }
    lock.lock()
    defer { lock.unlock() }
    do {
      var root = try loadOrCreateRoot()
      defer { Self.wipe(&root) }
      return derive(root: root, keyId: keyId, purpose: purpose, output: output)
        ? .ready
        : .corrupt
    } catch StoreError.unavailable {
      return .unavailable
    } catch StoreError.corrupt {
      return .corrupt
    } catch {
      return .indeterminate
    }
  }

  private func derive(
    root: [UInt8],
    keyId: UnsafeBufferPointer<UInt8>,
    purpose: UInt32,
    output: UnsafeMutableBufferPointer<UInt8>
  ) -> Bool {
    var message = Self.derivationDomain
    message.append(UInt8((purpose >> 24) & 0xff))
    message.append(UInt8((purpose >> 16) & 0xff))
    message.append(UInt8((purpose >> 8) & 0xff))
    message.append(UInt8(purpose & 0xff))
    message.append(contentsOf: keyId)
    defer { Self.wipe(&message) }
    var rootData = Data(root)
    defer { Self.wipe(&rootData) }
    var messageData = Data(message)
    defer { Self.wipe(&messageData) }
    let code = HMAC<SHA256>.authenticationCode(
      for: messageData,
      using: SymmetricKey(data: rootData)
    )
    guard code.count == Self.keyBytes, let destination = output.baseAddress else {
      return false
    }
    code.withUnsafeBytes { source in
      destination.update(
        from: source.baseAddress!.assumingMemoryBound(to: UInt8.self),
        count: Self.keyBytes
      )
    }
    return output.contains(where: { $0 != 0 })
  }

  private func loadOrCreateRoot() throws -> [UInt8] {
    switch try readRoot() {
    case .found(let root):
      return root
    case .missing:
      if try conflictingItemExists() {
        throw StoreError.corrupt
      }
      try createRoot()
      guard case .found(let root) = try readRoot() else {
        throw StoreError.indeterminate
      }
      return root
    }
  }

  private func readRoot() throws -> RootReadResult {
    var query = expectedItemQuery()
    query[kSecReturnData as String] = kCFBooleanTrue
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var rawResult: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &rawResult)
    if status == errSecItemNotFound {
      return .missing
    }
    guard status == errSecSuccess else {
      throw classify(status)
    }
    guard var data = rawResult as? Data else {
      throw StoreError.corrupt
    }
    rawResult = nil
    defer { Self.wipe(&data) }
    let root = [UInt8](data)
    guard root.count == Self.keyBytes, root.contains(where: { $0 != 0 }) else {
      throw StoreError.corrupt
    }
    return .found(root)
  }

  private func conflictingItemExists() throws -> Bool {
    var query = baseQuery()
    query[kSecAttrSynchronizable as String] = kSecAttrSynchronizableAny
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    let status = SecItemCopyMatching(query as CFDictionary, nil)
    switch status {
    case errSecSuccess:
      return true
    case errSecItemNotFound:
      return false
    default:
      throw classify(status)
    }
  }

  private func createRoot() throws {
    var root = [UInt8](repeating: 0, count: Self.keyBytes)
    defer { Self.wipe(&root) }
    let randomStatus = root.withUnsafeMutableBytes { buffer in
      SecRandomCopyBytes(kSecRandomDefault, buffer.count, buffer.baseAddress!)
    }
    guard randomStatus == errSecSuccess, root.contains(where: { $0 != 0 })
    else {
      throw StoreError.indeterminate
    }
    var rootData = Data(root)
    defer { Self.wipe(&rootData) }
    var attributes = expectedItemQuery()
    attributes[kSecValueData as String] = rootData
    let status = SecItemAdd(attributes as CFDictionary, nil)
    if status == errSecDuplicateItem {
      return
    }
    guard status == errSecSuccess else {
      throw classify(status)
    }
  }

  private func baseQuery() -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: Self.rootAccount,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }

  private func expectedItemQuery() -> [String: Any] {
    var query = baseQuery()
    query[kSecAttrSynchronizable as String] = false
    query[kSecAttrAccessible as String] =
      kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    return query
  }

  private func classify(_ status: OSStatus) -> StoreError {
    switch status {
    case errSecInteractionNotAllowed, errSecAuthFailed, errSecNotAvailable,
         errSecMissingEntitlement:
      return .unavailable
    case errSecDecode:
      return .corrupt
    default:
      return .indeterminate
    }
  }

  private static func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
      if let address = buffer.baseAddress, !buffer.isEmpty {
        explicit_bzero(address, buffer.count)
      }
    }
    bytes.removeAll(keepingCapacity: false)
  }

  private static func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
      if let address = buffer.baseAddress, !buffer.isEmpty {
        explicit_bzero(address, buffer.count)
      }
    }
    data.removeAll(keepingCapacity: false)
  }

  private enum RootReadResult {
    case found([UInt8])
    case missing
  }

  private enum StoreError: Error {
    case unavailable
    case corrupt
    case indeterminate
  }
}
