import FlutterMacOS
import Foundation
import Security

/// Keychain-backed bounded record storage shared by rollback anchors and the
/// opt-in steganography recognition index. The channel exposes only opaque,
/// fixed-size records and compare-and-write semantics.
final class PasswordVaultRollbackAnchorPlugin: NSObject, FlutterPlugin {
  private static let channelName =
    "app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor"

  private let store = MacRollbackAnchorKeychainStore()
  private let operationQueue = DispatchQueue(
    label: "app.vocabulary.cipherVaultToolbox.rollbackAnchorKeychain"
  )

  static func register(with registrar: FlutterPluginRegistrar) {
    let channel = FlutterMethodChannel(
      name: channelName,
      binaryMessenger: registrar.messenger
    )
    registrar.addMethodCallDelegate(
      PasswordVaultRollbackAnchorPlugin(),
      channel: channel
    )
  }

  func handle(_ call: FlutterMethodCall, result: @escaping FlutterResult) {
    guard call.method == "read" || call.method == "compareAndWrite" else {
      result(FlutterMethodNotImplemented)
      return
    }
    let store = self.store
    operationQueue.async { [store] in
      let response: Any?
      do {
        switch call.method {
        case "read":
          response = try store.read(arguments: call.arguments)
        case "compareAndWrite":
          response = try store.compareAndWrite(arguments: call.arguments)
        default:
          response = FlutterMethodNotImplemented
        }
      } catch {
        response = FlutterError(
          code: "secure_storage_unavailable",
          message: nil,
          details: nil
        )
      }
      DispatchQueue.main.async {
        result(response)
      }
    }
  }
}

/// Bounded, non-synchronizing Keychain record store.
///
/// Keychain supplies encryption and integrity. The application does not add a
/// second cryptographic layer here. A process-local lock and the plugin's
/// serial queue make each read/compare/write operation indivisible within the
/// app process. Keychain duplicate/missing transition races return conflicts;
/// no cross-process atomic compare-and-write guarantee is claimed here.
final class MacRollbackAnchorKeychainStore {
  private static let serviceName =
    "app.vocabulary.cipherVaultToolbox.passwordVaultRollbackAnchor.v1"
  private static let countAccount = "__anchor_count_v1__"
  private static let countMagic = Array("CVTAC001".utf8)
  private static let recordBytes = 136
  private static let maximumPayloadBytes = 192
  private static let countRecordBytes = 12
  private static let maximumStorageEntries: UInt32 = 4096
  private let lock = NSLock()

  func read(arguments: Any?) throws -> FlutterStandardTypedData? {
    let storageKey = try parseReadArguments(arguments)
    return try withLock {
      guard let data = try readData(account: storageKey) else {
        return nil
      }
      guard data.count == Self.recordBytes else {
        throw StoreError.keychainFailure
      }
      return FlutterStandardTypedData(bytes: data)
    }
  }

  func compareAndWrite(arguments: Any?) throws -> String {
    let request = try parseCompareAndWriteArguments(arguments)
    return try withLock {
      let current = try readData(account: request.storageKey)
      guard request.expectedPresent == (current != nil) else {
        return "conflict"
      }
      guard !request.expectedPresent || current == request.expected else {
        return "conflict"
      }
      if !request.expectedPresent {
        try reserveCreationCapacity()
      }
      do {
        try writeData(
          request.value,
          account: request.storageKey,
          replacing: current != nil,
          requiredBytes: Self.recordBytes
        )
      } catch StoreError.compareConflict {
        return "conflict"
      }
      return "written"
    }
  }

  private func withLock<T>(_ operation: () throws -> T) rethrows -> T {
    lock.lock()
    defer { lock.unlock() }
    return try operation()
  }

  private func parseReadArguments(_ arguments: Any?) throws -> String {
    guard
      let dictionary = arguments as? [String: Any],
      Set(dictionary.keys) == Set<String>(["storageKey"]),
      let storageKey = dictionary["storageKey"] as? String,
      isStorageKey(storageKey)
    else {
      throw StoreError.invalidArguments
    }
    return storageKey
  }

  private func parseCompareAndWriteArguments(
    _ arguments: Any?
  ) throws -> CompareAndWriteRequest {
    let requiredKeys: Set<String> = [
      "storageKey", "expectedPresent", "expectedBytes", "valueBytes",
    ]
    guard
      let dictionary = arguments as? [String: Any],
      Set(dictionary.keys) == requiredKeys,
      let storageKey = dictionary["storageKey"] as? String,
      isStorageKey(storageKey),
      let expectedPresent = dictionary["expectedPresent"] as? Bool,
      let value = recordData(dictionary["valueBytes"])
    else {
      throw StoreError.invalidArguments
    }
    let rawExpected = dictionary["expectedBytes"]
    let expected = recordData(rawExpected)
    guard
      (expectedPresent && expected != nil) ||
        (!expectedPresent && rawExpected is NSNull)
    else {
      throw StoreError.invalidArguments
    }
    return CompareAndWriteRequest(
      storageKey: storageKey,
      expectedPresent: expectedPresent,
      expected: expected,
      value: value
    )
  }

  private func isStorageKey(_ value: String) -> Bool {
    guard value.utf8.count == 64 else {
      return false
    }
    return value.utf8.allSatisfy { byte in
      (byte >= 48 && byte <= 57) || (byte >= 97 && byte <= 102)
    }
  }

  private func recordData(_ value: Any?) -> Data? {
    guard let typedData = value as? FlutterStandardTypedData else {
      return nil
    }
    let data = typedData.data
    guard
      data.count == Self.recordBytes,
      data.count <= Self.maximumPayloadBytes
    else {
      return nil
    }
    return data
  }

  private func baseQuery(account: String) -> [String: Any] {
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: false,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }

  private func readData(account: String) throws -> Data? {
    var query = baseQuery(account: account)
    query[kSecReturnData as String] = kCFBooleanTrue
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess, let data = result as? Data else {
      throw StoreError.keychainFailure
    }
    return data
  }

  private func writeData(
    _ data: Data,
    account: String,
    replacing: Bool,
    requiredBytes: Int
  ) throws {
    guard
      data.count == requiredBytes,
      data.count <= Self.maximumPayloadBytes
    else {
      throw StoreError.invalidArguments
    }
    let status: OSStatus
    if replacing {
      status = SecItemUpdate(
        baseQuery(account: account) as CFDictionary,
        [kSecValueData as String: data] as CFDictionary
      )
    } else {
      var attributes = baseQuery(account: account)
      attributes[kSecValueData as String] = data
      attributes[kSecAttrAccessible as String] =
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly
      status = SecItemAdd(attributes as CFDictionary, nil)
    }
    if status == errSecDuplicateItem || status == errSecItemNotFound {
      throw StoreError.compareConflict
    }
    guard status == errSecSuccess else {
      throw StoreError.keychainFailure
    }
  }

  private func reserveCreationCapacity() throws {
    let state = try readCount()
    guard state.count < Self.maximumStorageEntries else {
      throw StoreError.capacityExhausted
    }
    let next = encodeCount(state.count + 1)
    // Reserve before creation so a crash can only overestimate usage; it can
    // never make the counter underestimate the number of created records.
    try writeData(
      next,
      account: Self.countAccount,
      replacing: state.exists,
      requiredBytes: Self.countRecordBytes
    )
  }

  private func readCount() throws -> CountState {
    guard let data = try readData(account: Self.countAccount) else {
      return CountState(count: 0, exists: false)
    }
    guard data.count == Self.countRecordBytes else {
      throw StoreError.keychainFailure
    }
    let bytes = [UInt8](data)
    guard Array(bytes[0..<Self.countMagic.count]) == Self.countMagic else {
      throw StoreError.keychainFailure
    }
    let offset = Self.countMagic.count
    let count =
      UInt32(bytes[offset]) << 24 |
      UInt32(bytes[offset + 1]) << 16 |
      UInt32(bytes[offset + 2]) << 8 |
      UInt32(bytes[offset + 3])
    guard count <= Self.maximumStorageEntries else {
      throw StoreError.keychainFailure
    }
    return CountState(count: count, exists: true)
  }

  private func encodeCount(_ count: UInt32) -> Data {
    var bytes = Self.countMagic
    bytes.append(UInt8((count >> 24) & 0xff))
    bytes.append(UInt8((count >> 16) & 0xff))
    bytes.append(UInt8((count >> 8) & 0xff))
    bytes.append(UInt8(count & 0xff))
    return Data(bytes)
  }

  private struct CompareAndWriteRequest {
    let storageKey: String
    let expectedPresent: Bool
    let expected: Data?
    let value: Data
  }

  private struct CountState {
    let count: UInt32
    let exists: Bool
  }

  private enum StoreError: Error {
    case invalidArguments
    case keychainFailure
    case compareConflict
    case capacityExhausted
  }
}
