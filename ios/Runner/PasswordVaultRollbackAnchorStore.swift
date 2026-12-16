import Darwin
import Flutter
import Foundation
import Security

/// Bounded, non-migrating high-water storage for rollback signals.
/// Keychain supplies device encryption and integrity; this class does not add
/// an application-defined cryptographic layer.
final class PasswordVaultRollbackAnchorStore:
  SecureCommunicationDarwinCheckpointStore
{
  static let channelName =
    "app.vocabulary.cipher_vault_toolbox/password_vault_rollback_anchor"

  private static let serviceName =
    "app.vocabulary.cipherVaultToolbox.passwordVaultRollbackAnchor.v1"
  private static let countAccount = "__anchor_count_v1__"
  private static let countMagic = Array("CVTAC001".utf8)
  private static let recordBytes = 136
  private static let nativeStorageKeyBytes = 32
  private static let maxPayloadBytes = 192
  private static let countRecordBytes = 12
  private static let maxStorageEntries: UInt32 = 4096
  private static let storageKeyPattern = "^[0-9a-f]{64}$"
  private static let hexDigits = Array("0123456789abcdef".utf8)
  private let lock = NSLock()

  func read(arguments: Any?) throws -> FlutterStandardTypedData? {
    let parsed = try parseArguments(arguments)
    return try withLock {
      guard let data = try readData(storageKey: parsed.storageKey) else {
        return nil
      }
      return FlutterStandardTypedData(bytes: data)
    }
  }

  func compareAndWrite(arguments: Any?) throws -> String {
    let parsed = try parseArguments(arguments)
    guard
      let expectedPresent = parsed.dictionary["expectedPresent"] as? Bool,
      let value = typedData(parsed.dictionary["valueBytes"])
    else {
      throw RollbackAnchorError.invalidArguments
    }
    let expected = typedData(parsed.dictionary["expectedBytes"])
    guard expectedPresent == (expected != nil) else {
      throw RollbackAnchorError.invalidArguments
    }

    return try withLock {
      var current = try readData(storageKey: parsed.storageKey)
      defer { Self.wipe(&current) }
      let matches = expectedPresent
        ? current != nil && expected != nil && Self.matches(current!, expected!)
        : current == nil
      guard matches else {
        return "conflict"
      }
      if !expectedPresent {
        try reserveCreationCapacity()
      }
      do {
        try writeData(
          value,
          storageKey: parsed.storageKey,
          replacing: current != nil
        )
      } catch RollbackAnchorError.compareConflict {
        return "conflict"
      }
      return "written"
    }
  }

  func readForNative(
    storageKey: UnsafeBufferPointer<UInt8>,
    output: UnsafeMutableBufferPointer<UInt8>
  ) -> SecureCommunicationDarwinCheckpointReadOutcome {
    output.baseAddress?.update(repeating: 0, count: output.count)
    guard
      storageKey.count == Self.nativeStorageKeyBytes,
      output.count == Self.recordBytes,
      let encodedStorageKey = encodeNativeStorageKey(storageKey)
    else {
      return .unavailable
    }
    return withLock {
      do {
        guard var data = try readData(storageKey: encodedStorageKey) else {
          return .missing
        }
        defer { Self.wipe(&data) }
        guard let destination = output.baseAddress else {
          return .unavailable
        }
        data.withUnsafeBytes { source in
          destination.update(
            from: source.baseAddress!.assumingMemoryBound(to: UInt8.self),
            count: data.count
          )
        }
        return .found
      } catch RollbackAnchorError.corrupt {
        return .corrupt
      } catch {
        return .unavailable
      }
    }
  }

  func compareAndWriteForNative(
    storageKey: UnsafeBufferPointer<UInt8>,
    expected: UnsafeBufferPointer<UInt8>?,
    replacement: UnsafeBufferPointer<UInt8>
  ) -> SecureCommunicationDarwinCheckpointWriteOutcome {
    guard
      storageKey.count == Self.nativeStorageKeyBytes,
      (expected?.count ?? Self.recordBytes) == Self.recordBytes,
      replacement.count == Self.recordBytes,
      let encodedStorageKey = encodeNativeStorageKey(storageKey),
      var replacementData = data(from: replacement)
    else {
      return .unavailable
    }
    var expectedData = expected.flatMap { data(from: $0) }
    guard expected == nil || expectedData != nil else {
      Self.wipe(&replacementData)
      return .unavailable
    }
    defer {
      Self.wipe(&expectedData)
      Self.wipe(&replacementData)
    }
    return withLock {
      compareAndWriteNativeLocked(
        storageKey: encodedStorageKey,
        expected: expectedData,
        replacement: replacementData
      )
    }
  }

  private func compareAndWriteNativeLocked(
    storageKey: String,
    expected: Data?,
    replacement: Data
  ) -> SecureCommunicationDarwinCheckpointWriteOutcome {
    do {
      var current = try readData(storageKey: storageKey)
      defer { Self.wipe(&current) }
      let matches = expected == nil
        ? current == nil
        : current != nil && Self.matches(current!, expected!)
      guard matches else {
        return .conflict
      }
      if current == nil {
        try reserveCreationCapacity()
      }
      do {
        try writeData(
          replacement,
          storageKey: storageKey,
          replacing: current != nil
        )
        return .written
      } catch RollbackAnchorError.compareConflict {
        return .conflict
      } catch {
        return .indeterminate
      }
    } catch RollbackAnchorError.indeterminate {
      return .indeterminate
    } catch {
      return .unavailable
    }
  }

  private func withLock<T>(_ action: () throws -> T) rethrows -> T {
    lock.lock()
    defer { lock.unlock() }
    return try action()
  }

  private func parseArguments(_ arguments: Any?) throws -> ParsedArguments {
    guard
      let dictionary = arguments as? [String: Any],
      let storageKey = dictionary["storageKey"] as? String,
      storageKey.range(
        of: Self.storageKeyPattern,
        options: .regularExpression
      ) != nil,
      storageKey.count == 64
    else {
      throw RollbackAnchorError.invalidArguments
    }
    return ParsedArguments(storageKey: storageKey, dictionary: dictionary)
  }

  private func typedData(_ value: Any?) -> Data? {
    guard let typed = value as? FlutterStandardTypedData else {
      return nil
    }
    let data = typed.data
    guard
      data.count == Self.recordBytes,
      data.count <= Self.maxPayloadBytes
    else {
      return nil
    }
    return data
  }

  private func encodeNativeStorageKey(
    _ value: UnsafeBufferPointer<UInt8>
  ) -> String? {
    guard value.count == Self.nativeStorageKeyBytes else {
      return nil
    }
    var encoded = [UInt8](repeating: 0, count: value.count * 2)
    defer { Self.wipe(&encoded) }
    for index in value.indices {
      let byte = Int(value[index])
      encoded[index * 2] = Self.hexDigits[byte >> 4]
      encoded[index * 2 + 1] = Self.hexDigits[byte & 0x0f]
    }
    return String(decoding: encoded, as: UTF8.self)
  }

  private func data(
    from value: UnsafeBufferPointer<UInt8>
  ) -> Data? {
    guard !value.isEmpty, let baseAddress = value.baseAddress else {
      return nil
    }
    return Data(bytes: baseAddress, count: value.count)
  }

  private func baseQuery(storageKey: String) -> [String: Any] {
    return [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.serviceName,
      kSecAttrAccount as String: storageKey,
      kSecAttrSynchronizable as String: false,
      kSecAttrAccessible as String:
        kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
      kSecUseDataProtectionKeychain as String: true,
    ]
  }

  private func readData(storageKey: String) throws -> Data? {
    var query = baseQuery(storageKey: storageKey)
    query[kSecReturnData as String] = kCFBooleanTrue
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess else {
      throw classifyReadStatus(status)
    }
    guard
      let data = result as? Data,
      data.count == Self.recordBytes,
      data.count <= Self.maxPayloadBytes
    else {
      throw RollbackAnchorError.corrupt
    }
    return data
  }

  private func writeData(
    _ data: Data,
    storageKey: String,
    replacing: Bool
  ) throws {
    guard
      data.count == Self.recordBytes,
      data.count <= Self.maxPayloadBytes
    else {
      throw RollbackAnchorError.invalidArguments
    }
    let status: OSStatus
    if replacing {
      status = SecItemUpdate(
        baseQuery(storageKey: storageKey) as CFDictionary,
        [kSecValueData as String: data] as CFDictionary
      )
    } else {
      var attributes = baseQuery(storageKey: storageKey)
      attributes[kSecValueData as String] = data
      status = SecItemAdd(attributes as CFDictionary, nil)
    }
    try requireWriteSuccess(status)
  }

  private func reserveCreationCapacity() throws {
    let state = try readCount()
    guard state.count < Self.maxStorageEntries else {
      throw RollbackAnchorError.capacityExhausted
    }
    var next = encodeCount(state.count + 1)
    defer { Self.wipe(&next) }
    // Reserve before creating the anchor. A crash can conservatively consume
    // capacity, but cannot make the count underestimate created tombstones.
    try writeKeychainData(
      next,
      account: Self.countAccount,
      replacing: state.exists
    )
  }

  private func readCount() throws -> CountState {
    guard var data = try readKeychainData(account: Self.countAccount) else {
      return CountState(count: 0, exists: false)
    }
    defer { Self.wipe(&data) }
    guard data.count == Self.countRecordBytes else {
      throw RollbackAnchorError.corrupt
    }
    let count = data.withUnsafeBytes { raw -> UInt32? in
      let bytes = raw.bindMemory(to: UInt8.self)
      guard
        bytes.count == Self.countRecordBytes,
        Self.matchesPrefix(bytes, Self.countMagic)
      else {
        return nil
      }
      let offset = Self.countMagic.count
      return UInt32(bytes[offset]) << 24 |
        UInt32(bytes[offset + 1]) << 16 |
        UInt32(bytes[offset + 2]) << 8 |
        UInt32(bytes[offset + 3])
    }
    guard let count, count <= Self.maxStorageEntries else {
      throw RollbackAnchorError.corrupt
    }
    return CountState(count: count, exists: true)
  }

  private func encodeCount(_ count: UInt32) -> Data {
    var bytes = Self.countMagic
    defer { Self.wipe(&bytes) }
    bytes.append(UInt8((count >> 24) & 0xff))
    bytes.append(UInt8((count >> 16) & 0xff))
    bytes.append(UInt8((count >> 8) & 0xff))
    bytes.append(UInt8(count & 0xff))
    return Data(bytes)
  }

  private func readKeychainData(account: String) throws -> Data? {
    var query = baseQuery(storageKey: account)
    query[kSecReturnData as String] = kCFBooleanTrue
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var result: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &result)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess else {
      throw classifyReadStatus(status)
    }
    guard let data = result as? Data else {
      throw RollbackAnchorError.corrupt
    }
    return data
  }

  private func writeKeychainData(
    _ data: Data,
    account: String,
    replacing: Bool
  ) throws {
    guard data.count == Self.countRecordBytes else {
      throw RollbackAnchorError.invalidArguments
    }
    let status: OSStatus
    if replacing {
      status = SecItemUpdate(
        baseQuery(storageKey: account) as CFDictionary,
        [kSecValueData as String: data] as CFDictionary
      )
    } else {
      var attributes = baseQuery(storageKey: account)
      attributes[kSecValueData as String] = data
      status = SecItemAdd(attributes as CFDictionary, nil)
    }
    try requireWriteSuccess(status)
  }

  private func requireWriteSuccess(_ status: OSStatus) throws {
    if status == errSecDuplicateItem || status == errSecItemNotFound {
      throw RollbackAnchorError.compareConflict
    }
    guard status == errSecSuccess else {
      throw RollbackAnchorError.indeterminate
    }
  }

  private func classifyReadStatus(_ status: OSStatus) -> RollbackAnchorError {
    switch status {
    case errSecDecode:
      return .corrupt
    case errSecInteractionNotAllowed, errSecAuthFailed, errSecNotAvailable,
         errSecMissingEntitlement:
      return .unavailable
    default:
      return .unavailable
    }
  }

  private static func matches(_ left: Data, _ right: Data) -> Bool {
    guard left.count == right.count else {
      return false
    }
    return left.withUnsafeBytes { leftRaw in
      right.withUnsafeBytes { rightRaw in
        let leftBytes = leftRaw.bindMemory(to: UInt8.self)
        let rightBytes = rightRaw.bindMemory(to: UInt8.self)
        var difference: UInt8 = 0
        for index in leftBytes.indices {
          difference |= leftBytes[index] ^ rightBytes[index]
        }
        return difference == 0
      }
    }
  }

  private static func matchesPrefix(
    _ value: UnsafeBufferPointer<UInt8>,
    _ prefix: [UInt8]
  ) -> Bool {
    guard value.count >= prefix.count else {
      return false
    }
    var difference: UInt8 = 0
    for index in prefix.indices {
      difference |= value[index] ^ prefix[index]
    }
    return difference == 0
  }

  private static func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
      if let address = buffer.baseAddress, !buffer.isEmpty {
        cvt_darwin_secure_zero(address, buffer.count)
      }
    }
    bytes.removeAll(keepingCapacity: false)
  }

  private static func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
      if let address = buffer.baseAddress, !buffer.isEmpty {
        cvt_darwin_secure_zero(address, buffer.count)
      }
    }
    data.removeAll(keepingCapacity: false)
  }

  private static func wipe(_ data: inout Data?) {
    data?.withUnsafeMutableBytes { (buffer: UnsafeMutableRawBufferPointer) in
      if let address = buffer.baseAddress, !buffer.isEmpty {
        cvt_darwin_secure_zero(address, buffer.count)
      }
    }
    data = nil
  }

  private struct ParsedArguments {
    let storageKey: String
    let dictionary: [String: Any]
  }

  private struct CountState {
    let count: UInt32
    let exists: Bool
  }

  private enum RollbackAnchorError: Error {
    case invalidArguments
    case corrupt
    case unavailable
    case indeterminate
    case compareConflict
    case capacityExhausted
  }
}
