import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security

struct IOSPasswordVaultBiometricIdentity: Equatable {
  let localVaultId: String
  let authenticatedVaultId: String
  let viewId: String
  let credentialGeneration: UInt64
  let keyIdentity: Data
}

enum IOSPasswordVaultBiometricManifestLookup {
  case absent
  case present(IOSPasswordVaultBiometricIdentity)
  case stale
  case unavailable
}

enum IOSPasswordVaultBiometricAuthenticatedRead {
  case accepted(IOSPasswordVaultBiometricOpenedCredential)
  case cancelled
  case notEnrolled
  case stale
  case unavailable
  case failed
}

final class IOSPasswordVaultBiometricOpenedCredential {
  let identity: IOSPasswordVaultBiometricIdentity
  private var credentialBytes: [UInt8]

  init(
    identity: IOSPasswordVaultBiometricIdentity,
    credentialBytes: [UInt8]
  ) {
    self.identity = identity
    self.credentialBytes = credentialBytes
  }

  deinit {
    IOSPasswordVaultBiometricKeychainStore.wipe(&credentialBytes)
  }

  func withCredentialBytes<T>(
    _ body: (inout [UInt8]) -> T
  ) -> T {
    body(&credentialBytes)
  }
}

enum IOSPasswordVaultBiometricWriteOutcome {
  case stored
  case unavailable
  case failed
}

enum IOSPasswordVaultBiometricRemoveOutcome {
  case removed
  case absent
  case identityMismatch
  case unavailable
  case failed
}

final class IOSPasswordVaultBiometricKeychainStore {
  static let maximumCredentialBytes = 64 * 1024

  private static let service =
    "app.vocabulary.cipher_vault_toolbox.password-vault-biometric.v1"
  private static let accountDomain =
    "cipher-vault/password-vault-biometric/account/v1\u{0}"
  private static let labelPrefix = "cvt.pv.biometric.v1."
  private static let keyIdentityBytes = 32

  func supportsCurrentBiometryBinding() -> Bool {
    return SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      .biometryCurrentSet,
      nil
    ) != nil
  }

  func makeIdentity(
    localVaultId: String,
    authenticatedVaultId: String,
    viewId: String,
    credentialGeneration: UInt64
  ) -> IOSPasswordVaultBiometricIdentity? {
    guard
      Self.isValidIdentifier(localVaultId),
      Self.isValidIdentifier(authenticatedVaultId),
      Self.isValidIdentifier(viewId),
      credentialGeneration > 0
    else {
      return nil
    }
    var keyIdentity = Data(count: Self.keyIdentityBytes)
    let status = keyIdentity.withUnsafeMutableBytes { buffer -> OSStatus in
      guard let baseAddress = buffer.baseAddress else { return errSecParam }
      return SecRandomCopyBytes(
        kSecRandomDefault,
        buffer.count,
        baseAddress
      )
    }
    guard status == errSecSuccess else {
      Self.wipe(&keyIdentity)
      return nil
    }
    return IOSPasswordVaultBiometricIdentity(
      localVaultId: localVaultId,
      authenticatedVaultId: authenticatedVaultId,
      viewId: viewId,
      credentialGeneration: credentialGeneration,
      keyIdentity: keyIdentity
    )
  }

  func inspect(
    localVaultId: String
  ) -> IOSPasswordVaultBiometricManifestLookup {
    guard
      Self.isValidIdentifier(localVaultId),
      let account = Self.account(for: localVaultId)
    else {
      return .unavailable
    }
    var query = baseQuery(account: account)
    query[kSecReturnAttributes as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    switch status {
    case errSecSuccess:
      guard
        let decoded = decodeAttributes(
          item,
          expectedLocalVaultId: localVaultId,
          expectedAccount: account
        )
      else {
        return .stale
      }
      return .present(decoded.identity)
    case errSecItemNotFound:
      return .absent
    case errSecNotAvailable, errSecInteractionNotAllowed:
      return .unavailable
    default:
      return .stale
    }
  }

  func replace(
    identity: IOSPasswordVaultBiometricIdentity,
    credentialBytes: [UInt8],
    context: LAContext
  ) -> IOSPasswordVaultBiometricWriteOutcome {
    guard
      credentialBytes.count <= Self.maximumCredentialBytes,
      let account = Self.account(for: identity.localVaultId),
      let manifest = PasswordVaultBiometricPayloadCodec.encodeManifest(identity)
    else {
      return .failed
    }
    guard var payload = PasswordVaultBiometricPayloadCodec.encodePayload(
      manifest: manifest,
      credentialBytes: credentialBytes
    )
    else {
      return .failed
    }
    defer { Self.wipe(&payload) }
    guard let accessControl = makeAccessControl() else { return .unavailable }
    var payloadData = Data(payload)
    defer { Self.wipe(&payloadData) }

    // Keep the prior item if authentication or persistence fails. The
    // replacement uses the same device-only, current-set access policy.
    var query = baseQuery(account: account)
    query[kSecUseAuthenticationContext as String] = context
    var attributes: [String: Any] = [
      kSecAttrAccessControl as String: accessControl,
      kSecAttrGeneric as String: manifest,
      kSecAttrLabel as String: Self.label(for: identity.keyIdentity),
      kSecValueData as String: payloadData,
    ]
    defer {
      attributes.removeValue(forKey: kSecValueData as String)
      query.removeValue(forKey: kSecValueData as String)
    }
    var status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
    if status == errSecItemNotFound {
      for (key, value) in attributes { query[key] = value }
      status = SecItemAdd(query as CFDictionary, nil)
    }
    guard status == errSecSuccess else {
      return Self.isUnavailable(status) ? .unavailable : .failed
    }
    return .stored
  }

  func readAuthenticated(
    localVaultId: String,
    localizedReason: String,
    context: LAContext
  ) -> IOSPasswordVaultBiometricAuthenticatedRead {
    let expected: IOSPasswordVaultBiometricIdentity
    switch inspect(localVaultId: localVaultId) {
    case let .present(identity):
      expected = identity
    case .absent:
      return .notEnrolled
    case .stale:
      return .stale
    case .unavailable:
      return .unavailable
    }
    guard let account = Self.account(for: localVaultId) else {
      return .failed
    }

    var query = baseQuery(account: account)
    query[kSecReturnAttributes as String] = true
    query[kSecReturnData as String] = true
    query[kSecMatchLimit as String] = kSecMatchLimitOne
    query[kSecUseAuthenticationContext as String] = context
    query[kSecUseOperationPrompt as String] = localizedReason
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    guard status == errSecSuccess else {
      return authenticatedReadFailure(status)
    }
    guard
      var dictionary = item as? [String: Any],
      var payloadData = dictionary[kSecValueData as String] as? Data
    else {
      return .stale
    }
    defer { Self.wipe(&payloadData) }
    defer {
      dictionary.removeValue(forKey: kSecValueData as String)
      item = nil
    }
    guard
      let decoded = decodeAttributes(
        item,
        expectedLocalVaultId: localVaultId,
        expectedAccount: account
      ),
      decoded.identity == expected
    else {
      return .stale
    }
    var payload = [UInt8](payloadData)
    defer { Self.wipe(&payload) }
    guard var opened = PasswordVaultBiometricPayloadCodec.decodePayload(
      payload,
      expectedManifest: decoded.manifest
    )
    else {
      return .stale
    }
    guard opened.identity == expected else {
      Self.wipe(&opened.credentialBytes)
      return .stale
    }
    return .accepted(
      IOSPasswordVaultBiometricOpenedCredential(
        identity: opened.identity,
        credentialBytes: opened.credentialBytes
      )
    )
  }

  func remove(
    localVaultId: String,
    expectedAuthenticatedVaultId: String?,
    expectedViewId: String?,
    expectedCredentialGeneration: UInt64?
  ) -> IOSPasswordVaultBiometricRemoveOutcome {
    let lookup = inspect(localVaultId: localVaultId)
    switch lookup {
    case .absent:
      return .absent
    case .unavailable:
      return .unavailable
    case let .present(identity):
      if (expectedAuthenticatedVaultId.map {
        identity.authenticatedVaultId != $0
      } ?? false)
        || (expectedViewId.map { identity.viewId != $0 } ?? false)
        || (expectedCredentialGeneration.map {
          identity.credentialGeneration != $0
        } ?? false)
      {
        return .identityMismatch
      }
    case .stale:
      if
        expectedAuthenticatedVaultId != nil || expectedViewId != nil
          || expectedCredentialGeneration != nil
      {
        return .identityMismatch
      }
    }
    guard let account = Self.account(for: localVaultId) else { return .failed }
    let status = SecItemDelete(baseQuery(account: account) as CFDictionary)
    if status == errSecSuccess { return .removed }
    if status == errSecItemNotFound { return .absent }
    return Self.isUnavailable(status) ? .unavailable : .failed
  }

  private func makeAccessControl() -> SecAccessControl? {
    return SecAccessControlCreateWithFlags(
      nil,
      kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly,
      .biometryCurrentSet,
      nil
    )
  }

  private func baseQuery(account: String) -> [String: Any] {
    [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: Self.service,
      kSecAttrAccount as String: account,
      kSecAttrSynchronizable as String: false,
    ]
  }

  private func decodeAttributes(
    _ item: CFTypeRef?,
    expectedLocalVaultId: String,
    expectedAccount: String
  ) -> (
    identity: IOSPasswordVaultBiometricIdentity,
    manifest: Data
  )? {
    guard
      let dictionary = item as? [String: Any],
      dictionary[kSecAttrService as String] as? String == Self.service,
      dictionary[kSecAttrAccount as String] as? String == expectedAccount,
      let label = dictionary[kSecAttrLabel as String] as? String,
      let manifest = dictionary[kSecAttrGeneric as String] as? Data,
      let identity = PasswordVaultBiometricPayloadCodec.decodeManifest(manifest),
      identity.localVaultId == expectedLocalVaultId,
      label == Self.label(for: identity.keyIdentity)
    else {
      return nil
    }
    return (identity, manifest)
  }

  private func authenticatedReadFailure(
    _ status: OSStatus
  ) -> IOSPasswordVaultBiometricAuthenticatedRead {
    switch status {
    case errSecUserCanceled:
      return .cancelled
    case errSecItemNotFound, errSecDecode:
      return .stale
    case errSecNotAvailable, errSecInteractionNotAllowed:
      return .unavailable
    default:
      return .failed
    }
  }

  private static func account(for localVaultId: String) -> String? {
    guard isValidIdentifier(localVaultId) else { return nil }
    let material = Data((accountDomain + localVaultId).utf8)
    let digest = SHA256.hash(data: material)
    return "v1." + digest.map { String(format: "%02x", $0) }.joined()
  }

  private static func label(for keyIdentity: Data) -> String {
    labelPrefix + keyIdentity.map { String(format: "%02x", $0) }.joined()
  }

  static func isValidIdentifier(_ value: String) -> Bool {
    !value.isEmpty && value.utf16.count <= 128 && !value.contains("\u{0}")
  }

  private static func isUnavailable(_ status: OSStatus) -> Bool {
    status == errSecNotAvailable || status == errSecInteractionNotAllowed
  }

  static func wipe(_ bytes: inout [UInt8]) {
    bytes.withUnsafeMutableBytes { buffer in
      IOSSecureSecretNativeCore.shared.secureZero(buffer)
    }
    bytes.removeAll(keepingCapacity: false)
  }

  private static func wipe(_ data: inout Data) {
    data.withUnsafeMutableBytes { buffer in
      IOSSecureSecretNativeCore.shared.secureZero(buffer)
    }
    data.removeAll(keepingCapacity: false)
  }
}

private enum PasswordVaultBiometricPayloadCodec {
  private static let manifestMagic = Array("CVTPVMAN".utf8)
  private static let payloadMagic = Array("CVTPVSEC".utf8)
  private static let formatVersion = 1
  private static let keyIdentityBytes = 32
  private static let maximumIdentifierBytes = 512
  private static let maximumManifestBytes = 2 * 1024

  static func encodeManifest(
    _ identity: IOSPasswordVaultBiometricIdentity
  ) -> Data? {
    guard
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(
        identity.localVaultId
      ),
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(
        identity.authenticatedVaultId
      ),
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(identity.viewId),
      identity.credentialGeneration > 0,
      identity.keyIdentity.count == keyIdentityBytes
    else {
      return nil
    }
    var bytes = manifestMagic
    appendUInt16(formatVersion, to: &bytes)
    guard
      appendString(identity.localVaultId, to: &bytes),
      appendString(identity.authenticatedVaultId, to: &bytes),
      appendString(identity.viewId, to: &bytes)
    else {
      return nil
    }
    appendUInt64(identity.credentialGeneration, to: &bytes)
    appendUInt16(identity.keyIdentity.count, to: &bytes)
    bytes.append(contentsOf: identity.keyIdentity)
    guard bytes.count <= maximumManifestBytes else { return nil }
    return Data(bytes)
  }

  static func decodeManifest(
    _ manifest: Data
  ) -> IOSPasswordVaultBiometricIdentity? {
    guard manifest.count <= maximumManifestBytes else { return nil }
    var reader = ByteReader(bytes: [UInt8](manifest))
    guard
      reader.readBytes(count: manifestMagic.count) == manifestMagic,
      reader.readUInt16() == formatVersion,
      let localVaultId = reader.readString(
        maximumBytes: maximumIdentifierBytes
      ),
      let authenticatedVaultId = reader.readString(
        maximumBytes: maximumIdentifierBytes
      ),
      let viewId = reader.readString(maximumBytes: maximumIdentifierBytes),
      let credentialGeneration = reader.readUInt64(),
      credentialGeneration > 0,
      credentialGeneration <= UInt64(Int64.max),
      reader.readUInt16() == keyIdentityBytes,
      let keyIdentity = reader.readBytes(count: keyIdentityBytes),
      reader.isAtEnd,
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(localVaultId),
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(
        authenticatedVaultId
      ),
      IOSPasswordVaultBiometricKeychainStore.isValidIdentifier(viewId)
    else {
      return nil
    }
    return IOSPasswordVaultBiometricIdentity(
      localVaultId: localVaultId,
      authenticatedVaultId: authenticatedVaultId,
      viewId: viewId,
      credentialGeneration: credentialGeneration,
      keyIdentity: Data(keyIdentity)
    )
  }

  static func encodePayload(
    manifest: Data,
    credentialBytes: [UInt8]
  ) -> [UInt8]? {
    guard
      !manifest.isEmpty,
      manifest.count <= maximumManifestBytes,
      credentialBytes.count
        <= IOSPasswordVaultBiometricKeychainStore.maximumCredentialBytes
    else {
      return nil
    }
    var payload = payloadMagic
    appendUInt16(formatVersion, to: &payload)
    appendUInt32(manifest.count, to: &payload)
    payload.append(contentsOf: manifest)
    appendUInt32(credentialBytes.count, to: &payload)
    payload.append(contentsOf: credentialBytes)
    return payload
  }

  static func decodePayload(
    _ payload: [UInt8],
    expectedManifest: Data
  ) -> (
    identity: IOSPasswordVaultBiometricIdentity,
    credentialBytes: [UInt8]
  )? {
    var reader = ByteReader(bytes: payload)
    guard
      reader.readBytes(count: payloadMagic.count) == payloadMagic,
      reader.readUInt16() == formatVersion,
      let manifestLength = reader.readUInt32(),
      manifestLength <= maximumManifestBytes,
      let manifestBytes = reader.readBytes(count: manifestLength),
      Data(manifestBytes) == expectedManifest,
      let identity = decodeManifest(expectedManifest),
      let credentialLength = reader.readUInt32(),
      credentialLength
        <= IOSPasswordVaultBiometricKeychainStore.maximumCredentialBytes,
      reader.remainingCount == credentialLength,
      let credential = reader.readBytes(count: credentialLength),
      reader.isAtEnd
    else {
      return nil
    }
    return (identity, credential)
  }

  private static func appendString(
    _ value: String,
    to bytes: inout [UInt8]
  ) -> Bool {
    let count = value.utf8.count
    guard count <= maximumIdentifierBytes else { return false }
    appendUInt16(count, to: &bytes)
    bytes.append(contentsOf: value.utf8)
    return true
  }

  private static func appendUInt16(_ value: Int, to bytes: inout [UInt8]) {
    bytes.append(UInt8((value >> 8) & 0xff))
    bytes.append(UInt8(value & 0xff))
  }

  private static func appendUInt32(_ value: Int, to bytes: inout [UInt8]) {
    bytes.append(UInt8((value >> 24) & 0xff))
    bytes.append(UInt8((value >> 16) & 0xff))
    bytes.append(UInt8((value >> 8) & 0xff))
    bytes.append(UInt8(value & 0xff))
  }

  private static func appendUInt64(_ value: UInt64, to bytes: inout [UInt8]) {
    for shift in stride(from: 56, through: 0, by: -8) {
      bytes.append(UInt8((value >> UInt64(shift)) & 0xff))
    }
  }
}

private struct ByteReader {
  let bytes: [UInt8]
  private(set) var offset = 0

  var isAtEnd: Bool { offset == bytes.count }
  var remainingCount: Int { bytes.count - offset }

  mutating func readBytes(count: Int) -> [UInt8]? {
    guard count >= 0, count <= remainingCount else { return nil }
    defer { offset += count }
    return Array(bytes[offset..<(offset + count)])
  }

  mutating func readUInt16() -> Int? {
    guard let raw = readBytes(count: 2) else { return nil }
    return (Int(raw[0]) << 8) | Int(raw[1])
  }

  mutating func readUInt32() -> Int? {
    guard let raw = readBytes(count: 4) else { return nil }
    return (Int(raw[0]) << 24) |
      (Int(raw[1]) << 16) |
      (Int(raw[2]) << 8) |
      Int(raw[3])
  }

  mutating func readUInt64() -> UInt64? {
    guard let raw = readBytes(count: 8) else { return nil }
    return raw.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
  }

  mutating func readString(maximumBytes: Int) -> String? {
    guard
      let count = readUInt16(),
      count <= maximumBytes,
      let raw = readBytes(count: count)
    else {
      return nil
    }
    return String(bytes: raw, encoding: .utf8)
  }
}
