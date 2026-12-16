import Darwin
import Foundation

enum SecureCommunicationDarwinCheckpointReadOutcome: Int32 {
  case found = 0
  case missing = 1
  case corrupt = 2
  case unavailable = 3
}

enum SecureCommunicationDarwinCheckpointWriteOutcome: Int32 {
  case written = 0
  case conflict = 1
  case indeterminate = 2
  case unavailable = 3
}

protocol SecureCommunicationDarwinCheckpointStore: AnyObject {
  func readForNative(
    storageKey: UnsafeBufferPointer<UInt8>,
    output: UnsafeMutableBufferPointer<UInt8>
  ) -> SecureCommunicationDarwinCheckpointReadOutcome

  func compareAndWriteForNative(
    storageKey: UnsafeBufferPointer<UInt8>,
    expected: UnsafeBufferPointer<UInt8>?,
    replacement: UnsafeBufferPointer<UInt8>
  ) -> SecureCommunicationDarwinCheckpointWriteOutcome
}

private final class SecureCommunicationDarwinCheckpointCallbackContext {
  let store: SecureCommunicationDarwinCheckpointStore
  let storeIdentity: ObjectIdentifier

  init(store: SecureCommunicationDarwinCheckpointStore) {
    self.store = store
    storeIdentity = ObjectIdentifier(store as AnyObject)
  }
}

private let darwinCheckpointRead: @convention(c) (
  UInt, UnsafePointer<UInt8>?, Int, UnsafeMutablePointer<UInt8>?, Int,
  UnsafeMutablePointer<Int>?
) -> Int32 = {
  context, storageKey, storageKeyLength, output, outputCapacity, outputLength in
  if let outputLength {
    outputLength.pointee = 0
  }
  guard
    let contextPointer = UnsafeRawPointer(bitPattern: context),
    let storageKey,
    storageKeyLength == SecureCommunicationDarwinCheckpointNative.storageKeyBytes,
    let output,
    outputCapacity == SecureCommunicationDarwinCheckpointNative.journalBytes,
    let outputLength
  else {
    return SecureCommunicationDarwinCheckpointReadOutcome.unavailable.rawValue
  }
  output.update(repeating: 0, count: outputCapacity)
  let callbackContext = Unmanaged<SecureCommunicationDarwinCheckpointCallbackContext>
    .fromOpaque(contextPointer)
    .takeUnretainedValue()
  let outcome = callbackContext.store.readForNative(
    storageKey: UnsafeBufferPointer(
      start: storageKey,
      count: storageKeyLength
    ),
    output: UnsafeMutableBufferPointer(start: output, count: outputCapacity)
  )
  if outcome == .found {
    outputLength.pointee = outputCapacity
  }
  return outcome.rawValue
}

private let darwinCheckpointCompareAndWrite: @convention(c) (
  UInt, UnsafePointer<UInt8>?, Int, UInt8, UnsafePointer<UInt8>?, Int,
  UnsafePointer<UInt8>?, Int
) -> Int32 = {
  context, storageKey, storageKeyLength, expectedPresent, expected,
  expectedLength, replacement, replacementLength in
  guard
    let contextPointer = UnsafeRawPointer(bitPattern: context),
    let storageKey,
    storageKeyLength == SecureCommunicationDarwinCheckpointNative.storageKeyBytes,
    let replacement,
    replacementLength == SecureCommunicationDarwinCheckpointNative.journalBytes,
    expectedPresent == 0 || expectedPresent == 1
  else {
    return SecureCommunicationDarwinCheckpointWriteOutcome.unavailable.rawValue
  }
  let expectedBuffer: UnsafeBufferPointer<UInt8>?
  if expectedPresent == 1 {
    guard
      let expected,
      expectedLength == SecureCommunicationDarwinCheckpointNative.journalBytes
    else {
      return SecureCommunicationDarwinCheckpointWriteOutcome.unavailable.rawValue
    }
    expectedBuffer = UnsafeBufferPointer(start: expected, count: expectedLength)
  } else {
    guard expected == nil, expectedLength == 0 else {
      return SecureCommunicationDarwinCheckpointWriteOutcome.unavailable.rawValue
    }
    expectedBuffer = nil
  }
  let callbackContext = Unmanaged<SecureCommunicationDarwinCheckpointCallbackContext>
    .fromOpaque(contextPointer)
    .takeUnretainedValue()
  return callbackContext.store.compareAndWriteForNative(
    storageKey: UnsafeBufferPointer(start: storageKey, count: storageKeyLength),
    expected: expectedBuffer,
    replacement: UnsafeBufferPointer(
      start: replacement,
      count: replacementLength
    )
  ).rawValue
}

/// Resolves and exercises the native-only Rust exact-checkpoint host ABI.
final class SecureCommunicationDarwinCheckpointNative {
  static let shared = SecureCommunicationDarwinCheckpointNative()
  static let storageKeyBytes = 32
  static let journalBytes = 136

  private let lock = NSLock()
  private var symbols: NativeSymbols?
  private var retainedModules: [UnsafeMutableRawPointer] = []
  private var callbackContext: SecureCommunicationDarwinCheckpointCallbackContext?
  private var capabilityHandle: UInt64 = 0

  private init() {}

  func probe(store: SecureCommunicationDarwinCheckpointStore) -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard loadLocked(), let symbols else {
      return false
    }
    if let callbackContext {
      guard
        callbackContext.storeIdentity == ObjectIdentifier(store as AnyObject)
      else {
        return false
      }
    } else {
      callbackContext = SecureCommunicationDarwinCheckpointCallbackContext(
        store: store
      )
    }
    guard let callbackContext else {
      return false
    }
    var handle = capabilityHandle
    let context = UInt(
      bitPattern: Unmanaged.passUnretained(callbackContext).toOpaque()
    )
    let status = cvt_secure_communication_darwin_checkpoint_register_and_probe(
      symbols.abiVersion,
      symbols.registerHost,
      symbols.probeExact,
      context,
      darwinCheckpointRead,
      darwinCheckpointCompareAndWrite,
      &handle
    )
    capabilityHandle = handle
    return status == 0
  }

  private func loadLocked() -> Bool {
    if symbols != nil {
      return true
    }
    if let process = dlopen(nil, RTLD_NOW | RTLD_LOCAL) {
      if let resolved = resolve(from: process) {
        symbols = resolved
        retainedModules.append(process)
        return true
      }
      dlclose(process)
    }
    for path in candidateLibraryPaths() {
      guard let module = dlopen(path, RTLD_NOW | RTLD_LOCAL) else {
        continue
      }
      guard let resolved = resolve(from: module) else {
        dlclose(module)
        continue
      }
      symbols = resolved
      retainedModules.append(module)
      return true
    }
    return false
  }

  private func candidateLibraryPaths() -> [String] {
    guard let frameworks = Bundle.main.privateFrameworksURL else {
      return []
    }
    return [
      frameworks
        .appendingPathComponent("cipher_vault_crypto_core.framework")
        .appendingPathComponent("cipher_vault_crypto_core").path,
    ]
  }

  private func resolve(from module: UnsafeMutableRawPointer) -> NativeSymbols? {
    guard
      let abiVersion = dlsym(
        module,
        "cvt_secure_communication_checkpoint_host_abi_version"
      ),
      let registerHost = dlsym(
        module,
        "cvt_secure_communication_checkpoint_host_register"
      ),
      let probeExact = dlsym(
        module,
        "cvt_secure_communication_checkpoint_host_probe_exact"
      )
    else {
      return nil
    }
    return NativeSymbols(
      abiVersion: UnsafeRawPointer(abiVersion),
      registerHost: UnsafeRawPointer(registerHost),
      probeExact: UnsafeRawPointer(probeExact)
    )
  }

  private struct NativeSymbols {
    let abiVersion: UnsafeRawPointer
    let registerHost: UnsafeRawPointer
    let probeExact: UnsafeRawPointer
  }
}
