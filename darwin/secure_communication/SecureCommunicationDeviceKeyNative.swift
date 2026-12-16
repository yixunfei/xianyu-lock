import Darwin
import Foundation

private let darwinDeviceKeyLoadOrCreate: @convention(c) (
  UInt, UnsafePointer<UInt8>?, Int, UInt32, UnsafeMutablePointer<UInt8>?, Int,
  UnsafeMutablePointer<Int>?, UnsafeMutablePointer<UInt32>?
) -> Int32 = {
  context, keyId, keyIdLength, purpose, output, outputCapacity, outputLength,
  protection in
  if let outputLength { outputLength.pointee = 0 }
  if let protection { protection.pointee = 0 }
  if let output, outputCapacity == SecureCommunicationDarwinDeviceKeyStore.keyBytes {
    output.update(repeating: 0, count: outputCapacity)
  }
  guard
    let contextPointer = UnsafeRawPointer(bitPattern: context),
    let keyId,
    keyIdLength == SecureCommunicationDarwinDeviceKeyStore.keyBytes,
    let output,
    outputCapacity == SecureCommunicationDarwinDeviceKeyStore.keyBytes,
    let outputLength,
    let protection
  else {
    return 1
  }
  let store = Unmanaged<SecureCommunicationDarwinDeviceKeyStore>
    .fromOpaque(contextPointer)
    .takeUnretainedValue()
  let outcome = store.loadOrCreate(
    keyId: UnsafeBufferPointer(start: keyId, count: keyIdLength),
    purpose: purpose,
    output: UnsafeMutableBufferPointer(start: output, count: outputCapacity)
  )
  switch outcome {
  case .ready:
    outputLength.pointee = outputCapacity
    protection.pointee = 1
    return 0
  case .unavailable:
    return 1
  case .corrupt:
    return 2
  case .indeterminate:
    return 3
  }
}

/// Resolves and exercises the native-only Rust device-key host ABI.
final class SecureCommunicationDarwinDeviceKeyNative {
  static let shared = SecureCommunicationDarwinDeviceKeyNative()

  private static let runtimeProbeKeyId: [UInt8] = [
    0x12, 0x5f, 0xc0, 0x90, 0x6d, 0xdb, 0xa6, 0xb9,
    0x21, 0x76, 0xec, 0x24, 0x35, 0xa1, 0xb9, 0x4c,
    0x2a, 0xe8, 0x42, 0x7b, 0x6d, 0xe6, 0x51, 0x18,
    0x77, 0x50, 0xf9, 0xd2, 0xbe, 0x45, 0x55, 0xf1,
  ]

  private let lock = NSLock()
  private let store = SecureCommunicationDarwinDeviceKeyStore()
  private var symbols: NativeSymbols?
  private var retainedModules: [UnsafeMutableRawPointer] = []
  private var capabilityHandle: UInt64 = 0

  private init() {}

  func probe() -> Bool {
    lock.lock()
    defer { lock.unlock() }
    guard loadLocked(), let symbols else {
      return false
    }
    var handle = capabilityHandle
    var protection: UInt32 = 0
    let context = UInt(
      bitPattern: Unmanaged.passUnretained(store).toOpaque()
    )
    let status = Self.runtimeProbeKeyId.withUnsafeBufferPointer { keyId in
      cvt_secure_communication_darwin_device_key_register_and_probe(
        symbols.abiVersion,
        symbols.registerHost,
        symbols.probeHost,
        context,
        darwinDeviceKeyLoadOrCreate,
        keyId.baseAddress,
        keyId.count,
        1,
        &handle,
        &protection
      )
    }
    capabilityHandle = handle
    return status == 0 && protection == 1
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
        "cvt_secure_communication_device_key_host_abi_version"
      ),
      let registerHost = dlsym(
        module,
        "cvt_secure_communication_device_key_host_register"
      ),
      let probeHost = dlsym(
        module,
        "cvt_secure_communication_device_key_host_probe"
      )
    else {
      return nil
    }
    return NativeSymbols(
      abiVersion: UnsafeRawPointer(abiVersion),
      registerHost: UnsafeRawPointer(registerHost),
      probeHost: UnsafeRawPointer(probeHost)
    )
  }

  private struct NativeSymbols {
    let abiVersion: UnsafeRawPointer
    let registerHost: UnsafeRawPointer
    let probeHost: UnsafeRawPointer
  }
}
