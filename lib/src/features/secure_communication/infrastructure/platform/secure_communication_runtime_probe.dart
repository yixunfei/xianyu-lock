// Public named parameters intentionally map to private implementation fields.
// ignore_for_file: prefer_initializing_formals

import '../../application/runtime_capability_admission.dart';
import '../../domain/platform_security_capability_models.dart';
import '../native/secure_communication_native.dart';
import 'secure_communication_platform_security.dart';

abstract interface class SecureCommunicationRuntimeProbePort {
  Future<SecureCommunicationRuntimeProbeResult> probe();
}

final class SecureCommunicationRuntimeProbeResult {
  const SecureCommunicationRuntimeProbeResult({
    required this.nativeCapabilities,
    required this.platformSecurity,
    required this.admission,
  });

  final SecureCommunicationNativeCapabilities nativeCapabilities;
  final SecurePlatformSecuritySnapshot platformSecurity;
  final SecureCommunicationRuntimeAdmission admission;
}

/// Reads the Rust ABI and the platform runner independently, then combines
/// only their atomic facts. A platform plugin cannot mint a Rust capability,
/// and a linked native feature cannot claim a platform primitive.
final class SecureCommunicationRuntimeProbe
    implements SecureCommunicationRuntimeProbePort {
  SecureCommunicationRuntimeProbe({
    SecureCommunicationNativeGateway nativeGateway =
        const SecureCommunicationNativeGateway(),
    SecureCommunicationPlatformSecurityPort? platformSecurity,
  }) : _nativeGateway = nativeGateway,
       _platformSecurity =
           platformSecurity ??
           MethodChannelSecureCommunicationPlatformSecurity();

  final SecureCommunicationNativeGateway _nativeGateway;
  final SecureCommunicationPlatformSecurityPort _platformSecurity;
  Future<SecureCommunicationRuntimeProbeResult>? _pending;

  @override
  Future<SecureCommunicationRuntimeProbeResult> probe() =>
      _pending ??= _probe().whenComplete(() => _pending = null);

  Future<SecureCommunicationRuntimeProbeResult> _probe() async {
    final platform = await _platformSecurity.probe();
    final native = _nativeGateway.capabilitySnapshot;
    final admission = SecureCommunicationRuntimeAdmission(
      nativeAbiCompatible: native.abiCompatible && native.structurallyValid,
      identityAvailable: native.identity,
      identityRecoveryAvailable: native.identityRecovery,
      nativeDeviceKeyBindingAvailable: native.deviceKeyBinding,
      mlsProviderAvailable: _nativeGateway.mlsSessionSupported,
      protectedMessageIoAvailable: _nativeGateway.protectedMessageIoSupported,
      nativeEncryptedStorageAvailable: native.encryptedStorage,
      nativeDurableTransactionsAvailable: native.durablePersistence,
      nativeRollbackProtectionAvailable: native.rollbackProtection,
      softwareEphemeralProviderAvailable:
          _nativeGateway.softwareEphemeralSessionSupported,
      platform: platform,
    );
    return SecureCommunicationRuntimeProbeResult(
      nativeCapabilities: native,
      platformSecurity: platform,
      admission: admission,
    );
  }
}
