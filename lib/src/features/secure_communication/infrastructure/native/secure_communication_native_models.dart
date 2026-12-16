import '../../domain/secure_communication_limits.dart';

final class SecureCommunicationNativeException implements Exception {
  /// NativeError::Unavailable. Keep this distinct from code 3, which means
  /// that an algorithm is known but not negotiated/supported.
  static const int unavailableCode = 12;

  const SecureCommunicationNativeException({
    required this.operation,
    required this.code,
  });

  final String operation;
  final int code;

  bool get isAuthenticationFailure => code == 7;
  bool get isInvalidHandle => code == 9;
  bool get isUnavailable => code == unavailableCode;

  @override
  String toString() => 'Secure communication $operation failed (code $code).';
}

/// Capability bits exposed by the versioned secure-communication ABI.
///
/// These bits describe independently usable, non-MLS operations. Keeping the
/// values in one Dart model prevents the UI from treating the ABI as one
/// all-or-nothing switch when a later platform only exposes a subset.
abstract final class SecureCommunicationNativeCapability {
  static const int identity = 1 << 0;
  static const int invitation = 1 << 1;
  static const int capsuleInspection = 1 << 2;
  static const int mlsSession = 1 << 3;
  static const int durablePersistence = 1 << 4;
  static const int rollbackProtection = 1 << 5;
  static const int protectedSurface = 1 << 6;
  static const int lanQuic = 1 << 7;
  static const int bleGatt = 1 << 8;
  static const int relay = 1 << 9;
  static const int mailbox = 1 << 10;
  static const int publicCardLifecycle = 1 << 11;
  static const int stegoCarrier = 1 << 12;
  static const int encryptedStorage = 1 << 13;
  static const int identityRecovery = 1 << 14;
  static const int deviceKeyBinding = 1 << 15;
  static const int protectedMessageIo = 1 << 16;
  static const int all = identity | invitation | capsuleInspection;
  static const int known =
      mlsSession |
      durablePersistence |
      rollbackProtection |
      protectedSurface |
      lanQuic |
      bleGatt |
      relay |
      mailbox |
      publicCardLifecycle |
      stegoCarrier |
      encryptedStorage |
      identityRecovery |
      deviceKeyBinding |
      protectedMessageIo |
      all;
}

abstract final class SecureCommunicationInvitationVerificationFlag {
  static const int envelopeSignatureVerified = 1 << 0;
  static const int certificateSignatureVerified = 1 << 1;
  static const int validityWindowVerified = 1 << 2;
  static const int certificateLineageComplete = 1 << 3;
  static const int mlsLeafKeyBound = 1 << 4;
  static const int trustAnchorVerified = 1 << 5;
}

final class SecureCommunicationNativeCapabilities {
  const SecureCommunicationNativeCapabilities({
    required this.abiVersion,
    required this.bits,
    required this.probeSucceeded,
  });

  static const SecureCommunicationNativeCapabilities unavailable =
      SecureCommunicationNativeCapabilities(
        abiVersion: 0,
        bits: 0,
        probeSucceeded: false,
      );

  final int abiVersion;
  final int bits;
  final bool probeSucceeded;

  static const int knownCapabilityMask =
      SecureCommunicationNativeCapability.known;

  bool get structurallyValid =>
      SecureCommunicationLimits.isValidUint64(bits) &&
      (bits & ~knownCapabilityMask) == 0;

  bool get abiCompatible => probeSucceeded && abiVersion == 1;

  int get unknownBits => bits < 0 ? -1 : bits & ~knownCapabilityMask;

  bool has(int capability) =>
      capability > 0 &&
      SecureCommunicationLimits.isValidUint64(capability) &&
      (capability & ~knownCapabilityMask) == 0 &&
      structurallyValid &&
      probeSucceeded &&
      abiCompatible &&
      (bits & capability) == capability;

  bool get identity => has(SecureCommunicationNativeCapability.identity);

  bool get invitation => has(SecureCommunicationNativeCapability.invitation);

  bool get capsuleInspection =>
      has(SecureCommunicationNativeCapability.capsuleInspection);

  bool get mlsSession => has(SecureCommunicationNativeCapability.mlsSession);

  bool get durablePersistence =>
      has(SecureCommunicationNativeCapability.durablePersistence);

  bool get rollbackProtection =>
      has(SecureCommunicationNativeCapability.rollbackProtection);

  bool get protectedSurface =>
      has(SecureCommunicationNativeCapability.protectedSurface);

  bool get lanQuic => has(SecureCommunicationNativeCapability.lanQuic);

  bool get bleGatt => has(SecureCommunicationNativeCapability.bleGatt);

  bool get relay => has(SecureCommunicationNativeCapability.relay);

  bool get mailbox => has(SecureCommunicationNativeCapability.mailbox);

  bool get publicCardLifecycle =>
      has(SecureCommunicationNativeCapability.publicCardLifecycle);

  bool get stegoCarrier =>
      has(SecureCommunicationNativeCapability.stegoCarrier);

  bool get encryptedStorage =>
      has(SecureCommunicationNativeCapability.encryptedStorage);

  bool get identityRecovery =>
      has(SecureCommunicationNativeCapability.identityRecovery);

  bool get deviceKeyBinding =>
      has(SecureCommunicationNativeCapability.deviceKeyBinding);

  bool get protectedMessageIo =>
      has(SecureCommunicationNativeCapability.protectedMessageIo);

  bool get anyCoreCapability => identity || invitation || capsuleInspection;

  bool get allCoreCapabilities => has(SecureCommunicationNativeCapability.all);
}

final class SecureCommunicationCapsuleFacts {
  const SecureCommunicationCapsuleFacts({
    required this.bucketId,
    required this.encodedBytes,
  });

  final int bucketId;
  final int encodedBytes;
}
