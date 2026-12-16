import '../crypto_native/crypto_native.dart';

const passwordVaultBiometricChannelName =
    'app.vocabulary.cipher_vault_toolbox/password_vault_biometric';
const passwordVaultBiometricProtocolVersion = 1;

enum PasswordVaultBiometricSecurityLevel {
  strongbox,
  tee,
  software,
  unknown;

  bool get isStrongDeviceBinding =>
      this == PasswordVaultBiometricSecurityLevel.strongbox ||
      this == PasswordVaultBiometricSecurityLevel.tee;

  static PasswordVaultBiometricSecurityLevel? fromWireValue(Object? value) =>
      switch (value) {
        'strongbox' => PasswordVaultBiometricSecurityLevel.strongbox,
        'tee' => PasswordVaultBiometricSecurityLevel.tee,
        'software' => PasswordVaultBiometricSecurityLevel.software,
        'unknown' => PasswordVaultBiometricSecurityLevel.unknown,
        _ => null,
      };
}

final class PasswordVaultBiometricCapability {
  const PasswordVaultBiometricCapability({
    required this.available,
    required this.securityLevel,
  });

  final bool available;
  final PasswordVaultBiometricSecurityLevel securityLevel;

  bool get strongDeviceBinding =>
      available && securityLevel.isStrongDeviceBinding;

  bool supportsBinding({required bool requireStrongDeviceBinding}) =>
      available &&
      securityLevel != PasswordVaultBiometricSecurityLevel.unknown &&
      (!requireStrongDeviceBinding || securityLevel.isStrongDeviceBinding);
}

enum PasswordVaultBiometricBindingStatus {
  absent,
  enrolled,
  stale,
  unavailable,
}

final class PasswordVaultBiometricBindingState {
  const PasswordVaultBiometricBindingState(this.status);

  final PasswordVaultBiometricBindingStatus status;
}

enum PasswordVaultBiometricEnrollmentStatus {
  enrolled,
  cancelled,
  unavailable,
  failed,
  indeterminate,
}

final class PasswordVaultBiometricEnrollmentResult {
  const PasswordVaultBiometricEnrollmentResult(this.status);

  final PasswordVaultBiometricEnrollmentStatus status;
}

enum PasswordVaultBiometricUnlockStatus {
  accepted,
  cancelled,
  notEnrolled,
  stale,
  unavailable,
  failed,
}

final class PasswordVaultBiometricUnlockResult {
  const PasswordVaultBiometricUnlockResult._({
    required this.status,
    this.credential,
    this.authenticatedVaultId,
    this.viewId,
    this.credentialGeneration,
  });

  factory PasswordVaultBiometricUnlockResult.accepted({
    required CryptoNativeCredentialHandle credential,
    required String authenticatedVaultId,
    required String viewId,
    required int credentialGeneration,
  }) => PasswordVaultBiometricUnlockResult._(
    status: PasswordVaultBiometricUnlockStatus.accepted,
    credential: credential,
    authenticatedVaultId: authenticatedVaultId,
    viewId: viewId,
    credentialGeneration: credentialGeneration,
  );

  factory PasswordVaultBiometricUnlockResult.outcome(
    PasswordVaultBiometricUnlockStatus status,
  ) {
    if (status == PasswordVaultBiometricUnlockStatus.accepted) {
      throw ArgumentError.value(status, 'status');
    }
    return PasswordVaultBiometricUnlockResult._(status: status);
  }

  final PasswordVaultBiometricUnlockStatus status;
  final CryptoNativeCredentialHandle? credential;
  final String? authenticatedVaultId;
  final String? viewId;
  final int? credentialGeneration;

  void dispose() => credential?.dispose();
}

enum PasswordVaultBiometricRemovalStatus {
  removed,
  absent,
  identityMismatch,
  unavailable,
  failed,
}

final class PasswordVaultBiometricRemovalResult {
  const PasswordVaultBiometricRemovalResult(this.status);

  final PasswordVaultBiometricRemovalStatus status;
}
