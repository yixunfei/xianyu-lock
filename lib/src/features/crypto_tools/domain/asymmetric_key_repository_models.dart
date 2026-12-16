import '../../../core/crypto/crypto_types.dart';

final class ToolboxAsymmetricKeyRecord {
  const ToolboxAsymmetricKeyRecord({
    required this.fingerprint,
    required this.displayName,
    required this.algorithm,
    required this.bits,
    required this.hasPrivateKey,
    this.curve,
  });

  final String fingerprint;
  final String displayName;
  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final int bits;
  final ToolboxCryptoEcCurve? curve;
  final bool hasPrivateKey;

  String get algorithmDescription =>
      curve == null ? algorithm.label : '${algorithm.label} ${curve!.id}';
}

enum ToolboxAsymmetricKeyRepositoryErrorCode { generic, nameConflict }

final class ToolboxAsymmetricKeyRepositoryException implements Exception {
  const ToolboxAsymmetricKeyRepositoryException(
    this.message, {
    this.code = ToolboxAsymmetricKeyRepositoryErrorCode.generic,
    this.conflictingFingerprint,
    this.conflictingDisplayName,
  });

  const ToolboxAsymmetricKeyRepositoryException.nameConflict({
    required String fingerprint,
    required String displayName,
  }) : message = 'Managed key name already exists.',
       code = ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict,
       conflictingFingerprint = fingerprint,
       conflictingDisplayName = displayName;

  final String message;
  final ToolboxAsymmetricKeyRepositoryErrorCode code;
  final String? conflictingFingerprint;
  final String? conflictingDisplayName;

  @override
  String toString() => 'ToolboxAsymmetricKeyRepositoryException: $message';
}
