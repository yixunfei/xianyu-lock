/// Device-local information only. Never included in a profile or key derivation.
enum DerivationBiometry { faceID, touchID, androidStrong, system }

enum BiometryIssue {
  notEnrolled,
  lockedOut,
  unavailable,
  cancelled,
  needsRecovery,
}

final class DerivationBiometricCapability {
  const DerivationBiometricCapability(
    this.method, {
    this.issue,
    this.promptMessage,
  });

  static const unavailable = DerivationBiometricCapability(
    DerivationBiometry.system,
    issue: BiometryIssue.unavailable,
  );

  final DerivationBiometry method;
  final BiometryIssue? issue;
  final String? promptMessage;
  bool get available => issue == null;
}

final class DerivationBiometricException implements Exception {
  const DerivationBiometricException(this.issue);
  final BiometryIssue issue;
}
