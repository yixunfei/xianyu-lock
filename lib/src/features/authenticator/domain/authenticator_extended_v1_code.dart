/// A short-lived TOTP/HOTP result that is safe to display in the unlocked UI.
///
/// The value is deliberately not persistable and carries no seed or native
/// secret handle. Callers must discard it when the workspace, route, lifecycle
/// or operation epoch becomes invalid.
final class AuthenticatorExtendedV1CodeSnapshot {
  AuthenticatorExtendedV1CodeSnapshot({
    required this.code,
    required this.counter,
    required this.generatedAt,
    required this.expiresAt,
    required List<int> accountId,
    required this.secondsRemaining,
  }) : accountId = List<int>.unmodifiable(accountId);

  final List<int> accountId;
  final String code;
  final int counter;
  final DateTime generatedAt;
  final DateTime expiresAt;
  final int secondsRemaining;

  bool isExpiredAt(DateTime now) => !now.isBefore(expiresAt);

  bool get isExpired => isExpiredAt(DateTime.now().toUtc());

  AuthenticatorExtendedV1CodeSnapshot copyWith({int? secondsRemaining}) =>
      AuthenticatorExtendedV1CodeSnapshot(
        accountId: List<int>.unmodifiable(accountId),
        code: code,
        counter: counter,
        generatedAt: generatedAt,
        expiresAt: expiresAt,
        secondsRemaining: secondsRemaining ?? this.secondsRemaining,
      );
}
