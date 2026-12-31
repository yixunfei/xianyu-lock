import '../../../features/authenticator/infrastructure/authenticator_v1_repository.dart';
import '../../../services/toolbox_secure_secret.dart';

String? authenticatorActionError(
  ToolboxSecureSecretActionStatus status, {
  required bool hotp,
}) {
  if (status == ToolboxSecureSecretActionStatus.clipboardUnconfirmed) {
    return hotp
        ? 'toolbox.crypto.otp.hotp_clipboard_unconfirmed'
        : 'toolbox.crypto.clipboard.cleanup_unconfirmed';
  }
  if (hotp) return 'toolbox.crypto.otp.auth_hotp_code_release_failed';
  return status == ToolboxSecureSecretActionStatus.cancelled
      ? null
      : 'toolbox.crypto.otp.auth_error_unknown';
}

// At least two whole seconds must remain after authorization. A two-second
// period would only work at the exact instant the counter changes.
const authenticatorMinimumDisplayPeriod = 3;

/// Sample after any consent prompts. Native clipboard and reveal contracts
/// accept whole seconds, so never round a partially elapsed second up.
Duration? authenticatorTotpLifetime({
  required DateTime timestamp,
  required int periodSeconds,
  required Duration maximum,
}) {
  final period = periodSeconds * Duration.microsecondsPerSecond;
  final remaining = Duration(
    microseconds: period - timestamp.microsecondsSinceEpoch % period,
  );
  if (remaining.inSeconds < 2) return null;
  final lifetime = Duration(seconds: remaining.inSeconds);
  return lifetime < maximum ? lifetime : maximum;
}

List<AuthenticatorV1Account> filterAuthenticatorAccounts(
  List<AuthenticatorV1Account> accounts,
  String input,
) {
  final query = input.trim().toLowerCase();
  if (query.isEmpty) return accounts;
  return accounts
      .where((account) => account.publicNumber.contains(query))
      .toList(growable: false);
}
