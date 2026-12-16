import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/secure_input/secure_input_session.dart';
import '../../../services/secure_input/secure_keyboard_models.dart';
import '../../../services/toolbox_secure_secret.dart';

ToolboxSecureSecretResult secureInputSessionCreationFailure(
  CryptoNativeException error,
) => ToolboxSecureSecretResult.outcome(
  error.isMemoryLockUnavailable
      ? ToolboxSecureSecretStatus.lockUnavailable
      : ToolboxSecureSecretStatus.unavailable,
  nativeCode: error.code,
  diagnostic: ToolboxSecureInputDiagnostic(
    reason: ToolboxSecureInputFailureReason.sessionCreationFailed,
    operation: safeSecureInputOperation(error.operation),
    recoveryAction: error.isMemoryLockUnavailable
        ? ToolboxSecureInputRecoveryAction.reviewMemoryProtection
        : ToolboxSecureInputRecoveryAction.repairInstallation,
    nativeCode: error.code,
  ),
);

ToolboxSecureSecretResult secureInputKeyboardCreationFailure(
  CryptoNativeException error,
) => ToolboxSecureSecretResult.outcome(
  error.isMemoryLockUnavailable
      ? ToolboxSecureSecretStatus.lockUnavailable
      : ToolboxSecureSecretStatus.unavailable,
  nativeCode: error.code,
  diagnostic: ToolboxSecureInputDiagnostic(
    reason: ToolboxSecureInputFailureReason.keyboardInitializationFailed,
    operation: safeSecureInputOperation(error.operation),
    recoveryAction: error.isMemoryLockUnavailable
        ? ToolboxSecureInputRecoveryAction.reviewMemoryProtection
        : ToolboxSecureInputRecoveryAction.restartApplication,
    nativeCode: error.code,
  ),
);

ToolboxSecureSecretResult secureInputUnavailableFailure({
  required ToolboxSecureInputFailureReason reason,
  required String operation,
  required ToolboxSecureInputRecoveryAction recovery,
}) => ToolboxSecureSecretResult.outcome(
  ToolboxSecureSecretStatus.unavailable,
  diagnostic: ToolboxSecureInputDiagnostic(
    reason: reason,
    operation: operation,
    recoveryAction: recovery,
  ),
);

ToolboxSecureSecretResult secureInputSubmitFailure(
  CryptoNativeException error,
) => error.isMemoryLockUnavailable
    ? _memoryFailure(error)
    : ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.unavailable,
        nativeCode: error.code,
        diagnostic: ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.unexpectedFailure,
          operation: safeSecureInputOperation(error.operation),
          recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
          nativeCode: error.code,
        ),
      );

ToolboxSecureSecretResult _memoryFailure(CryptoNativeException error) =>
    ToolboxSecureSecretResult.outcome(
      ToolboxSecureSecretStatus.lockUnavailable,
      nativeCode: error.code,
      diagnostic: ToolboxSecureInputDiagnostic(
        reason: ToolboxSecureInputFailureReason.unexpectedFailure,
        operation: safeSecureInputOperation(error.operation),
        recoveryAction: ToolboxSecureInputRecoveryAction.reviewMemoryProtection,
        nativeCode: error.code,
      ),
    );

ToolboxSecureSecretResult secureInputSessionMutationFailure([
  CryptoNativeException? error,
]) => error != null && error.isMemoryLockUnavailable
    ? _memoryFailure(error)
    : secureInputUnavailableFailure(
        reason: ToolboxSecureInputFailureReason.unexpectedFailure,
        operation: 'secure_input_session_mutation',
        recovery: ToolboxSecureInputRecoveryAction.restartApplication,
      );

String safeSecureInputOperation(String value) =>
    value.length <= 96 && RegExp(r'^[a-z0-9_]+$').hasMatch(value)
    ? value
    : 'secure_input_native_operation';

void disposeSecureKeyboardMappingBestEffort(SecureKeyboardMapping? mapping) {
  try {
    mapping?.dispose();
  } on Object {
    // Cancellation continues so an invalid mapping cannot retain its target.
  }
}

void cancelSecureInputSessionBestEffort(SecureInputSession? session) {
  try {
    session?.cancel();
  } on Object {
    disposeSecureInputSessionBestEffort(session);
  }
}

void disposeSecureInputSessionBestEffort(SecureInputSession? session) {
  try {
    session?.dispose();
  } on Object {
    // Route closure remains authoritative after best-effort cleanup.
  }
}

void moveSecureInputCursor(SecureInputSession session, int delta) {
  final target = (session.snapshot.cursorScalarOffset + delta).clamp(
    0,
    session.snapshot.unicodeScalarLength,
  );
  session.moveCursor(target);
}
