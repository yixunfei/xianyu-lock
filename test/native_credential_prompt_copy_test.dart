import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_credential_prompt_copy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('growth and submit failures keep lock-specific recovery advice', () {
    for (final operation in [
      'secure_input_edit_scalar',
      'secure_input_submit',
    ]) {
      final result = ToolboxSecureSecretResult.outcome(
        ToolboxSecureSecretStatus.lockUnavailable,
        nativeCode: 11,
        diagnostic: ToolboxSecureInputDiagnostic(
          reason: ToolboxSecureInputFailureReason.unexpectedFailure,
          operation: operation,
          recoveryAction:
              ToolboxSecureInputRecoveryAction.reviewMemoryProtection,
          nativeCode: 11,
        ),
      );
      expect(
        nativeCredentialInputFailureKey(result),
        'toolbox.crypto.secure_input.error.memory_protection',
      );
    }
  });

  test('busy status keeps actionable busy copy even with a diagnostic', () {
    final result = ToolboxSecureSecretResult.outcome(
      ToolboxSecureSecretStatus.busy,
      diagnostic: const ToolboxSecureInputDiagnostic(
        reason: ToolboxSecureInputFailureReason.platformRejected,
        operation: 'native_prompt_ownership',
        recoveryAction:
            ToolboxSecureInputRecoveryAction.closeOtherPromptAndRetry,
      ),
    );

    expect(
      nativeCredentialInputFailureKey(result),
      'toolbox.crypto.secure_input.error.busy',
    );
  });

  test('display operations use specific safe copy keys', () {
    ToolboxSecureSecretResult resultFor(String operation) =>
        ToolboxSecureSecretResult.outcome(
          ToolboxSecureSecretStatus.unavailable,
          diagnostic: ToolboxSecureInputDiagnostic(
            reason: ToolboxSecureInputFailureReason.displayProtectionDenied,
            operation: operation,
            recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
          ),
        );

    expect(
      nativeCredentialInputFailureKey(resultFor('screen_capture')),
      'toolbox.crypto.secure_input.error.screen_capture',
    );
    expect(
      nativeCredentialInputFailureKey(resultFor('remote_session')),
      'toolbox.crypto.secure_input.error.remote_session',
    );
    expect(
      nativeCredentialInputFailureKey(resultFor('untrusted_operation')),
      'toolbox.crypto.secure_input.error.display_denied',
    );
  });

  test('native diagnostic code is retained for platform failures', () {
    final result = ToolboxSecureSecretResult.outcome(
      ToolboxSecureSecretStatus.invalid,
      nativeCode: 23,
      diagnostic: const ToolboxSecureInputDiagnostic(
        reason: ToolboxSecureInputFailureReason.platformRejected,
        operation: 'native_credential_create',
        recoveryAction: ToolboxSecureInputRecoveryAction.restartApplication,
        nativeCode: 23,
      ),
    );

    expect(
      nativeCredentialInputFailureKey(result),
      'toolbox.crypto.secure_input.error.native_code',
    );
    expect(nativeCredentialInputFailureParams(result)['code'], '23');
  });
}
