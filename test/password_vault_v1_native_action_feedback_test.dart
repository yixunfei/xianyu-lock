import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_error_mapper.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const mapper = PasswordVaultV1ErrorMapper();

  test('native vault action failures retain their actionable cause', () {
    const expectations = <ToolboxSecureSecretActionStatus, String>{
      ToolboxSecureSecretActionStatus.busy:
          'toolbox.crypto.password_vault.v1_native_action_busy',
      ToolboxSecureSecretActionStatus.unavailable:
          'toolbox.crypto.password_vault.v1_native_reveal_unavailable',
      ToolboxSecureSecretActionStatus.invalid:
          'toolbox.crypto.password_vault.v1_native_secret_invalid',
    };

    for (final entry in expectations.entries) {
      final status = mapper.fromNativeActionFailure(
        ToolboxSecureSecretActionResult(status: entry.key),
      );
      expect(status.messageKey, entry.value);
      expect(status.kind, PasswordVaultV1StatusKind.failure);
    }
  });

  test('import memory-lock failures retain the memory-protection message', () {
    final status = mapper.fromError(
      const PasswordVaultV1TransferException(
        PasswordVaultV1TransferError.memoryProtectionUnavailable,
        'redacted',
      ),
    );

    expect(
      status.messageKey,
      'toolbox.crypto.secure_input.error.memory_protection',
    );
    expect(status.kind, PasswordVaultV1StatusKind.failure);
  });
  test(
    'capacity and retained recovery copies have distinct actionable messages',
    () {
      expect(
        mapper
            .fromError(
              const CryptoNativeException(operation: 'vault_upsert', code: 20),
            )
            .messageKey,
        'toolbox.crypto.password_vault.v1_record_capacity',
      );
      expect(
        mapper
            .fromError(const ToolboxPasswordVaultRecoveryLimitException())
            .messageKey,
        'toolbox.crypto.password_vault.v1_recovery_limit',
      );
      expect(
        mapper.committedSessionLocked().messageKey,
        'toolbox.crypto.password_vault.v1_commit_completed_locked',
      );
    },
  );
}
