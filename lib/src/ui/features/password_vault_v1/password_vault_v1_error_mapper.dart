import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import '../../../services/crypto_native/crypto_native_error_codes.dart';
import '../../../features/password_vault/infrastructure/password_vault_v1_store.dart';
import '../../../services/toolbox_password_vault_file_store.dart';
import '../../../services/toolbox_secure_secret.dart';
import 'password_vault_v1_commit_coordinator.dart';
import 'password_vault_v1_mutation_coordinator.dart';

enum PasswordVaultV1StatusKind { success, warning, failure, cancelled }

final class PasswordVaultV1UserStatus {
  const PasswordVaultV1UserStatus({
    required this.messageKey,
    required this.kind,
    this.params,
    this.warningKeys = const [],
  });

  final List<String> warningKeys;

  PasswordVaultV1UserStatus withWarnings(
    Iterable<PasswordVaultV1UserStatus> statuses,
  ) {
    final warnings = statuses
        .where((s) => s.kind == PasswordVaultV1StatusKind.warning)
        .map((s) => s.messageKey)
        .toList(growable: false);
    if (warnings.isEmpty) return this;
    return PasswordVaultV1UserStatus(
      messageKey: messageKey,
      params: params,
      kind: PasswordVaultV1StatusKind.warning,
      warningKeys: warnings,
    );
  }

  final String messageKey;
  final PasswordVaultV1StatusKind kind;
  final Map<String, Object?>? params;
}

final class PasswordVaultV1ErrorMapper {
  const PasswordVaultV1ErrorMapper();

  PasswordVaultV1UserStatus fromNativeActionFailure(
    ToolboxSecureSecretActionResult result,
  ) {
    final messageKey = switch (result.status) {
      ToolboxSecureSecretActionStatus.clipboardUnconfirmed =>
        'toolbox.crypto.clipboard.cleanup_unconfirmed',
      ToolboxSecureSecretActionStatus.busy =>
        'toolbox.crypto.password_vault.v1_native_action_busy',
      ToolboxSecureSecretActionStatus.unavailable =>
        'toolbox.crypto.password_vault.v1_native_reveal_unavailable',
      ToolboxSecureSecretActionStatus.invalid =>
        'toolbox.crypto.password_vault.v1_native_secret_invalid',
      ToolboxSecureSecretActionStatus.completed ||
      ToolboxSecureSecretActionStatus.cancelled =>
        'toolbox.crypto.password_vault.v1_native_action_failed',
    };
    return PasswordVaultV1UserStatus(
      messageKey: messageKey,
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  PasswordVaultV1UserStatus committedSessionLocked() {
    return const PasswordVaultV1UserStatus(
      messageKey: 'toolbox.crypto.password_vault.v1_commit_completed_locked',
      kind: PasswordVaultV1StatusKind.warning,
    );
  }

  PasswordVaultV1UserStatus fromError(Object error) {
    if (error is PasswordVaultV1MutationStale) {
      return const PasswordVaultV1UserStatus(
        messageKey: '',
        kind: PasswordVaultV1StatusKind.cancelled,
      );
    }
    if (error is CryptoNativeException) {
      return PasswordVaultV1UserStatus(
        messageKey: switch (error.code) {
          CryptoNativeErrorCodes.authenticationFailed =>
            'toolbox.crypto.password_vault.v1_authentication_failed',
          CryptoNativeErrorCodes.invalidLength ||
          CryptoNativeErrorCodes.unsupportedAlgorithm ||
          CryptoNativeErrorCodes.invalidParameter =>
            'toolbox.crypto.password_vault.error_file_invalid',
          CryptoNativeErrorCodes.invalidHandle =>
            'toolbox.crypto.password_vault.v1_session_expired',
          CryptoNativeErrorCodes.memoryLockUnavailable =>
            'toolbox.crypto.secure_input.error.memory_protection',
          CryptoNativeErrorCodes.capacityExceeded =>
            'toolbox.crypto.password_vault.v1_record_capacity',
          _ => 'toolbox.crypto.password_vault.v1_native_action_failed',
        },
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
    if (error is PasswordVaultV1TransferException) {
      return _fromTransfer(error.code);
    }
    if (error is ToolboxPasswordVaultFileStoreException) {
      if (error is ToolboxPasswordVaultRecoveryLimitException) {
        return const PasswordVaultV1UserStatus(
          messageKey: 'toolbox.crypto.password_vault.v1_recovery_limit',
          kind: PasswordVaultV1StatusKind.failure,
        );
      }
      return _fromFileStore(error.code);
    }
    if (error is PasswordVaultV1KdfPolicyException) {
      return const PasswordVaultV1UserStatus(
        messageKey: 'toolbox.crypto.password_vault.v1_kdf_policy',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
    if (error is FormatException || error is ArgumentError) {
      return const PasswordVaultV1UserStatus(
        messageKey: 'toolbox.crypto.password_vault.error_file_invalid',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
    return const PasswordVaultV1UserStatus(
      messageKey: 'toolbox.crypto.error.operation_failed_redacted',
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  PasswordVaultV1UserStatus _fromTransfer(PasswordVaultV1TransferError code) {
    final (key, kind) = switch (code) {
      PasswordVaultV1TransferError.authenticationFailed => (
        'toolbox.crypto.password_vault.v1_authentication_failed',
        PasswordVaultV1StatusKind.failure,
      ),
      PasswordVaultV1TransferError.memoryProtectionUnavailable => (
        'toolbox.crypto.secure_input.error.memory_protection',
        PasswordVaultV1StatusKind.failure,
      ),
      PasswordVaultV1TransferError.invalidInput ||
      PasswordVaultV1TransferError.corruptContainer ||
      PasswordVaultV1TransferError.identityMismatch => (
        'toolbox.crypto.password_vault.error_file_invalid',
        PasswordVaultV1StatusKind.failure,
      ),
      PasswordVaultV1TransferError.conflict ||
      PasswordVaultV1TransferError.staleReceipt => (
        'toolbox.crypto.password_vault.error_file_conflict',
        PasswordVaultV1StatusKind.failure,
      ),
      PasswordVaultV1TransferError.unauthorized => (
        '',
        PasswordVaultV1StatusKind.cancelled,
      ),
      PasswordVaultV1TransferError.unavailable ||
      PasswordVaultV1TransferError.writeFailed ||
      PasswordVaultV1TransferError.catalogFailed => (
        'toolbox.crypto.error.operation_failed_redacted',
        PasswordVaultV1StatusKind.failure,
      ),
    };
    return PasswordVaultV1UserStatus(messageKey: key, kind: kind);
  }

  List<PasswordVaultV1UserStatus> fromCommit<TAnchor>(
    PasswordVaultV1CommitResult<TAnchor> result, {
    required String successKey,
  }) {
    if (result.wasUnchanged) {
      return const <PasswordVaultV1UserStatus>[];
    }
    if (!result.fileWasCommitted) {
      return <PasswordVaultV1UserStatus>[
        fromError(result.failure ?? const PasswordVaultV1MutationStale()),
      ];
    }
    final statuses = <PasswordVaultV1UserStatus>[
      PasswordVaultV1UserStatus(
        messageKey: successKey,
        kind: PasswordVaultV1StatusKind.success,
      ),
    ];
    if (!result.anchorWasSynchronized) {
      statuses.add(
        const PasswordVaultV1UserStatus(
          messageKey:
              'toolbox.crypto.password_vault.rollback_anchor_update_failed',
          kind: PasswordVaultV1StatusKind.warning,
        ),
      );
    }
    if (result.fileCommit!.recoveryCleanupFailed) {
      statuses.add(
        const PasswordVaultV1UserStatus(
          messageKey:
              'toolbox.crypto.password_vault.recovery_sidecar_cleanup_warning',
          kind: PasswordVaultV1StatusKind.warning,
        ),
      );
    }
    return List<PasswordVaultV1UserStatus>.unmodifiable(statuses);
  }

  PasswordVaultV1UserStatus _fromFileStore(
    ToolboxPasswordVaultFileStoreError code,
  ) {
    final key = switch (code) {
      ToolboxPasswordVaultFileStoreError.conflict =>
        'toolbox.crypto.password_vault.error_file_conflict',
      ToolboxPasswordVaultFileStoreError.resourceLimit =>
        'toolbox.crypto.password_vault.error_file_too_large',
      ToolboxPasswordVaultFileStoreError.corrupt ||
      ToolboxPasswordVaultFileStoreError.invalidInput =>
        'toolbox.crypto.password_vault.error_file_invalid',
      ToolboxPasswordVaultFileStoreError.unavailable ||
      ToolboxPasswordVaultFileStoreError.writeFailed =>
        'toolbox.crypto.error.operation_failed_redacted',
    };
    return PasswordVaultV1UserStatus(
      messageKey: key,
      kind: PasswordVaultV1StatusKind.failure,
    );
  }
}
