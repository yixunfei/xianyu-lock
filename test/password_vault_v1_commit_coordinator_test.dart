import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_commit_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_error_mapper.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('unchanged result is distinct from failure and commit', () {
    final result = PasswordVaultV1CommitResult<Object>.unchanged();

    expect(result.stage, PasswordVaultV1CommitStage.unchanged);
    expect(result.wasUnchanged, isTrue);
    expect(result.fileWasCommitted, isFalse);
    expect(result.failure, isNull);
  });

  const coordinator = PasswordVaultV1CommitCoordinator();
  const mapper = PasswordVaultV1ErrorMapper();

  _registerCommitFailureBoundaryTests(coordinator, mapper);
  _registerCommittedOutcomeTests(coordinator, mapper);
}

void _registerCommitFailureBoundaryTests(
  PasswordVaultV1CommitCoordinator coordinator,
  PasswordVaultV1ErrorMapper mapper,
) {
  test('pre-file-commit failure remains an ordinary failure', () async {
    final result = await coordinator.commit<bool>(
      commitFile: () async =>
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.writeFailed,
            'sensitive test detail',
          ),
      synchronizeAnchor: (_) async => true,
      isAnchorSynchronized: (value) => value,
    );

    expect(result.stage, PasswordVaultV1CommitStage.prepared);
    expect(result.fileWasCommitted, isFalse);
    final statuses = mapper.fromCommit(result, successKey: 'save.success');
    expect(statuses, hasLength(1));
    expect(statuses.single.kind, PasswordVaultV1StatusKind.failure);
    expect(
      statuses.single.messageKey,
      'toolbox.crypto.error.operation_failed_redacted',
    );
    expect(statuses.single.params, isNull);
  });

  test(
    'committed file plus anchor failure retains the committed version',
    () async {
      final committed = _commit(0x11);
      final result = await coordinator.commit<bool>(
        commitFile: () async => committed,
        synchronizeAnchor: (_) async => throw StateError('anchor detail'),
        isAnchorSynchronized: (value) => value,
      );

      expect(result.stage, PasswordVaultV1CommitStage.fileCommitted);
      expect(result.fileCommit!.version.matches(committed.version), isTrue);
      final statuses = mapper.fromCommit(result, successKey: 'save.success');
      expect(
        statuses.map((status) => status.messageKey),
        containsAll(<String>[
          'save.success',
          'toolbox.crypto.password_vault.rollback_anchor_update_failed',
        ]),
      );
      expect(
        statuses.where(
          (status) => status.kind == PasswordVaultV1StatusKind.failure,
        ),
        isEmpty,
      );
    },
  );
}

void _registerCommittedOutcomeTests(
  PasswordVaultV1CommitCoordinator coordinator,
  PasswordVaultV1ErrorMapper mapper,
) {
  test('import counts keep both anchor and cleanup warnings', () async {
    final result = await coordinator.commit<bool>(
      commitFile: () async => _commit(0x23, cleanupFailed: true),
      synchronizeAnchor: (_) async => false,
      isAnchorSynchronized: (value) => value,
    );
    for (final invalid in [0, 1]) {
      final status = PasswordVaultV1UserStatus(
        messageKey: 'import',
        kind: invalid == 0
            ? PasswordVaultV1StatusKind.success
            : PasswordVaultV1StatusKind.warning,
        params: {'invalid': invalid, 'imported': 1},
      ).withWarnings(mapper.fromCommit(result, successKey: 'save.success'));
      expect(status.kind, PasswordVaultV1StatusKind.warning);
      expect(status.warningKeys, [
        'toolbox.crypto.password_vault.rollback_anchor_update_failed',
        'toolbox.crypto.password_vault.recovery_sidecar_cleanup_warning',
      ]);
      expect(status.params?['invalid'], invalid);
    }
  });

  test('successful commit surfaces recovery cleanup as a warning', () async {
    final result = await coordinator.commit<bool>(
      commitFile: () async => _commit(0x22, cleanupFailed: true),
      synchronizeAnchor: (_) async => true,
      isAnchorSynchronized: (value) => value,
    );

    expect(result.stage, PasswordVaultV1CommitStage.anchorSynchronized);
    final statuses = mapper.fromCommit(result, successKey: 'save.success');
    expect(
      statuses.map((status) => status.messageKey),
      contains(
        'toolbox.crypto.password_vault.recovery_sidecar_cleanup_warning',
      ),
    );
    expect(statuses.last.kind, PasswordVaultV1StatusKind.warning);
  });

  test('create remains reported as committed before anchor failure', () async {
    final result = await coordinator.commit<bool>(
      commitFile: () async => _commit(0x33),
      synchronizeAnchor: (_) async => false,
      isAnchorSynchronized: (value) => value,
    );

    final statuses = mapper.fromCommit(
      result,
      successKey: 'toolbox.crypto.password_vault.create_success',
    );
    expect(result.fileWasCommitted, isTrue);
    expect(
      statuses.map((status) => status.messageKey),
      contains('toolbox.crypto.password_vault.create_success'),
    );
    expect(
      statuses.where(
        (status) => status.kind == PasswordVaultV1StatusKind.failure,
      ),
      isEmpty,
    );
  });

  test('credential change reports persistence before anchor failure', () async {
    final result = await coordinator.commit<bool>(
      commitFile: () async => _commit(0x44),
      synchronizeAnchor: (_) async => throw StateError('anchor detail'),
      isAnchorSynchronized: (value) => value,
    );

    final statuses = mapper.fromCommit(
      result,
      successKey: 'toolbox.crypto.password_vault.v1_credential_changed',
    );
    expect(result.fileWasCommitted, isTrue);
    expect(
      statuses.map((status) => status.messageKey),
      contains('toolbox.crypto.password_vault.v1_credential_changed'),
    );
    expect(
      statuses.where(
        (status) => status.kind == PasswordVaultV1StatusKind.failure,
      ),
      isEmpty,
    );
  });
}

PasswordVaultV1FileCommitResult _commit(
  int marker, {
  bool cleanupFailed = false,
}) {
  return PasswordVaultV1FileCommitResult(
    version: ToolboxPasswordVaultFileVersion(
      length: marker + 1,
      sha256Hex: marker.toRadixString(16).padLeft(64, '0'),
    ),
    recoveryCleanupFailed: cleanupFailed,
  );
}
