import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_deletion.dart';

@internal
mixin PasswordVaultFileStoreCandidatePurge on PasswordVaultFileStoreDeletion {
  /// Deletes one explicitly selected canonical recovery candidate by exact
  /// version without consuming the aggregate recovery scan-byte budget.
  Future<ToolboxPasswordVaultRecoveryPurgeResult> purgeRecoveryCandidate({
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required ToolboxPasswordVaultBytesValidator authenticator,
    required bool userAuthorized,
  }) async {
    vaultValidateConfiguration();
    if (!userAuthorized ||
        !path.equals(target.parent.path, candidate.parent.path)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault recovery candidate purge is not authorized.',
      );
    }
    final initialKind = vaultSidecarKind(target, candidate);
    if (initialKind == null) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault recovery candidate path is not canonical.',
      );
    }
    if (!await target.parent.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery directory does not exist.',
      );
    }
    final useSecureUnlink = await vaultUsesSecureFileHandle();
    final directoryLock = await vaultOpenDirectoryLock(target.parent);
    RandomAccessFile? lock;
    try {
      await vaultAcquireLock(directoryLock);
      lock = await vaultOpenLock(target);
      await vaultAcquireLock(lock);
      await vaultRequireExpectedTargetVersion(target, expectedTarget);
      final kind = vaultSidecarKind(target, candidate);
      if (kind == null || kind != initialKind) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery candidate changed before purge.',
        );
      }
      final actualCandidate = await vaultInspectVersionUnlocked(candidate);
      if (!actualCandidate.matches(expectedCandidate)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery candidate changed before purge.',
        );
      }
      await vaultValidateFileAtVersion(
        candidate,
        actualCandidate,
        authenticator,
      );
      await vaultRequireExpectedTargetVersion(target, expectedTarget);
      await vaultDeleteRecoveryCandidateFile(
        candidate: candidate,
        expected: actualCandidate,
        useSecureUnlink: useSecureUnlink,
      );
      return ToolboxPasswordVaultRecoveryPurgeResult(
        kind: kind,
        deletedVersion: actualCandidate,
      );
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery candidate could not be purged safely.',
      );
    } finally {
      if (lock != null) {
        await vaultReleaseLock(lock);
      }
      await vaultReleaseLock(directoryLock);
    }
  }

  Future<void> vaultDeleteRecoveryCandidateFile({
    required File candidate,
    required ToolboxPasswordVaultFileVersion expected,
    required bool useSecureUnlink,
  }) async {
    if (useSecureUnlink) {
      ToolboxSecureFileCapture? capture;
      try {
        capture = await vaultCaptureSecureExisting(
          source: candidate,
          expectedVersion: expected,
        );
        final outcome = await vaultUnlinkSecureCaptured(
          capture: capture,
          description: 'Vault recovery candidate',
        );
        if (outcome == ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.writeFailed,
            'Vault recovery candidate unlink durability is indeterminate.',
          );
        }
      } finally {
        await vaultReleaseSecureCapture(capture);
      }
      return;
    }
    if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery candidate changed before purge.',
      );
    }
    final beforeDelete = await vaultInspectVersionUnlocked(candidate);
    if (!beforeDelete.matches(expected)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery candidate changed before purge.',
      );
    }
    await candidate.delete();
    if (await FileSystemEntity.type(candidate.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery candidate could not be purged safely.',
      );
    }
  }
}
