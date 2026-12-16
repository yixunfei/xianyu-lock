import 'dart:async';
import 'dart:io';

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_secure_handles.dart';
import 'password_vault_file_store_sidecars.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreSidecarPurge
    on PasswordVaultFileStoreSecureHandles {
  Future<PasswordVaultCanonicalSidecarPurgeSummary>
  vaultPurgeCanonicalSidecarsUnlocked(
    File target, {
    required List<PasswordVaultDeletionSidecar> initialSidecars,
    required bool useSecureUnlink,
  }) async {
    final sidecars = initialSidecars;
    var deletedCount = 0;
    var deletedBytes = 0;
    for (var index = 0; index < sidecars.length; index += 1) {
      final sidecar = sidecars[index];
      await vaultDeleteCanonicalSidecar(
        target: target,
        sidecar: sidecar,
        index: index,
        useSecureUnlink: useSecureUnlink,
      );
      deletedCount += 1;
      deletedBytes += sidecar.length;
    }

    // This bounded second enumeration occurs after each Android/iOS unlink has
    // verified leaf absence and fsynced the parent directory, and before
    // deleteWithCas removes the target. A writer that ignores the directory
    // lock can still create a new leaf after this scan; controlled-OS or
    // arbitrary same-UID hostile mutation is outside filesystem CAS proofs.
    final residual = await vaultInspectCanonicalSidecarsForDeletion(target);
    final residualBytes = residual.fold<int>(
      0,
      (sum, sidecar) => sum + sidecar.length,
    );
    if (residual.isNotEmpty) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery sidecar purge left an app-managed recovery copy.',
      );
    }
    return PasswordVaultCanonicalSidecarPurgeSummary(
      deletedCount: deletedCount,
      deletedBytes: deletedBytes,
      residualCount: residual.length,
      residualBytes: residualBytes,
    );
  }

  Future<void> vaultDeleteCanonicalSidecar({
    required File target,
    required PasswordVaultDeletionSidecar sidecar,
    required int index,
    required bool useSecureUnlink,
  }) async {
    await Future<void>.sync(
      () => beforeSidecarDeleteForTesting?.call(sidecar.file, index),
    );
    if (vaultSidecarKind(target, sidecar.file) == null) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery sidecar changed while purge was pending.',
      );
    }
    if (useSecureUnlink) {
      ToolboxSecureFileCapture? capture;
      try {
        capture = await vaultCaptureSecureExistingMetadata(
          source: sidecar.file,
          expectedLength: sidecar.length,
        );
        final outcome = await vaultUnlinkSecureCaptured(
          capture: capture,
          description: 'Vault recovery sidecar',
        );
        if (outcome == ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.writeFailed,
            'Vault recovery sidecar unlink durability is indeterminate.',
          );
        }
      } finally {
        await vaultReleaseSecureCapture(capture);
      }
    } else {
      await vaultDeleteCanonicalSidecarFallback(sidecar);
    }
    await Future<void>.sync(
      () => afterSidecarDeleteForTesting?.call(sidecar.file, index),
    );
  }

  Future<void> vaultDeleteCanonicalSidecarFallback(
    PasswordVaultDeletionSidecar sidecar,
  ) async {
    // Pure Dart cannot bind the metadata check and delete to one native inode.
    if (await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery sidecar changed while purge was pending.',
      );
    }
    final currentLength = await sidecar.file.length();
    if (currentLength != sidecar.length ||
        await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery sidecar changed while purge was pending.',
      );
    }
    await sidecar.file.delete();
    if (await FileSystemEntity.type(sidecar.file.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery sidecar could not be purged safely.',
      );
    }
  }
}
