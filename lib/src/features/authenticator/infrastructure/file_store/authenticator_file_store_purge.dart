import 'dart:io';

import 'package:meta/meta.dart';

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_promotion.dart';

@internal
mixin AuthenticatorFileStorePurge on AuthenticatorFileStorePromotion {
  Future<ToolboxAuthenticatorRepositoryRecoverySidecarsPurgeResult>
  purgeRecoverySidecarsWithCas({
    required File file,
    required ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope
    expectedScope,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
    required bool userAuthorized,
    bool historyOnly = false,
    bool Function()? isCurrent,
  }) async {
    authFileValidateConfiguration();
    if (!userAuthorized) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator recovery sidecar purge is not explicitly authorized.',
      );
    }
    if (!await file.parent.exists()) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator recovery directory does not exist.',
      );
    }
    await authFileAuthenticatePurgeTarget(
      file: file,
      expectedScope: expectedScope,
      authenticator: authenticator,
    );
    return authFileCommitSidecarPurge(
      file,
      expectedScope,
      historyOnly: historyOnly,
      isCurrent: isCurrent,
    );
  }

  Future<void> authFileAuthenticatePurgeTarget({
    required File file,
    required ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope
    expectedScope,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  }) async {
    final lock = await authFileOpenLock(file);
    try {
      await authFileAcquireLock(lock);
      final target = await authFileReadSnapshot(file);
      try {
        if (!target.version.matches(expectedScope.targetVersion)) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.conflict,
            'Authenticator target changed before recovery sidecar purge.',
          );
        }
        await authFileAuthenticate(
          target.bytes,
          authenticator,
          phase: 'recovery sidecar purge target',
        );
      } finally {
        target.wipe();
      }
      if (!(await authFileReadVersion(file))
          .matches(expectedScope.targetVersion)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator target changed during recovery sidecar purge authentication.',
        );
      }
    } finally {
      await authFileReleaseLock(lock);
    }
  }

  Future<ToolboxAuthenticatorRepositoryRecoverySidecarsPurgeResult>
  authFileCommitSidecarPurge(
    File file,
    ToolboxAuthenticatorRepositoryRecoverySidecarPurgeScope expectedScope, {
    required bool historyOnly,
    required bool Function()? isCurrent,
  }) async {
    final directoryLock = await authFileOpenDirectoryLock(file.parent);
    RandomAccessFile? targetLock;
    try {
      await authFileAcquireLock(directoryLock);
      targetLock = await authFileOpenLock(file);
      await authFileAcquireLock(targetLock);
      final commitTarget = await authFileReadVersion(file);
      if (!commitTarget.matches(expectedScope.targetVersion)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator target changed while recovery sidecar purge was pending.',
        );
      }
      final sidecars = await authFileInspectCanonicalSidecarsForPurge(
        file,
        historyTarget: historyOnly ? commitTarget : null,
      );
      final commitScope = authFileBuildPurgeScope(
        target: file,
        targetVersion: commitTarget,
        sidecars: sidecars,
      );
      if (!commitScope.matches(expectedScope)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery sidecar scope changed after user confirmation.',
        );
      }
      final purge = await authFilePurgeCanonicalSidecarsUnlocked(
        file,
        initialSidecars: sidecars,
        historyTarget: historyOnly ? expectedScope.targetVersion : null,
        isCurrent: isCurrent,
      );
      final retainedTarget = await authFileReadVersion(file);
      if (!retainedTarget.matches(expectedScope.targetVersion)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator target changed while recovery sidecars were being purged.',
        );
      }
      return ToolboxAuthenticatorRepositoryRecoverySidecarsPurgeResult(
        targetVersion: retainedTarget,
        deletedCanonicalSidecarCount: purge.deletedCount,
        deletedCanonicalSidecarBytes: purge.deletedBytes,
        residualCanonicalSidecarCount: purge.residualCount,
        residualCanonicalSidecarBytes: purge.residualBytes,
      );
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
        'Authenticator recovery sidecars could not be purged safely.',
      );
    } finally {
      if (targetLock != null) {
        await authFileReleaseLock(targetLock);
      }
      await authFileReleaseLock(directoryLock);
    }
  }
}
