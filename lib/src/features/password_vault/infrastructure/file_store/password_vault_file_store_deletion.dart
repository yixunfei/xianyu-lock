import 'dart:async';
import 'dart:io';

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_recovery_scan.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreDeletion on PasswordVaultFileStoreRecoveryScan {
  Future<ToolboxPasswordVaultDeleteScope> inspectDeleteScope({
    required File file,
  }) async {
    vaultValidateConfiguration();
    if (!await file.parent.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target does not exist.',
      );
    }
    final directoryLock = await vaultOpenDirectoryLock(file.parent);
    RandomAccessFile? lock;
    try {
      await vaultAcquireLock(directoryLock);
      lock = await vaultOpenLock(file);
      await vaultAcquireLock(lock);
      final targetVersion = await vaultInspectVersionUnlocked(file);
      final sidecars = await vaultInspectCanonicalSidecarsForDeletion(file);
      return vaultBuildDeleteScope(
        target: file,
        targetVersion: targetVersion,
        sidecars: sidecars,
      );
    } finally {
      if (lock != null) {
        await vaultReleaseLock(lock);
      }
      await vaultReleaseLock(directoryLock);
    }
  }

  /// Deletes an authenticated exact target and every canonical app-managed
  /// recovery copy bound to that target.
  ///
  /// Authentication runs under the target lock only. The commit phase then
  /// reacquires locks in the global directory -> target order, rechecks the
  /// exact target version, deletes sidecars first, and deletes the target last.
  /// Consequently a sidecar deletion failure never produces a successful
  /// "vault deleted" state while an old app-managed copy remains hidden.
  Future<ToolboxPasswordVaultDeleteResult> deleteWithCas({
    required File file,
    required ToolboxPasswordVaultDeleteScope expectedScope,
    required ToolboxPasswordVaultBytesValidator validator,
  }) async {
    vaultValidateConfiguration();
    await file.parent.create(recursive: true);
    final useSecureUnlink = await vaultUsesSecureFileHandle();
    final authenticatedSource = await vaultAuthenticateTargetForDeletion(
      file: file,
      expected: expectedScope.targetVersion,
      validator: validator,
    );
    await Future<void>.sync(
      () => afterDeleteAuthenticationForTesting?.call(file),
    );
    return vaultDeleteAuthenticatedTarget(
      file: file,
      expectedScope: expectedScope,
      authenticatedSource: authenticatedSource,
      useSecureUnlink: useSecureUnlink,
    );
  }

  /// Discards an explicitly authorized app-managed target without requiring
  /// its ciphertext to remain parseable. The caller must resolve [file] from
  /// its own managed identity; arbitrary provider paths must never enter this
  /// API. Target version and canonical sidecar scope are still rechecked under
  /// the normal directory -> target lock order before any unlink begins.
  Future<ToolboxPasswordVaultDeleteResult> discardManagedWithCas({
    required File file,
    required ToolboxPasswordVaultDeleteScope expectedScope,
    required bool userAuthorized,
  }) async {
    vaultValidateConfiguration();
    if (!userAuthorized) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Managed vault discard is not explicitly authorized.',
      );
    }
    if (!await file.parent.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Managed vault directory no longer exists.',
      );
    }
    final useSecureUnlink = await vaultUsesSecureFileHandle();
    final admittedSource = await vaultAdmitManagedTargetForDiscard(
      file: file,
      expected: expectedScope.targetVersion,
    );
    await Future<void>.sync(
      () => afterDeleteAuthenticationForTesting?.call(file),
    );
    return vaultDeleteAuthenticatedTarget(
      file: file,
      expectedScope: expectedScope,
      authenticatedSource: admittedSource,
      useSecureUnlink: useSecureUnlink,
    );
  }

  Future<ToolboxPasswordVaultFileVersion> vaultAdmitManagedTargetForDiscard({
    required File file,
    required ToolboxPasswordVaultFileVersion expected,
  }) async {
    final lock = await vaultOpenLock(file);
    try {
      await vaultAcquireLock(lock);
      final first = await vaultInspectVersionUnlocked(file);
      if (!first.matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Managed vault changed before discard.',
        );
      }
      final second = await vaultInspectVersionUnlocked(file);
      if (!second.matches(first)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Managed vault changed during discard admission.',
        );
      }
      return second;
    } finally {
      await vaultReleaseLock(lock);
    }
  }

  Future<ToolboxPasswordVaultFileVersion> vaultAuthenticateTargetForDeletion({
    required File file,
    required ToolboxPasswordVaultFileVersion expected,
    required ToolboxPasswordVaultBytesValidator validator,
  }) async {
    final authenticationLock = await vaultOpenLock(file);
    try {
      await vaultAcquireLock(authenticationLock);
      if (!await file.exists()) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed since it was opened.',
        );
      }
      final source = await vaultInspectVersionUnlocked(file);
      if (!source.matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed since it was opened.',
        );
      }
      await vaultValidateFileAtVersion(file, source, validator);
      final afterAuthentication = await vaultInspectVersionUnlocked(file);
      if (!afterAuthentication.matches(source)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed while deletion was pending.',
        );
      }
      return source;
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault file could not be authenticated for deletion.',
      );
    } finally {
      await vaultReleaseLock(authenticationLock);
    }
  }

  Future<ToolboxPasswordVaultDeleteResult> vaultDeleteAuthenticatedTarget({
    required File file,
    required ToolboxPasswordVaultDeleteScope expectedScope,
    required ToolboxPasswordVaultFileVersion authenticatedSource,
    required bool useSecureUnlink,
  }) async {
    final directoryLock = await vaultOpenDirectoryLock(file.parent);
    RandomAccessFile? commitLock;
    ToolboxSecureFileCapture? targetCapture;
    try {
      await vaultAcquireLock(directoryLock);
      commitLock = await vaultOpenLock(file);
      await vaultAcquireLock(commitLock);
      final commitSource = await vaultInspectVersionUnlocked(file);
      if (!commitSource.matches(authenticatedSource)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed while deletion was pending.',
        );
      }
      final sidecars = await vaultInspectCanonicalSidecarsForDeletion(file);
      final commitScope = vaultBuildDeleteScope(
        target: file,
        targetVersion: commitSource,
        sidecars: sidecars,
      );
      if (!commitScope.matches(expectedScope)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault deletion scope changed after user confirmation.',
        );
      }
      if (useSecureUnlink) {
        targetCapture = await vaultCaptureSecureExisting(
          source: file,
          expectedVersion: authenticatedSource,
        );
      }
      final purge = await vaultPurgeCanonicalSidecarsUnlocked(
        file,
        initialSidecars: sidecars,
        useSecureUnlink: useSecureUnlink,
      );
      await vaultDeleteAuthenticatedTargetFile(
        file: file,
        authenticatedSource: authenticatedSource,
        secureCapture: targetCapture,
      );
      return ToolboxPasswordVaultDeleteResult(
        deletedTargetVersion: authenticatedSource,
        deletedCanonicalSidecarCount: purge.deletedCount,
        deletedCanonicalSidecarBytes: purge.deletedBytes,
      );
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault file and recovery copies could not be deleted safely.',
      );
    } finally {
      await vaultReleaseSecureCapture(targetCapture);
      if (commitLock != null) {
        await vaultReleaseLock(commitLock);
      }
      await vaultReleaseLock(directoryLock);
    }
  }

  Future<void> vaultDeleteAuthenticatedTargetFile({
    required File file,
    required ToolboxPasswordVaultFileVersion authenticatedSource,
    required ToolboxSecureFileCapture? secureCapture,
  }) async {
    if (secureCapture != null) {
      final outcome = await vaultUnlinkSecureCaptured(
        capture: secureCapture,
        description: 'Vault authenticated target',
      );
      if (outcome == ToolboxSecureFileUnlinkOutcome.unlinkedIndeterminate) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.writeFailed,
          'Vault target unlink durability is indeterminate.',
        );
      }
      return;
    }
    // Desktop/Web fallback retains the content CAS and absence check.
    final beforeTargetDelete = await vaultInspectVersionUnlocked(file);
    if (!beforeTargetDelete.matches(authenticatedSource)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault file changed while deletion was pending.',
      );
    }
    await file.delete();
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault file could not be deleted safely.',
      );
    }
  }

  /// Purges every canonical app-managed recovery copy for one authenticated
  /// exact target while retaining the target itself.
  ///
  /// The potentially memory-hard [validator] runs under only the target lock.
  /// The mutation phase then reacquires the directory -> target lock order,
  /// rechecks the exact target version, and deletes only canonical lowercase
  /// 32-hex `.pending`, `.recovery`, and `.failed` leaves for [file]. Sidecar
  /// contents are deliberately not authenticated: explicit user authorization
  /// of the authenticated target owns all canonical recovery generations,
  /// including copies protected by an old credential.
  Future<ToolboxPasswordVaultRecoverySidecarsPurgeResult>
  purgeRecoverySidecarsWithCas({
    required File file,
    required ToolboxPasswordVaultDeleteScope expectedScope,
    required ToolboxPasswordVaultBytesValidator validator,
    required bool userAuthorized,
  }) async {
    vaultValidateConfiguration();
    if (!userAuthorized) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault recovery sidecar purge is not explicitly authorized.',
      );
    }
    if (!await file.parent.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery directory does not exist.',
      );
    }
    final useSecureUnlink = await vaultUsesSecureFileHandle();
    await vaultAuthenticateTargetForSidecarPurge(
      file: file,
      expected: expectedScope.targetVersion,
      validator: validator,
    );
    await Future<void>.sync(
      () => afterSidecarPurgeAuthenticationForTesting?.call(file),
    );
    return vaultCommitSidecarPurge(
      file: file,
      expectedScope: expectedScope,
      useSecureUnlink: useSecureUnlink,
    );
  }

  Future<void> vaultAuthenticateTargetForSidecarPurge({
    required File file,
    required ToolboxPasswordVaultFileVersion expected,
    required ToolboxPasswordVaultBytesValidator validator,
  }) async {
    final authenticationLock = await vaultOpenLock(file);
    try {
      await vaultAcquireLock(authenticationLock);
      final source = await vaultInspectVersionUnlocked(file);
      if (!source.matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault target changed before recovery sidecar purge.',
        );
      }
      await vaultValidateFileAtVersion(file, expected, validator);
      final afterAuthentication = await vaultInspectVersionUnlocked(file);
      if (!afterAuthentication.matches(expected)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault target changed during recovery sidecar purge authentication.',
        );
      }
    } finally {
      await vaultReleaseLock(authenticationLock);
    }
  }

  Future<ToolboxPasswordVaultRecoverySidecarsPurgeResult>
  vaultCommitSidecarPurge({
    required File file,
    required ToolboxPasswordVaultDeleteScope expectedScope,
    required bool useSecureUnlink,
  }) async {
    final directoryLock = await vaultOpenDirectoryLock(file.parent);
    RandomAccessFile? targetLock;
    try {
      await vaultAcquireLock(directoryLock);
      await Future<void>.sync(
        () => afterSidecarPurgeDirectoryLockForTesting?.call(file),
      );
      targetLock = await vaultOpenLock(file);
      await vaultAcquireLock(targetLock);
      final commitSource = await vaultInspectVersionUnlocked(file);
      if (!commitSource.matches(expectedScope.targetVersion)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault target changed while recovery sidecar purge was pending.',
        );
      }

      final sidecars = await vaultInspectCanonicalSidecarsForDeletion(file);
      final commitScope = vaultBuildDeleteScope(
        target: file,
        targetVersion: commitSource,
        sidecars: sidecars,
      );
      if (!commitScope.matches(expectedScope)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery sidecar scope changed after user confirmation.',
        );
      }
      final purge = await vaultPurgeCanonicalSidecarsUnlocked(
        file,
        initialSidecars: sidecars,
        useSecureUnlink: useSecureUnlink,
      );
      final afterPurge = await vaultInspectVersionUnlocked(file);
      if (!afterPurge.matches(expectedScope.targetVersion)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault target changed while recovery sidecars were being purged.',
        );
      }
      return ToolboxPasswordVaultRecoverySidecarsPurgeResult(
        targetVersion: afterPurge,
        deletedCanonicalSidecarCount: purge.deletedCount,
        deletedCanonicalSidecarBytes: purge.deletedBytes,
        residualCanonicalSidecarCount: purge.residualCount,
        residualCanonicalSidecarBytes: purge.residualBytes,
      );
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery sidecars could not be purged safely.',
      );
    } finally {
      if (targetLock != null) {
        await vaultReleaseLock(targetLock);
      }
      await vaultReleaseLock(directoryLock);
    }
  }
}
