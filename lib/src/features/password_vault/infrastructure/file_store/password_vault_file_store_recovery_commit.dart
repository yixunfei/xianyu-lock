import 'dart:io';

import 'package:path/path.dart' as path;

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_sidecar_purge.dart';
import 'password_vault_file_store_validation.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreRecoveryCommit
    on PasswordVaultFileStoreSidecarPurge {
  Future<ToolboxPasswordVaultFileVersion>
  promoteAuthenticatedRecoveryCandidate({
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required ToolboxPasswordVaultBytesValidator authenticator,
    required bool userAuthorized,
  }) async {
    vaultValidateConfiguration();
    if (!userAuthorized ||
        !path.equals(target.parent.path, candidate.parent.path) ||
        vaultSidecarKind(target, candidate) == null ||
        expectedCandidate.length > maxBytes) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.invalidInput,
        'Vault recovery promotion is not explicitly authorized.',
      );
    }
    await target.parent.create(recursive: true);
    final useSecureMove = await vaultUsesSecureFileHandle();
    await vaultAuthenticateRecoveryPromotion(
      target: target,
      candidate: candidate,
      expectedCandidate: expectedCandidate,
      expectedTarget: expectedTarget,
      authenticator: authenticator,
    );
    return vaultCommitRecoveryPromotion(
      target: target,
      candidate: candidate,
      expectedCandidate: expectedCandidate,
      expectedTarget: expectedTarget,
      useSecureMove: useSecureMove,
    );
  }

  Future<void> vaultAuthenticateRecoveryPromotion({
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required ToolboxPasswordVaultBytesValidator authenticator,
  }) async {
    final authenticationLock = await vaultOpenLock(target);
    try {
      await vaultAcquireLock(authenticationLock);
      await vaultRequireExpectedTargetVersion(target, expectedTarget);
      final firstVersion = await vaultInspectVersionUnlocked(candidate);
      if (!firstVersion.matches(expectedCandidate)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery candidate changed before promotion.',
        );
      }
      await vaultValidateFileAtVersion(
        candidate,
        expectedCandidate,
        authenticator,
      );
      await vaultRequireExpectedTargetVersion(target, expectedTarget);
    } finally {
      await vaultReleaseLock(authenticationLock);
    }
  }

  Future<ToolboxPasswordVaultFileVersion> vaultCommitRecoveryPromotion({
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required bool useSecureMove,
  }) async {
    final directoryLock = await vaultOpenDirectoryLock(target.parent);
    RandomAccessFile? lock;
    final state = PasswordVaultRecoveryPromotionState();
    try {
      await vaultAcquireLock(directoryLock);
      lock = await vaultOpenLock(target);
      await vaultAcquireLock(lock);
      state.displacedTarget = await vaultDisplaceRecoveryTarget(
        target: target,
        candidate: candidate,
        expectedCandidate: expectedCandidate,
        expectedTarget: expectedTarget,
        useSecureMove: useSecureMove,
      );
      return await vaultMoveRecoveryCandidate(
        state: state,
        target: target,
        candidate: candidate,
        expectedCandidate: expectedCandidate,
        useSecureMove: useSecureMove,
      );
    } on ToolboxPasswordVaultFileStoreException {
      await vaultRestoreAfterFailedPromotion(
        target: target,
        originalCandidate: candidate,
        displacedTarget: state.displacedTarget,
        candidateMoved: state.candidateMoved,
        expectedCandidate: expectedCandidate,
        expectedTarget: expectedTarget,
        useSecureMove: useSecureMove,
      );
      rethrow;
    } on Object {
      await vaultRestoreAfterFailedPromotion(
        target: target,
        originalCandidate: candidate,
        displacedTarget: state.displacedTarget,
        candidateMoved: state.candidateMoved,
        expectedCandidate: expectedCandidate,
        expectedTarget: expectedTarget,
        useSecureMove: useSecureMove,
      );
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault recovery candidate could not be promoted safely.',
      );
    } finally {
      if (lock != null) {
        await vaultReleaseLock(lock);
      }
      await vaultReleaseLock(directoryLock);
    }
  }

  Future<File?> vaultDisplaceRecoveryTarget({
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required bool useSecureMove,
  }) async {
    await vaultRequireExpectedTargetVersion(target, expectedTarget);
    final authenticatedVersion = await vaultInspectVersionUnlocked(candidate);
    if (!authenticatedVersion.matches(expectedCandidate)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault recovery candidate changed before promotion.',
      );
    }
    await vaultRequireTransactionSidecarCapacity(
      target: target,
      reservedLengths: <int>[if (expectedTarget != null) expectedTarget.length],
    );
    if (!await target.exists()) {
      return null;
    }
    final displacedTarget = await vaultNewSidecarFile(target, 'failed');
    if (useSecureMove) {
      final outcome = await vaultMoveSecureExistingNoReplace(
        source: target,
        target: displacedTarget,
        expectedVersion: expectedTarget!,
      );
      if (outcome == ToolboxSecureFileRenameOutcome.renamedIndeterminate) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.writeFailed,
          'Vault recovery target displacement durability is indeterminate.',
        );
      }
    } else {
      await target.rename(displacedTarget.path);
    }
    final displacedVersion = await vaultInspectVersionUnlocked(displacedTarget);
    if (expectedTarget == null || !displacedVersion.matches(expectedTarget)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target changed during recovery promotion.',
      );
    }
    return displacedTarget;
  }

  Future<ToolboxPasswordVaultFileVersion> vaultMoveRecoveryCandidate({
    required PasswordVaultRecoveryPromotionState state,
    required File target,
    required File candidate,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required bool useSecureMove,
  }) async {
    if (await target.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target was recreated during recovery promotion.',
      );
    }
    if (useSecureMove) {
      final outcome = await vaultMoveSecureExistingNoReplace(
        source: candidate,
        target: target,
        expectedVersion: expectedCandidate,
      );
      state.candidateMoved = true;
      if (outcome == ToolboxSecureFileRenameOutcome.renamedIndeterminate) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.writeFailed,
          'Vault recovery promotion durability is indeterminate.',
        );
      }
    } else {
      final beforeRename = await vaultInspectVersionUnlocked(candidate);
      if (!beforeRename.matches(expectedCandidate)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault recovery candidate changed before final rename.',
        );
      }
      await candidate.rename(target.path);
      state.candidateMoved = true;
    }
    final committedVersion = await vaultInspectVersionUnlocked(target);
    if (!committedVersion.matches(expectedCandidate)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Promoted vault digest verification failed.',
      );
    }
    return committedVersion;
  }

  Future<ToolboxPasswordVaultRecoveryResult> vaultRecoverUnlocked({
    required File file,
    required ToolboxPasswordVaultBytesValidator validator,
    required PasswordVaultRecoveryScanBudget recoveryBudget,
  }) async {
    final sidecars = await vaultSidecarFiles(file);
    if (sidecars.isEmpty) {
      return const ToolboxPasswordVaultRecoveryResult(
        action: ToolboxPasswordVaultRecoveryAction.none,
      );
    }
    final targetValid = await vaultIsValidFile(
      file,
      validator,
      recoveryBudget: recoveryBudget,
    );
    if (targetValid) {
      return ToolboxPasswordVaultRecoveryResult(
        action: ToolboxPasswordVaultRecoveryAction.keptTarget,
        sha256Hex: await vaultDigestFile(file, recoveryBudget: recoveryBudget),
      );
    }

    if (await file.exists() || sidecars.isNotEmpty) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.corrupt,
        'Vault recovery candidates require authenticated user recovery.',
      );
    }
    return const ToolboxPasswordVaultRecoveryResult(
      action: ToolboxPasswordVaultRecoveryAction.none,
    );
  }

  Future<void> vaultRestoreAfterFailedCommit({
    required File target,
    required File? transactionRecovery,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedSource,
    required bool sourceMoved,
    required bool candidateMoved,
    required bool useSecureMove,
  }) async {
    if (candidateMoved && await target.exists()) {
      try {
        final failed = await vaultNewSidecarFile(target, 'failed');
        if (useSecureMove) {
          ToolboxSecureFileCapture? candidateCapture;
          try {
            final capturedCandidate = await vaultCaptureSecureExisting(
              source: target,
              expectedVersion: expectedCandidate,
            );
            candidateCapture = capturedCandidate;
            await vaultRenameSecureCapturedNoReplace(
              capture: capturedCandidate,
              target: failed,
            );
          } finally {
            await vaultReleaseSecureCapture(candidateCapture);
          }
        } else {
          await target.rename(failed.path);
        }
      } on Object {
        // Leave an ambiguous target and all transaction sidecars untouched.
      }
    }
    if (!sourceMoved ||
        transactionRecovery == null ||
        expectedSource == null ||
        !await transactionRecovery.exists() ||
        await target.exists()) {
      return;
    }
    try {
      if (useSecureMove) {
        ToolboxSecureFileCapture? recoveryCapture;
        try {
          final capturedRecovery = await vaultCaptureSecureExisting(
            source: transactionRecovery,
            expectedVersion: expectedSource,
          );
          recoveryCapture = capturedRecovery;
          await vaultRenameSecureCapturedNoReplace(
            capture: capturedRecovery,
            target: target,
          );
        } finally {
          await vaultReleaseSecureCapture(recoveryCapture);
        }
      } else {
        final recovery = await vaultInspectVersionUnlocked(transactionRecovery);
        if (!recovery.matches(expectedSource)) {
          return;
        }
        await transactionRecovery.rename(target.path);
      }
      await vaultFlushFile(target);
      final restored = await vaultInspectVersionUnlocked(target);
      if (!restored.matches(expectedSource)) {
        return;
      }
    } on Object {
      // Only this transaction's exact source is eligible for restoration.
    }
  }

  Future<void> vaultRestoreAfterFailedPromotion({
    required File target,
    required File originalCandidate,
    required File? displacedTarget,
    required bool candidateMoved,
    required ToolboxPasswordVaultFileVersion expectedCandidate,
    required ToolboxPasswordVaultFileVersion? expectedTarget,
    required bool useSecureMove,
  }) async {
    if (candidateMoved && await target.exists()) {
      try {
        final candidateDestination = await originalCandidate.exists()
            ? await vaultNewSidecarFile(target, 'failed')
            : originalCandidate;
        if (useSecureMove) {
          await vaultMoveSecureExistingNoReplace(
            source: target,
            target: candidateDestination,
            expectedVersion: expectedCandidate,
          );
        } else {
          await target.rename(candidateDestination.path);
        }
      } on Object {
        // Preserve all remaining files for explicit recovery.
      }
    }
    if (displacedTarget != null &&
        expectedTarget != null &&
        await displacedTarget.exists() &&
        !await target.exists()) {
      try {
        if (useSecureMove) {
          await vaultMoveSecureExistingNoReplace(
            source: displacedTarget,
            target: target,
            expectedVersion: expectedTarget,
          );
        } else {
          await displacedTarget.rename(target.path);
        }
      } on Object {
        // The displaced target remains available as a failed candidate.
      }
    }
  }

  Future<void> vaultRequireExpectedTargetVersion(
    File target,
    ToolboxPasswordVaultFileVersion? expectedTarget,
  ) async {
    if (expectedTarget == null) {
      if (await target.exists()) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault target appeared during recovery promotion.',
        );
      }
      return;
    }
    if (!await target.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target disappeared during recovery promotion.',
      );
    }
    final actual = await vaultInspectVersionUnlocked(target);
    if (!actual.matches(expectedTarget)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target changed during recovery promotion.',
      );
    }
  }
}

final class PasswordVaultRecoveryPromotionState {
  File? displacedTarget;
  bool candidateMoved = false;
}
