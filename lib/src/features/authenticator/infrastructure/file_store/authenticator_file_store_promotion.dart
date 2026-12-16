import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_internal.dart';
import 'authenticator_file_store_write.dart';

@internal
mixin AuthenticatorFileStorePromotion on AuthenticatorFileStoreWrite {
  Future<ToolboxAuthenticatorRepositoryFileWriteResult>
  promoteAuthenticatedRecoveryCandidate({
    required File target,
    required File candidate,
    required ToolboxAuthenticatorRepositoryFileVersion expectedCandidate,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
    required bool userAuthorized,
  }) async {
    authFileValidateConfiguration();
    if (!userAuthorized ||
        !path.equals(target.parent.path, candidate.parent.path) ||
        authFileSidecarKind(target, candidate) == null) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.invalidInput,
        'Authenticator recovery promotion is not explicitly authorized.',
      );
    }
    authFileValidateExpectedSource(expectedCandidate);
    final state = AuthenticatorPromotionState(
      target: target,
      candidate: candidate,
      directoryLock: await authFileOpenDirectoryLock(target.parent),
    );
    try {
      await authFileAcquirePromotionLocks(state);
      await authFileAuthenticatePromotionCandidate(
        state,
        expectedCandidate,
        authenticator,
      );
      await authFileDisplacePromotionTarget(state);
      final promotedVersion = await authFileCommitPromotion(
        state,
        expectedCandidate,
        authenticator,
      );
      return ToolboxAuthenticatorRepositoryFileWriteResult(
        version: promotedVersion,
        previousVersion: state.previousVersion,
        recoveryPath: state.displacedTarget?.path,
        fileContentFlushed: true,
        directorySyncStatus: ToolboxAuthenticatorRepositoryDirectorySyncStatus
            .unavailableInDartIo,
      );
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      await authFileRestoreAfterFailedPromotion(state);
      rethrow;
    } on Object {
      await authFileRestoreAfterFailedPromotion(state);
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
        'Authenticator recovery candidate could not be promoted safely.',
      );
    } finally {
      if (state.targetLock != null) {
        await authFileReleaseLock(state.targetLock!);
      }
      await authFileReleaseLock(state.directoryLock);
    }
  }

  Future<void> authFileAcquirePromotionLocks(
    AuthenticatorPromotionState state,
  ) async {
    await authFileAcquireLock(state.directoryLock);
    state.targetLock = await authFileOpenLock(state.target);
    await authFileAcquireLock(state.targetLock!);
  }

  Future<void> authFileAuthenticatePromotionCandidate(
    AuthenticatorPromotionState state,
    ToolboxAuthenticatorRepositoryFileVersion expectedCandidate,
    ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  ) async {
    final firstCandidate = await authFileReadSnapshot(state.candidate);
    try {
      if (!firstCandidate.version.matches(expectedCandidate)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator recovery candidate changed before promotion.',
        );
      }
      await authFileAuthenticate(
        firstCandidate.bytes,
        authenticator,
        phase: 'recovery promotion',
      );
    } finally {
      firstCandidate.wipe();
    }
    if (!(await authFileReadVersion(state.candidate))
        .matches(expectedCandidate)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator recovery candidate changed during promotion.',
      );
    }
  }

  Future<void> authFileDisplacePromotionTarget(
    AuthenticatorPromotionState state,
  ) async {
    if (!await state.target.exists()) {
      return;
    }
    state.previousVersion = await authFileReadVersion(state.target);
    await authFileRequireSidecarCapacity(
      target: state.target,
      reservedLengths: <int>[state.previousVersion!.length],
    );
    state.displacedTarget = await authFileNewSidecar(state.target, 'failed');
    await state.target.rename(state.displacedTarget!.path);
  }

  Future<ToolboxAuthenticatorRepositoryFileVersion> authFileCommitPromotion(
    AuthenticatorPromotionState state,
    ToolboxAuthenticatorRepositoryFileVersion expectedCandidate,
    ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  ) async {
    if (await state.target.exists()) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository target was recreated during recovery.',
      );
    }
    if (!(await authFileReadVersion(state.candidate))
        .matches(expectedCandidate)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator recovery candidate changed before final rename.',
      );
    }
    await state.candidate.rename(state.target.path);
    state.candidateMoved = true;
    await authFileFlush(state.target);
    final committed = await authFileReadSnapshot(state.target);
    final promotedVersion = committed.version;
    try {
      if (!promotedVersion.matches(expectedCandidate)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
          'Promoted Authenticator repository digest verification failed.',
        );
      }
      await authFileAuthenticate(
        committed.bytes,
        authenticator,
        phase: 'promoted target',
      );
    } finally {
      committed.wipe();
    }
    return promotedVersion;
  }

  Future<void> authFileRestoreAfterFailedPromotion(
    AuthenticatorPromotionState state,
  ) async {
    if (state.candidateMoved && await state.target.exists()) {
      try {
        if (await state.candidate.exists()) {
          final failed = await authFileNewSidecar(state.target, 'failed');
          await state.target.rename(failed.path);
        } else {
          await state.target.rename(state.candidate.path);
        }
      } on Object {
        // Preserve every remaining file for explicit manual recovery.
      }
    }
    final displaced = state.displacedTarget;
    if (displaced != null &&
        await displaced.exists() &&
        !await state.target.exists()) {
      try {
        await displaced.rename(state.target.path);
        await authFileFlush(state.target);
      } on Object {
        // The displaced target remains as a recovery candidate.
      }
    }
  }
}
