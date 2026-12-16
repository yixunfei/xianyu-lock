import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_internal.dart';
import 'authenticator_file_store_recovery_inspection.dart';

@internal
mixin AuthenticatorFileStoreWrite on AuthenticatorFileStoreRecoveryInspection {
  Future<ToolboxAuthenticatorRepositoryFileWriteResult> writeAtomically({
    required File file,
    required Uint8List bytes,
    required ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
    required ToolboxAuthenticatorRepositoryFileAuthenticator
    candidateAuthenticator,
  }) async {
    authFileValidateConfiguration();
    authFileValidateCandidateSize(bytes);
    authFileValidateExpectedSource(expectedSource);
    final candidateVersion =
        ToolboxAuthenticatorRepositoryFileVersion.fromBytes(bytes);
    await file.parent.create(recursive: true);
    final state = AuthenticatorAtomicWriteState(
      target: file,
      directoryLock: await authFileOpenDirectoryLock(file.parent),
    );
    try {
      await authFileAcquireWriteLocks(state, expectedSource);
      await authFileRequireSidecarCapacity(
        target: file,
        reservedLengths: <int>[
          candidateVersion.length,
          if (state.previousVersion != null) state.previousVersion!.length,
        ],
      );
      await authFileStageCandidate(
        state: state,
        bytes: bytes,
        candidateVersion: candidateVersion,
        authenticator: candidateAuthenticator,
      );
      await Future<void>.sync(() => beforeTargetRenameForTesting?.call(file));
      await authFilePrepareSourceForCommit(state, expectedSource);
      await authFileCommitCandidate(
        state: state,
        candidateVersion: candidateVersion,
        authenticator: candidateAuthenticator,
      );
      return ToolboxAuthenticatorRepositoryFileWriteResult(
        version: candidateVersion,
        previousVersion: state.previousVersion,
        recoveryPath: state.transactionRecovery?.path,
        fileContentFlushed: true,
        directorySyncStatus: ToolboxAuthenticatorRepositoryDirectorySyncStatus
            .unavailableInDartIo,
      );
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      await authFileRestoreAfterFailedCommit(state, expectedSource);
      rethrow;
    } on Object {
      await authFileRestoreAfterFailedCommit(state, expectedSource);
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
        'Authenticator repository could not be saved safely.',
      );
    } finally {
      if (state.targetLock != null) {
        await authFileReleaseLock(state.targetLock!);
      }
      await authFileReleaseLock(state.directoryLock);
    }
  }

  Future<void> authFileAcquireWriteLocks(
    AuthenticatorAtomicWriteState state,
    ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  ) async {
    await authFileAcquireLock(state.directoryLock);
    state.targetLock = await authFileOpenLock(state.target);
    await authFileAcquireLock(state.targetLock!);
    if (expectedSource == null) {
      if (await state.target.exists()) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator repository file already exists.',
        );
      }
      return;
    }
    final sourceVersion = await authFileReadVersion(state.target);
    if (!sourceVersion.matches(expectedSource)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository changed since it was opened.',
      );
    }
    state.previousVersion = sourceVersion;
  }

  Future<void> authFileStageCandidate({
    required AuthenticatorAtomicWriteState state,
    required Uint8List bytes,
    required ToolboxAuthenticatorRepositoryFileVersion candidateVersion,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  }) async {
    final pending = await authFileCreatePendingSidecar(state.target);
    state.pending = pending;
    await authFileWriteBytesBounded(pending, bytes);
    final persisted = await authFileReadSnapshot(pending);
    try {
      if (!persisted.version.matches(candidateVersion)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
          'Authenticator pending file verification failed.',
        );
      }
      await authFileAuthenticate(
        persisted.bytes,
        authenticator,
        phase: 'pending',
      );
    } finally {
      persisted.wipe();
    }
  }

  Future<void> authFilePrepareSourceForCommit(
    AuthenticatorAtomicWriteState state,
    ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  ) async {
    if (expectedSource == null) {
      if (await state.target.exists()) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.conflict,
          'Authenticator repository appeared before commit.',
        );
      }
      return;
    }
    final beforeRename = await authFileReadVersion(state.target);
    if (!beforeRename.matches(expectedSource)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository changed while the save was pending.',
      );
    }
    final recovery = await authFileNewSidecar(state.target, 'recovery');
    state.transactionRecovery = recovery;
    await state.target.rename(recovery.path);
    state.sourceMoved = true;
    final movedSource = await authFileReadVersion(recovery);
    if (!movedSource.matches(expectedSource)) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository changed during recovery rename.',
      );
    }
  }

  Future<void> authFileCommitCandidate({
    required AuthenticatorAtomicWriteState state,
    required ToolboxAuthenticatorRepositoryFileVersion candidateVersion,
    required ToolboxAuthenticatorRepositoryFileAuthenticator authenticator,
  }) async {
    if (await state.target.exists()) {
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.conflict,
        'Authenticator repository target was recreated during commit.',
      );
    }
    await state.pending!.rename(state.target.path);
    state.pending = null;
    state.candidateMoved = true;
    await Future<void>.sync(
      () => afterTargetRenameForTesting?.call(state.target),
    );
    await authFileFlush(state.target);
    final committed = await authFileReadSnapshot(state.target);
    try {
      if (!committed.version.matches(candidateVersion)) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.writeFailed,
          'Authenticator committed file digest verification failed.',
        );
      }
      await authFileAuthenticate(
        committed.bytes,
        authenticator,
        phase: 'committed',
      );
    } finally {
      committed.wipe();
    }
  }

  Future<void> authFileRestoreAfterFailedCommit(
    AuthenticatorAtomicWriteState state,
    ToolboxAuthenticatorRepositoryFileVersion? expectedSource,
  ) async {
    if (state.candidateMoved && await state.target.exists()) {
      try {
        final failed = await authFileNewSidecar(state.target, 'failed');
        await state.target.rename(failed.path);
      } on Object {
        // Leave an ambiguous target and all sidecars for explicit recovery.
      }
    }
    final recovery = state.transactionRecovery;
    if (!state.sourceMoved ||
        recovery == null ||
        expectedSource == null ||
        !await recovery.exists() ||
        await state.target.exists()) {
      return;
    }
    try {
      if (!(await authFileReadVersion(recovery)).matches(expectedSource)) {
        return;
      }
      await recovery.rename(state.target.path);
      await authFileFlush(state.target);
    } on Object {
      // The recovery remains in place if restoration cannot be proven safe.
    }
  }
}
