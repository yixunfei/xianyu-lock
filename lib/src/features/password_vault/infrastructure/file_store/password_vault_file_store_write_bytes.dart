import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../services/toolbox_secure_file_handle.dart';
import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_deletion.dart';

@internal
mixin PasswordVaultFileStoreWriteBytes on PasswordVaultFileStoreDeletion {
  Future<ToolboxPasswordVaultFileWriteResult> writeAtomically({
    required File file,
    required Uint8List bytes,
    required String? expectedSha256,
    required ToolboxPasswordVaultBytesValidator validator,
    ToolboxPasswordVaultCancellationProbe? isCancelled,
  }) async {
    vaultValidateConfiguration();
    vaultValidateCandidateSize(bytes);
    final expected = vaultNormalizeExpectedDigest(expectedSha256);
    final candidateVersion = await vaultValidateStableCandidateBytes(
      bytes,
      validator,
    );
    vaultRequireNotCancelled(isCancelled);

    await file.parent.create(recursive: true);
    final directoryLock = await vaultOpenDirectoryLock(file.parent);
    final state = PasswordVaultWriteTransactionState(
      file: file,
      candidateVersion: candidateVersion,
    );
    RandomAccessFile? lock;
    try {
      await vaultAcquireLock(directoryLock);
      lock = await vaultOpenLock(file);
      await vaultAcquireLock(lock);
      await vaultPrepareByteWrite(
        state: state,
        bytes: bytes,
        expectedSha256: expected,
        isCancelled: isCancelled,
      );
      await vaultDisplaceWriteSource(state, isCancelled: isCancelled);
      return await vaultCommitWriteCandidate(
        state,
        validateCallerCandidate: () {
          vaultRequireCandidateVersion(bytes, candidateVersion);
          vaultRequireNotCancelled(isCancelled);
        },
      );
    } on ToolboxPasswordVaultFileStoreException {
      await vaultRestoreFailedWrite(state);
      rethrow;
    } on Object {
      await vaultRestoreFailedWrite(state);
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault file could not be saved safely.',
      );
    } finally {
      if (lock != null) {
        await vaultReleaseLock(lock);
      }
      await vaultReleaseSecureCapture(state.sourceCapture);
      await vaultReleaseSecureFinalized(state.securePendingWriter);
      await vaultReleaseLock(directoryLock);
    }
  }

  Future<void> vaultPrepareByteWrite({
    required PasswordVaultWriteTransactionState state,
    required Uint8List bytes,
    required String? expectedSha256,
    required ToolboxPasswordVaultCancellationProbe? isCancelled,
  }) async {
    final targetExists = await state.file.exists();
    if (expectedSha256 == null) {
      if (targetExists) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file already exists.',
        );
      }
    } else {
      if (!targetExists) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed since it was opened.',
        );
      }
      final source = await vaultInspectVersionUnlocked(state.file);
      if (source.sha256Hex != expectedSha256) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed since it was opened.',
        );
      }
      state.sourceVersion = source;
    }
    // The directory lock covers this reservation and both sidecar creates.
    await vaultReserveWriteCapacity(state);
    if (await vaultUsesSecureFileHandle()) {
      final pending = await vaultCreateAndWriteSecurePendingBytes(
        state.file,
        bytes,
        capacityReserved: true,
      );
      state.pending = pending.file;
      state.securePendingWriter = pending.writer;
    } else {
      state.pending = await vaultCreatePendingSidecarFile(
        state.file,
        capacityReserved: true,
      );
      await vaultWriteBytesBounded(state.pending!, bytes);
    }
    // A finalized native writer still owns a DELETE-capable handle until the
    // no-replace rename consumes it. Reopening the path here conflicts with
    // that sealed handle on Windows. Native finalization already verifies the
    // exact file identity and length; the committed target is independently
    // hashed after the rename closes the handle.
    final persisted = state.securePendingWriter == null
        ? await vaultInspectVersionUnlocked(state.pending!)
        : state.candidateVersion;
    if (!persisted.matches(state.candidateVersion)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault temporary file verification failed.',
      );
    }
    state.persistedVersion = persisted;
    vaultRequireNotCancelled(isCancelled);
  }

  Future<void> vaultWriteBytesBounded(File file, Uint8List bytes) async {
    RandomAccessFile? writer;
    try {
      await vaultRequireEmptyRegularPending(file);
      // The sidecar was created exclusively. Append is intentionally
      // non-truncating so a hostile leaf replacement cannot cause an
      // unrelated file to be truncated before the independent identity check.
      writer = await file.open(mode: FileMode.append);
      if (await writer.length() != 0 ||
          await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault pending file changed before it was written.',
        );
      }
      var offset = 0;
      while (offset < bytes.length) {
        final chunkLength = math.min(vaultIoChunkBytes, bytes.length - offset);
        final chunk = Uint8List(chunkLength)
          ..setRange(0, chunkLength, bytes, offset);
        ioChunkObserverForTesting?.call(chunkLength);
        try {
          await writer.writeFrom(chunk);
        } finally {
          vaultWipe(chunk);
        }
        offset += chunkLength;
      }
      await writer.flush();
      if (await writer.length() != bytes.length) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.writeFailed,
          'Vault temporary file length verification failed.',
        );
      }
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault temporary file could not be written safely.',
      );
    } finally {
      try {
        await writer?.close();
      } on Object {
        // The independent pending-file inspection rejects incomplete output.
      }
    }
  }

  Future<void> vaultRequireEmptyRegularPending(File file) async {
    if (await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await file.length() != 0 ||
        await FileSystemEntity.type(file.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault pending file changed before it was written.',
      );
    }
  }

  Future<void> vaultReserveWriteCapacity(
    PasswordVaultWriteTransactionState state,
  ) async {
    await vaultRequireTransactionSidecarCapacity(
      target: state.file,
      reservedLengths: <int>[
        state.candidateVersion.length,
        if (state.sourceVersion != null) state.sourceVersion!.length,
      ],
    );
  }

  Future<void> vaultDisplaceWriteSource(
    PasswordVaultWriteTransactionState state, {
    required ToolboxPasswordVaultCancellationProbe? isCancelled,
  }) async {
    await Future<void>.sync(
      () => beforeTargetRenameForTesting?.call(state.file),
    );
    vaultRequireNotCancelled(isCancelled);
    final sourceVersion = state.sourceVersion;
    if (sourceVersion == null) {
      if (await state.file.exists()) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file appeared while the save transaction was pending.',
        );
      }
    } else {
      state.transactionRecovery = await vaultNewSidecarFile(
        state.file,
        'recovery',
        capacityReserved: true,
      );
      if (state.securePendingWriter != null) {
        final capture = await vaultCaptureSecureExisting(
          source: state.file,
          expectedVersion: sourceVersion,
        );
        state.sourceCapture = capture;
        final outcome = await vaultRenameSecureCapturedNoReplace(
          capture: capture,
          target: state.transactionRecovery!,
        );
        state.sourceMoved = true;
        if (outcome == ToolboxSecureFileRenameOutcome.renamedIndeterminate) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.writeFailed,
            'Vault source displacement durability is indeterminate.',
          );
        }
      } else {
        final beforeRename = await vaultInspectVersionUnlocked(state.file);
        if (!beforeRename.matches(sourceVersion)) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.conflict,
            'Vault file changed while the save transaction was pending.',
          );
        }
        await state.file.rename(state.transactionRecovery!.path);
        state.sourceMoved = true;
        await vaultFlushDirectory(state.file.parent);
      }
      final moved = await vaultInspectVersionUnlocked(
        state.transactionRecovery!,
      );
      if (!moved.matches(sourceVersion)) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.conflict,
          'Vault file changed during the recovery rename.',
        );
      }
    }
    vaultRequireNotCancelled(isCancelled);
  }

  Future<ToolboxPasswordVaultFileWriteResult> vaultCommitWriteCandidate(
    PasswordVaultWriteTransactionState state, {
    required FutureOr<void> Function() validateCallerCandidate,
  }) async {
    if (await state.file.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target was recreated during the save transaction.',
      );
    }
    final secureWriter = state.securePendingWriter;
    if (secureWriter != null) {
      final outcome = await vaultRenameSecureFinalizedNoReplace(
        writer: secureWriter,
        target: state.file,
      );
      state.pending = null;
      state.candidateMoved = true;
      if (outcome == ToolboxSecureFileRenameOutcome.renamedIndeterminate) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.writeFailed,
          'Vault pending rename durability is indeterminate.',
        );
      }
    } else {
      await state.pending!.rename(state.file.path);
      state.pending = null;
      state.candidateMoved = true;
    }
    await vaultFlushDirectory(state.file.parent);
    await vaultFlushFile(state.file);
    await Future<void>.sync(
      () => afterTargetRenameForTesting?.call(state.file),
    );
    final committed = await vaultInspectVersionUnlocked(state.file);
    if (!committed.matches(state.candidateVersion) ||
        !committed.matches(state.persistedVersion!)) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.writeFailed,
        'Vault committed file verification failed.',
      );
    }
    await Future<void>.sync(validateCallerCandidate);
    var recoveryCleanupFailed = false;
    final recovery = state.transactionRecovery;
    if (recovery != null && await recovery.exists()) {
      try {
        await recovery.delete();
        await vaultFlushDirectory(state.file.parent);
      } on Object {
        recoveryCleanupFailed = true;
      }
    }
    return ToolboxPasswordVaultFileWriteResult(
      length: committed.length,
      sha256Hex: committed.sha256Hex,
      previousLength: state.sourceVersion?.length,
      previousSha256Hex: state.sourceVersion?.sha256Hex,
      transactionRecoveryCleanupFailed: recoveryCleanupFailed,
    );
  }

  Future<void> vaultRestoreFailedWrite(
    PasswordVaultWriteTransactionState state,
  ) {
    return vaultRestoreAfterFailedCommit(
      target: state.file,
      transactionRecovery: state.transactionRecovery,
      expectedCandidate: state.candidateVersion,
      expectedSource: state.sourceVersion,
      sourceMoved: state.sourceMoved,
      candidateMoved: state.candidateMoved,
      useSecureMove: state.securePendingWriter != null,
    );
  }
}

final class PasswordVaultWriteTransactionState {
  PasswordVaultWriteTransactionState({
    required this.file,
    required this.candidateVersion,
  });

  final File file;
  final ToolboxPasswordVaultFileVersion candidateVersion;
  ToolboxPasswordVaultFileVersion? sourceVersion;
  ToolboxPasswordVaultFileVersion? persistedVersion;
  File? pending;
  File? transactionRecovery;
  ToolboxSecureFileHandleWriter? securePendingWriter;
  ToolboxSecureFileCapture? sourceCapture;
  bool sourceMoved = false;
  bool candidateMoved = false;
}
