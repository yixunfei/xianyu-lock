import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as hash;
import 'package:meta/meta.dart';

import 'crypto_file_store_contracts.dart';
import 'crypto_file_store_types.dart';
import 'crypto_file_store_utilities.dart';
import 'crypto_transactional_writer_base.dart';
import 'crypto_transactional_writer_paths.dart';

@internal
mixin CryptoTransactionalWriterReplacing on CryptoTransactionalWriterPaths {
  Future<ToolboxCryptoFileWriteResult> writeReplacing({
    required File target,
    required Uint8List bytes,
    void Function()? cancellationCheckpoint,
  }) async {
    void checkpoint() => cancellationCheckpoint?.call();
    void noCancellationCheckpoint() {}

    checkpoint();
    if (bytes.isEmpty || !cryptoWriterIsSafeAbsoluteTargetPath(target.path)) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Output path is invalid.',
      );
    }
    final absoluteTarget = target.absolute;
    final fingerprint = await cryptoWriterFingerprintReplacementTarget(
      absoluteTarget,
      checkpoint,
    );
    final state = CryptoWriterReplacementState(target: absoluteTarget);
    try {
      state.staged = await cryptoWriterStageReplacement(
        target: absoluteTarget,
        bytes: bytes,
        cancellationCheckpoint: cancellationCheckpoint,
        checkpoint: checkpoint,
      );
      await cryptoWriterRevalidateReplacementTarget(
        target: absoluteTarget,
        fingerprint: fingerprint,
        checkpoint: checkpoint,
      );
      state.displaced = await cryptoWriterSelectDisplacedPath(
        absoluteTarget,
        checkpoint,
      );
      await cryptoWriterCommitReplacement(state, checkpoint);
      final digest = await cryptoWriterVerifyReplacement(
        state: state,
        bytes: bytes,
        checkpoint: noCancellationCheckpoint,
      );
      return ToolboxCryptoFileWriteResult(
        outputPath: absoluteTarget.path,
        length: bytes.length,
        sha256: digest,
      );
    } finally {
      await cryptoWriterCleanupReplacement(state);
    }
  }

  Future<CryptoWriterReplacementFingerprint>
  cryptoWriterFingerprintReplacementTarget(
    File target,
    void Function() checkpoint,
  ) async {
    final parentType = await cryptoWriterTypeNoFollow(
      target.parent.path,
      error: ToolboxCryptoFileWriteError.invalidDirectory,
      message: 'Output directory is invalid.',
    );
    checkpoint();
    final targetType = await cryptoWriterTypeNoFollow(
      target.path,
      error: ToolboxCryptoFileWriteError.outputCannotBeCreated,
      message: 'Output file cannot be inspected safely.',
    );
    checkpoint();
    if (parentType != FileSystemEntityType.directory ||
        targetType != FileSystemEntityType.file) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Only an existing regular output file can be replaced.',
      );
    }
    final length = await target.length();
    checkpoint();
    if (length < 0 || length > cryptoWriterMaximumReplacementTargetBytes) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Existing output file is too large to replace safely.',
      );
    }
    final digest = await cryptoWriterSha256RegularFile(
      target,
      expectedLength: length,
      checkpoint: checkpoint,
    );
    return CryptoWriterReplacementFingerprint(length: length, sha256: digest);
  }

  Future<File> cryptoWriterStageReplacement({
    required File target,
    required Uint8List bytes,
    required void Function()? cancellationCheckpoint,
    required void Function() checkpoint,
  }) async {
    for (var attempt = 0; attempt < 8; attempt += 1) {
      checkpoint();
      final candidate = File(
        '${target.parent.path}${Platform.pathSeparator}'
        '.cvt-replace-${cryptoWriterRandomHexToken()}.tmp',
      );
      try {
        await writeNew(
          target: candidate,
          bytes: bytes,
          cancellationCheckpoint: cancellationCheckpoint,
        );
        return candidate;
      } on ToolboxCryptoFileWriteException catch (error) {
        if (error.code != ToolboxCryptoFileWriteError.targetAlreadyExists) {
          rethrow;
        }
      }
    }
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.outputCannotBeCreated,
      'Replacement staging file cannot be created safely.',
    );
  }

  Future<void> cryptoWriterRevalidateReplacementTarget({
    required File target,
    required CryptoWriterReplacementFingerprint fingerprint,
    required void Function() checkpoint,
  }) async {
    final type = await cryptoWriterTypeNoFollow(
      target.path,
      error: ToolboxCryptoFileWriteError.replacementTargetChanged,
      message: 'Existing output file changed before replacement.',
    );
    checkpoint();
    final length = type == FileSystemEntityType.file
        ? await target.length()
        : -1;
    checkpoint();
    if (type != FileSystemEntityType.file || length != fingerprint.length) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.replacementTargetChanged,
        'Existing output file changed before replacement.',
      );
    }
    final digest = await cryptoWriterSha256RegularFile(
      target,
      expectedLength: fingerprint.length,
      checkpoint: checkpoint,
    );
    if (digest != fingerprint.sha256) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.replacementTargetChanged,
        'Existing output file changed before replacement.',
      );
    }
  }

  Future<File> cryptoWriterSelectDisplacedPath(
    File target,
    void Function() checkpoint,
  ) async {
    for (var attempt = 0; attempt < 8; attempt += 1) {
      checkpoint();
      final candidate = File(
        '${target.parent.path}${Platform.pathSeparator}'
        '.cvt-displaced-${cryptoWriterRandomHexToken()}.tmp',
      );
      final type = await cryptoWriterTypeNoFollow(
        candidate.path,
        error: ToolboxCryptoFileWriteError.outputCannotBeCreated,
        message: 'Replacement backup path cannot be inspected safely.',
      );
      checkpoint();
      if (type == FileSystemEntityType.notFound) {
        return candidate;
      }
    }
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.outputCannotBeCreated,
      'Replacement backup path cannot be created safely.',
    );
  }

  Future<void> cryptoWriterCommitReplacement(
    CryptoWriterReplacementState state,
    void Function() checkpoint,
  ) async {
    final displaced = state.displaced!;
    final staged = state.staged!;
    checkpoint();
    try {
      await state.target.rename(displaced.path);
    } on FileSystemException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Existing output file cannot be replaced.',
      );
    }
    try {
      if (await cryptoWriterTypeNoFollow(
            displaced.path,
            error: ToolboxCryptoFileWriteError.commitIndeterminate,
            message: 'Replacement commit could not be confirmed.',
          ) !=
          FileSystemEntityType.file) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.commitIndeterminate,
          'Replacement commit could not be confirmed.',
        );
      }
      await staged.rename(state.target.path);
      state.staged = null;
      state.committed = true;
    } on Object {
      await cryptoWriterRollbackReplacement(state);
    }
  }

  Future<Never> cryptoWriterRollbackReplacement(
    CryptoWriterReplacementState state,
  ) async {
    var restored = false;
    try {
      if (await cryptoWriterTypeNoFollow(
            state.target.path,
            error: ToolboxCryptoFileWriteError.commitIndeterminate,
            message: 'Replacement rollback could not be confirmed.',
          ) ==
          FileSystemEntityType.notFound) {
        await state.displaced!.rename(state.target.path);
        state.displaced = null;
        restored = true;
      }
    } on Object {
      // The caller must inspect the destination before any retry.
    }
    if (restored) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Existing output file could not be replaced.',
      );
    }
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.commitIndeterminate,
      'Replacement commit could not be confirmed; inspect it before retrying.',
    );
  }

  Future<String> cryptoWriterVerifyReplacement({
    required CryptoWriterReplacementState state,
    required Uint8List bytes,
    required void Function() checkpoint,
  }) async {
    final digest = await cryptoWriterSha256RegularFile(
      state.target,
      expectedLength: bytes.length,
      checkpoint: checkpoint,
    );
    if (digest != hash.sha256.convert(bytes).toString()) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.commitIndeterminate,
        'Replacement commit could not be confirmed; inspect it before retrying.',
      );
    }
    try {
      await state.displaced!.delete();
      state.displaced = null;
    } on FileSystemException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.commitIndeterminate,
        'Replacement cleanup could not be confirmed; inspect it before retrying.',
      );
    }
    return digest;
  }

  Future<void> cryptoWriterCleanupReplacement(
    CryptoWriterReplacementState state,
  ) async {
    final staged = state.staged;
    if (staged != null) {
      await fileCryptoDeleteLeafQuietly(staged);
    }
    final displaced = state.displaced;
    if (state.committed || displaced == null) {
      return;
    }
    try {
      if (await FileSystemEntity.type(state.target.path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        await displaced.rename(state.target.path);
        state.displaced = null;
      }
    } on Object {
      // The typed commit-indeterminate result is preserved by the caller.
    }
  }
}
