import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as hash;
import 'package:meta/meta.dart';

import '../../../../core/io/selected_file_commit.dart';
import 'crypto_file_store_contracts.dart';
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
    await _validateReplacementTarget(absoluteTarget, checkpoint);
    SelectedFileCommit? selection;
    File? staged;
    var published = false;
    try {
      selection = await SelectedFileCommit.capture(
        absoluteTarget,
        requiredExistingMaxBytes: cryptoWriterMaximumReplacementTargetBytes,
        checkpoint: checkpoint,
      );
      staged = await cryptoWriterStageReplacement(
        target: absoluteTarget,
        bytes: bytes,
        cancellationCheckpoint: cancellationCheckpoint,
        checkpoint: checkpoint,
      );
      final backup = File(
        '${absoluteTarget.parent.path}${Platform.pathSeparator}'
        '.cvt.backup.${cryptoWriterRandomHexToken()}',
      );
      beforeDisplacementForTesting?.call(absoluteTarget);
      late String digest;
      await selection.publish(
        staged,
        backup,
        checkpoint: checkpoint,
        verifyPublished: () async {
          published = true;
          try {
            digest = await cryptoWriterSha256RegularFile(
              absoluteTarget,
              expectedLength: bytes.length,
              checkpoint: noCancellationCheckpoint,
            );
            if (digest != hash.sha256.convert(bytes).toString()) {
              throw const FileSystemException();
            }
          } on Object {
            throw const ToolboxCryptoFileWriteException(
              ToolboxCryptoFileWriteError.commitIndeterminate,
              'Replacement commit could not be confirmed; inspect it before retrying.',
            );
          }
        },
      );
      if (selection.retainedBackup) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.commitIndeterminate,
          'Replacement cleanup could not be confirmed; inspect it before retrying.',
        );
      }
      return ToolboxCryptoFileWriteResult(
        outputPath: absoluteTarget.path,
        length: bytes.length,
        sha256: digest,
      );
    } on PathExistsException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.replacementTargetChanged,
        'Existing output file changed before replacement.',
      );
    } on FileSystemException {
      if (published || selection?.retainedBackup == true) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.commitIndeterminate,
          'Replacement commit could not be confirmed; inspect it before retrying.',
        );
      }
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Existing output file cannot be replaced.',
      );
    } finally {
      if (!published && staged != null) {
        await fileCryptoDeleteLeafQuietly(staged);
      }
    }
  }

  Future<void> _validateReplacementTarget(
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
}
