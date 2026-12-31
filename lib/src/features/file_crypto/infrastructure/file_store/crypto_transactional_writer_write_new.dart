import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:meta/meta.dart';

import '../../../../core/io/publish_new_file.dart';
import 'crypto_file_store_contracts.dart';
import 'crypto_file_store_utilities.dart';
import 'crypto_transactional_writer_base.dart';
import 'crypto_transactional_writer_io.dart';

@internal
mixin CryptoTransactionalWriterWriteNew on CryptoTransactionalWriterIo {
  Future<ToolboxCryptoFileWriteResult> writeNew({
    required File target,
    required Uint8List bytes,
    void Function()? cancellationCheckpoint,
  }) async {
    void checkpoint() => cancellationCheckpoint?.call();

    checkpoint();
    if (bytes.isEmpty) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.persistedBytesChanged,
        'Output bytes are empty.',
      );
    }
    final absoluteTarget = await cryptoWriterValidateNewTarget(
      target,
      checkpoint,
    );
    final expectedDigest = await cryptoWriterSha256Bytes(
      bytes,
      checkpoint: checkpoint,
    );
    checkpoint();
    final pending = await cryptoWriterCreatePendingSibling(
      absoluteTarget,
      checkpoint: checkpoint,
    );
    var committed = false;
    try {
      await cryptoWriterPersistNewBytes(
        pending: pending,
        bytes: bytes,
        expectedDigest: expectedDigest,
        checkpoint: checkpoint,
      );
      final promoted = await cryptoWriterPromoteNew(
        pending: pending,
        target: absoluteTarget,
        checkpoint: checkpoint,
      );
      committed = true;
      return ToolboxCryptoFileWriteResult(
        outputPath: promoted.path,
        length: bytes.length,
        sha256: expectedDigest,
      );
    } on ToolboxCryptoFileWriteException {
      rethrow;
    } on FileSystemException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Output file cannot be created safely.',
      );
    } finally {
      if (!committed) {
        await fileCryptoDeleteLeafQuietly(pending);
      }
    }
  }

  Future<File> cryptoWriterValidateNewTarget(
    File target,
    void Function() checkpoint,
  ) async {
    if (!cryptoWriterIsSafeAbsoluteTargetPath(target.path)) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Output path is invalid.',
      );
    }
    final absoluteTarget = target.absolute;
    if (absoluteTarget.path.length > cryptoWriterMaximumPathCodeUnits) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Output path is invalid.',
      );
    }
    final parentType = await cryptoWriterTypeNoFollow(
      absoluteTarget.parent.path,
      error: ToolboxCryptoFileWriteError.invalidDirectory,
      message: 'Output directory is invalid.',
    );
    checkpoint();
    if (parentType != FileSystemEntityType.directory) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    final targetType = await cryptoWriterTypeNoFollow(
      absoluteTarget.path,
      error: ToolboxCryptoFileWriteError.outputCannotBeCreated,
      message: 'Output file cannot be inspected safely.',
    );
    checkpoint();
    if (targetType != FileSystemEntityType.notFound) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.targetAlreadyExists,
        'Output file already exists.',
      );
    }
    return absoluteTarget;
  }

  Future<void> cryptoWriterPersistNewBytes({
    required File pending,
    required Uint8List bytes,
    required String expectedDigest,
    required void Function() checkpoint,
  }) async {
    final output = await cryptoWriterOpenEmptyPending(pending, checkpoint);
    try {
      var persistedBytes = 0;
      while (persistedBytes < bytes.length) {
        checkpoint();
        final end = math.min(
          persistedBytes + cryptoWriterReadChunkBytes,
          bytes.length,
        );
        await output.writeFrom(bytes, persistedBytes, end);
        persistedBytes = end;
        final hook = afterChunkWrittenForTesting;
        if (hook != null) {
          await Future<void>.sync(() => hook(persistedBytes));
        }
        checkpoint();
      }
      await output.flush();
      checkpoint();
      if (await output.length() != bytes.length) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.persistedBytesChanged,
          'Output file changed while it was written.',
        );
      }
    } finally {
      await fileCryptoCloseQuietly(output);
    }
    checkpoint();
    final persistedDigest = await cryptoWriterSha256RegularFile(
      pending,
      expectedLength: bytes.length,
      checkpoint: checkpoint,
    );
    if (persistedDigest != expectedDigest) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.persistedBytesChanged,
        'Output file changed while it was verified.',
      );
    }
  }

  Future<RandomAccessFile> cryptoWriterOpenEmptyPending(
    File pending,
    void Function() checkpoint,
  ) async {
    final beforeType = await cryptoWriterTypeNoFollow(
      pending.path,
      error: ToolboxCryptoFileWriteError.pendingFileChanged,
      message: 'Pending output file changed before it was opened.',
    );
    checkpoint();
    if (beforeType != FileSystemEntityType.file) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.pendingFileChanged,
        'Pending output file changed before it was opened.',
      );
    }
    final hook = beforePendingOpenForTesting;
    if (hook != null) {
      await Future<void>.sync(() => hook(pending));
      checkpoint();
    }
    checkpoint();
    final output = await pending.open(mode: FileMode.append);
    try {
      checkpoint();
      final openedLength = await output.length();
      checkpoint();
      final afterType = await cryptoWriterTypeNoFollow(
        pending.path,
        error: ToolboxCryptoFileWriteError.pendingFileChanged,
        message: 'Pending output file changed before it was written.',
      );
      checkpoint();
      final pathLength = afterType == FileSystemEntityType.file
          ? await pending.length()
          : -1;
      checkpoint();
      if (openedLength != 0 ||
          afterType != FileSystemEntityType.file ||
          pathLength != 0) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.pendingFileChanged,
          'Pending output file changed before it was written.',
        );
      }
      return output;
    } catch (_) {
      await fileCryptoCloseQuietly(output);
      rethrow;
    }
  }

  Future<File> cryptoWriterPromoteNew({
    required File pending,
    required File target,
    required void Function() checkpoint,
  }) async {
    final hook = beforeCommitForTesting;
    if (hook != null) {
      await Future<void>.sync(() => hook(pending));
      checkpoint();
    }
    final targetType = await cryptoWriterTypeNoFollow(
      target.path,
      error: ToolboxCryptoFileWriteError.outputCannotBeCreated,
      message: 'Output file cannot be inspected safely.',
    );
    checkpoint();
    if (targetType != FileSystemEntityType.notFound) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.targetAlreadyExists,
        'Output file already exists.',
      );
    }
    checkpoint();
    try {
      return publishNewFile(pending, target);
    } on PathExistsException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.targetAlreadyExists,
        'Output file already exists.',
      );
    } on FileSystemException catch (error) {
      if (error.osError?.errorCode == 12) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.outputCannotBeCreated,
          'This destination cannot publish a new file. Choose another volume.',
        );
      }
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.commitIndeterminate,
        'Output commit could not be confirmed; inspect it before retrying.',
      );
    }
  }
}
