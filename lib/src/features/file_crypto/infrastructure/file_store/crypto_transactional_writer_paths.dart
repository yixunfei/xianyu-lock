import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'crypto_file_store_contracts.dart';
import 'crypto_transactional_writer_base.dart';
import 'crypto_transactional_writer_write_new.dart';

@internal
mixin CryptoTransactionalWriterPaths on CryptoTransactionalWriterWriteNew {
  Future<ToolboxCryptoFileWriteResult> writeUnique({
    required Directory directory,
    required String preferredFileName,
    required Uint8List bytes,
    void Function()? cancellationCheckpoint,
  }) async {
    void checkpoint() => cancellationCheckpoint?.call();

    checkpoint();
    if (directory.path.isEmpty ||
        directory.path.length > cryptoWriterMaximumPathCodeUnits) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    final directoryType = await cryptoWriterTypeNoFollow(
      directory.absolute.path,
      error: ToolboxCryptoFileWriteError.invalidDirectory,
      message: 'Output directory is invalid.',
    );
    checkpoint();
    if (directoryType != FileSystemEntityType.directory) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    if (!cryptoWriterIsSafeLeafName(
      preferredFileName,
      maximumUtf8Bytes: cryptoWriterMaximumUniquePreferredLeafUtf8Bytes,
    )) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.outputCannotBeCreated,
        'Output file name is invalid.',
      );
    }
    for (var attempt = 0; attempt < 9; attempt += 1) {
      checkpoint();
      final candidateName = attempt == 0
          ? preferredFileName
          : cryptoWriterWithRandomSuffix(preferredFileName);
      final candidate = File(
        '${directory.absolute.path}${Platform.pathSeparator}$candidateName',
      );
      if (await cryptoWriterTypeNoFollow(
            candidate.path,
            error: ToolboxCryptoFileWriteError.outputCannotBeCreated,
            message: 'Output file cannot be inspected safely.',
          ) !=
          FileSystemEntityType.notFound) {
        checkpoint();
        continue;
      }
      checkpoint();
      try {
        return await writeNew(
          target: candidate,
          bytes: bytes,
          cancellationCheckpoint: cancellationCheckpoint,
        );
      } on ToolboxCryptoFileWriteException catch (error) {
        if (error.code != ToolboxCryptoFileWriteError.targetAlreadyExists) {
          rethrow;
        }
      }
    }
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.outputCannotBeCreated,
      'Output file cannot be created safely.',
    );
  }

  Future<Directory> ensureDirectoryChain({
    required Directory root,
    required List<String> segments,
    void Function()? cancellationCheckpoint,
  }) async {
    void checkpoint() => cancellationCheckpoint?.call();

    checkpoint();
    if (root.path.isEmpty ||
        root.path.length > cryptoWriterMaximumPathCodeUnits ||
        segments.length > cryptoWriterMaximumDirectorySegments) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    var current = root.absolute;
    if (await cryptoWriterTypeNoFollow(
          current.path,
          error: ToolboxCryptoFileWriteError.invalidDirectory,
          message: 'Output directory is invalid.',
        ) !=
        FileSystemEntityType.directory) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    checkpoint();
    for (final segment in segments) {
      current = await cryptoWriterEnsureChildDirectory(
        current,
        segment,
        checkpoint,
      );
    }
    return current;
  }

  Future<Directory> cryptoWriterEnsureChildDirectory(
    Directory parent,
    String segment,
    void Function() checkpoint,
  ) async {
    if (!cryptoWriterIsSafeDirectorySegment(segment)) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    final child = Directory('${parent.path}${Platform.pathSeparator}$segment');
    if (child.path.length > cryptoWriterMaximumPathCodeUnits) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    final type = await cryptoWriterTypeNoFollow(
      child.path,
      error: ToolboxCryptoFileWriteError.invalidDirectory,
      message: 'Output directory is invalid.',
    );
    checkpoint();
    if (type == FileSystemEntityType.notFound) {
      checkpoint();
      try {
        await child.create();
      } on FileSystemException {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.invalidDirectory,
          'Output directory cannot be created safely.',
        );
      }
      checkpoint();
      if (await cryptoWriterTypeNoFollow(
            child.path,
            error: ToolboxCryptoFileWriteError.invalidDirectory,
            message: 'Output directory changed while it was created.',
          ) !=
          FileSystemEntityType.directory) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.invalidDirectory,
          'Output directory changed while it was created.',
        );
      }
      checkpoint();
    } else if (type != FileSystemEntityType.directory) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.invalidDirectory,
        'Output directory is invalid.',
      );
    }
    return child;
  }
}
