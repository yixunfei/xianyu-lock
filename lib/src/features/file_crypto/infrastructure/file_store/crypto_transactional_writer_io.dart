import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import 'crypto_file_store_contracts.dart';
import 'crypto_file_store_utilities.dart';
import 'crypto_transactional_writer_base.dart';
import 'crypto_transactional_writer_validation.dart';

@internal
mixin CryptoTransactionalWriterIo on CryptoTransactionalWriterValidation {
  Future<File> cryptoWriterCreatePendingSibling(
    File target, {
    required void Function() checkpoint,
  }) async {
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final pending = File(
        '${target.path}.pending.${cryptoWriterRandomHexToken()}',
      );
      var created = false;
      var adopted = false;
      try {
        checkpoint();
        await pending.create(exclusive: true);
        created = true;
        checkpoint();
        final type = await cryptoWriterTypeNoFollow(
          pending.path,
          error: ToolboxCryptoFileWriteError.pendingFileChanged,
          message: 'Pending output file changed while it was created.',
        );
        checkpoint();
        if (type != FileSystemEntityType.file || await pending.length() != 0) {
          continue;
        }
        checkpoint();
        adopted = true;
        return pending;
      } on FileSystemException {
        // Retry a collision or transient create race with a fresh token.
      } finally {
        if (created && !adopted) {
          await fileCryptoDeleteLeafQuietly(pending);
        }
      }
    }
    throw const ToolboxCryptoFileWriteException(
      ToolboxCryptoFileWriteError.outputCannotBeCreated,
      'Output file cannot be created safely.',
    );
  }

  Future<String> cryptoWriterSha256RegularFile(
    File file, {
    required int expectedLength,
    required void Function() checkpoint,
  }) async {
    final initialType = await cryptoWriterTypeNoFollow(
      file.path,
      error: ToolboxCryptoFileWriteError.persistedBytesChanged,
      message: 'Output file changed while it was verified.',
    );
    checkpoint();
    if (initialType != FileSystemEntityType.file ||
        await file.length() != expectedLength) {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.persistedBytesChanged,
        'Output file changed while it was verified.',
      );
    }
    checkpoint();
    final sink = FileCryptoDigestSink();
    final input = fileCryptoSha256Input(sink);
    final handle = await file.open(mode: FileMode.read);
    var total = 0;
    var digestClosed = false;
    try {
      while (total < expectedLength) {
        final chunk = await handle.read(
          math.min(cryptoWriterReadChunkBytes, expectedLength - total),
        );
        try {
          checkpoint();
          if (chunk.isEmpty) {
            throw const ToolboxCryptoFileWriteException(
              ToolboxCryptoFileWriteError.persistedBytesChanged,
              'Output file changed while it was verified.',
            );
          }
          total += chunk.length;
          input.add(chunk);
        } finally {
          wipeSensitiveListBestEffort(chunk);
        }
      }
      await cryptoWriterValidateDigestTail(
        file: file,
        handle: handle,
        expectedLength: expectedLength,
        checkpoint: checkpoint,
      );
      input.close();
      digestClosed = true;
      return sink.value.toString();
    } finally {
      if (!digestClosed) {
        cryptoWriterCloseDigestQuietly(input);
      }
      await fileCryptoCloseQuietly(handle);
    }
  }

  Future<void> cryptoWriterValidateDigestTail({
    required File file,
    required RandomAccessFile handle,
    required int expectedLength,
    required void Function() checkpoint,
  }) async {
    final trailing = await handle.read(1);
    try {
      checkpoint();
      final handleLength = await handle.length();
      checkpoint();
      final finalType = await cryptoWriterTypeNoFollow(
        file.path,
        error: ToolboxCryptoFileWriteError.persistedBytesChanged,
        message: 'Output file changed while it was verified.',
      );
      checkpoint();
      final pathLength = finalType == FileSystemEntityType.file
          ? await file.length()
          : -1;
      checkpoint();
      if (trailing.isNotEmpty ||
          handleLength != expectedLength ||
          finalType != FileSystemEntityType.file ||
          pathLength != expectedLength) {
        throw const ToolboxCryptoFileWriteException(
          ToolboxCryptoFileWriteError.persistedBytesChanged,
          'Output file changed while it was verified.',
        );
      }
    } finally {
      wipeSensitiveListBestEffort(trailing);
    }
  }

  Future<String> cryptoWriterSha256Bytes(
    Uint8List bytes, {
    required void Function() checkpoint,
  }) async {
    final sink = FileCryptoDigestSink();
    final input = fileCryptoSha256Input(sink);
    var closed = false;
    try {
      var offset = 0;
      var bytesSinceYield = 0;
      while (offset < bytes.length) {
        checkpoint();
        final end = math.min(offset + cryptoWriterReadChunkBytes, bytes.length);
        input.add(Uint8List.sublistView(bytes, offset, end));
        bytesSinceYield += end - offset;
        offset = end;
        if (bytesSinceYield >= 1024 * 1024 && offset < bytes.length) {
          bytesSinceYield = 0;
          await Future<void>.delayed(Duration.zero);
          checkpoint();
        }
      }
      input.close();
      closed = true;
      return sink.value.toString();
    } finally {
      if (!closed) {
        cryptoWriterCloseDigestQuietly(input);
      }
    }
  }

  void cryptoWriterCloseDigestQuietly(Sink<List<int>> input) {
    try {
      input.close();
    } on Object {
      // Preserve the primary verification or cancellation failure.
    }
  }

  String cryptoWriterWithRandomSuffix(String fileName) {
    final dot = fileName.lastIndexOf('.');
    final hasExtension = dot > 0 && dot < fileName.length - 1;
    final base = hasExtension ? fileName.substring(0, dot) : fileName;
    final extension = hasExtension ? fileName.substring(dot) : '';
    return '${base}_${cryptoWriterRandomHexToken()}$extension';
  }

  String cryptoWriterRandomHexToken() {
    final token = Uint8List(16);
    try {
      for (var index = 0; index < token.length; index += 1) {
        token[index] = cryptoWriterSecureRandom.nextInt(256);
      }
      return token.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    } finally {
      wipeSensitiveListBestEffort(token);
    }
  }
}
