import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import 'crypto_file_store_base.dart';
import 'crypto_file_store_utilities.dart';

@internal
mixin CryptoFileStoreIo on CryptoFileStoreBase {
  Stream<List<int>> fileCryptoReadHandleExactly(
    RandomAccessFile handle,
    int expectedLength, {
    required Sink<List<int>> digestInput,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async* {
    var remaining = expectedLength;
    while (remaining > 0) {
      final bytes = await operationBudget.complete(
        () => handle.read(math.min(cryptoFileStoreReadChunkBytes, remaining)),
      );
      try {
        operationBudget.checkpoint();
        if (bytes.isEmpty) {
          throw const ToolboxCryptoException(
            'Input file changed during the operation.',
          );
        }
        remaining -= bytes.length;
        digestInput.add(bytes);
        yield bytes;
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    }
    final trailing = await operationBudget.complete(() => handle.read(1));
    try {
      operationBudget.checkpoint();
      if (trailing.isNotEmpty) {
        throw const ToolboxCryptoException(
          'Input file changed during the operation.',
        );
      }
    } finally {
      wipeSensitiveListBestEffort(trailing);
    }
  }

  Future<File> fileCryptoCreatePendingSibling(
    File target,
    ToolboxCryptoOperationBudget operationBudget,
  ) async {
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final token = Uint8List(16);
      try {
        for (var index = 0; index < token.length; index += 1) {
          token[index] = fileCryptoSecureRandom.nextInt(256);
        }
        final suffix = token
            .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
            .join();
        final pending = File('${target.path}.pending.$suffix');
        try {
          operationBudget.checkpoint();
          await operationBudget.complete(() => pending.create(exclusive: true));
          return pending;
        } on FileSystemException {
          // Retry with a fresh unpredictable sidecar name.
        }
      } finally {
        wipeSensitiveListBestEffort(token);
      }
    }
    throw const ToolboxCryptoException('Output file cannot be created.');
  }

  Future<String> fileCryptoSha256FileBounded(
    File file, {
    required int expectedLength,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    if (expectedLength <= 0) {
      throw const ToolboxCryptoException(
        'Output file changed during the operation.',
      );
    }
    final fileType = await operationBudget.complete(
      () => FileSystemEntity.type(file.path, followLinks: false),
    );
    operationBudget.checkpoint();
    final fileLength = await operationBudget.complete(file.length);
    operationBudget.checkpoint();
    if (fileType != FileSystemEntityType.file || fileLength != expectedLength) {
      throw const ToolboxCryptoException(
        'Output file changed during the operation.',
      );
    }
    final sink = FileCryptoDigestSink();
    final input = fileCryptoSha256Input(sink);
    final handle = await operationBudget.complete(
      () => file.open(mode: FileMode.read),
    );
    var digestClosed = false;
    var handleClosed = false;
    try {
      await fileCryptoHashHandleContents(
        handle,
        expectedLength: expectedLength,
        changedMessage: 'Output file changed during the operation.',
        digestInput: input,
        operationBudget: operationBudget,
      );
      final finalFileLength = await operationBudget.complete(file.length);
      operationBudget.checkpoint();
      if (finalFileLength != expectedLength) {
        throw const ToolboxCryptoException(
          'Output file changed during the operation.',
        );
      }
      input.close();
      digestClosed = true;
      final digest = sink.value.toString();
      await operationBudget.complete(handle.close);
      handleClosed = true;
      operationBudget.checkpoint();
      return digest;
    } finally {
      if (!digestClosed) {
        fileCryptoCloseDigestQuietly(input);
      }
      if (!handleClosed) {
        await fileCryptoCloseQuietly(handle);
      }
    }
  }

  Future<String> fileCryptoSha256HandleBounded(
    RandomAccessFile handle, {
    required int expectedLength,
    required String changedMessage,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    if (expectedLength <= 0) {
      throw ToolboxCryptoException(changedMessage);
    }
    final initialLength = await operationBudget.complete(handle.length);
    operationBudget.checkpoint();
    if (initialLength != expectedLength) {
      throw ToolboxCryptoException(changedMessage);
    }
    final sink = FileCryptoDigestSink();
    final input = fileCryptoSha256Input(sink);
    var closed = false;
    try {
      await fileCryptoHashHandleContents(
        handle,
        expectedLength: expectedLength,
        changedMessage: changedMessage,
        digestInput: input,
        operationBudget: operationBudget,
      );
      input.close();
      closed = true;
      return sink.value.toString();
    } finally {
      if (!closed) {
        fileCryptoCloseDigestQuietly(input);
      }
    }
  }

  Future<void> fileCryptoHashHandleContents(
    RandomAccessFile handle, {
    required int expectedLength,
    required String changedMessage,
    required Sink<List<int>> digestInput,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    var total = 0;
    while (total < expectedLength) {
      final bytes = await operationBudget.complete(
        () => handle.read(
          math.min(cryptoFileStoreReadChunkBytes, expectedLength - total),
        ),
      );
      try {
        operationBudget.checkpoint();
        if (bytes.isEmpty) {
          throw ToolboxCryptoException(changedMessage);
        }
        total += bytes.length;
        digestInput.add(bytes);
      } finally {
        wipeSensitiveListBestEffort(bytes);
      }
    }
    final trailing = await operationBudget.complete(() => handle.read(1));
    try {
      operationBudget.checkpoint();
      final finalLength = await operationBudget.complete(handle.length);
      operationBudget.checkpoint();
      if (trailing.isNotEmpty || finalLength != expectedLength) {
        throw ToolboxCryptoException(changedMessage);
      }
    } finally {
      wipeSensitiveListBestEffort(trailing);
    }
  }

  void fileCryptoCloseDigestQuietly(Sink<List<int>> input) {
    try {
      input.close();
    } on Object {
      // Preserve the primary verification failure.
    }
  }

  bool fileCryptoSameStableStat(FileStat before, FileStat after) {
    return after.type == FileSystemEntityType.file &&
        before.size == after.size &&
        before.modified == after.modified &&
        before.changed == after.changed;
  }

  bool fileCryptoSamePath(String left, String right) {
    final normalizedLeft = left.replaceAll('\\', '/');
    final normalizedRight = right.replaceAll('\\', '/');
    return Platform.isWindows
        ? normalizedLeft.toLowerCase() == normalizedRight.toLowerCase()
        : normalizedLeft == normalizedRight;
  }

  Future<void> fileCryptoBestEffortWipeAndDelete(File file) async {
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) ==
          FileSystemEntityType.file) {
        try {
          await file.delete();
          return;
        } on FileSystemException {
          // Avoid reopening a potentially swapped leaf in truncating mode.
        }
      }
    } on Object {
      // Physical erasure is best-effort on flash and copy-on-write storage.
    } finally {
      await fileCryptoDeleteLeafQuietly(file);
    }
  }
}
