import 'dart:async';
import 'dart:io';

import 'package:meta/meta.dart';

import '../../../../core/io/publish_new_file.dart';
import '../../../../services/toolbox_crypto_service.dart';
import 'crypto_file_store_contracts.dart';
import 'crypto_file_store_io.dart';
import 'crypto_file_store_types.dart';
import 'crypto_file_store_utilities.dart';

@internal
mixin CryptoFileStoreTransaction on CryptoFileStoreIo {
  Future<ToolboxCryptoFileOperationResult> fileCryptoRunTransactional({
    required String sourcePath,
    required int expectedSourceLength,
    required String targetPath,
    required bool sensitivePending,
    required ToolboxCryptoOperationBudget operationBudget,
    required CryptoFileStreamOperation operation,
  }) async {
    final state = await fileCryptoPrepareTransaction(
      sourcePath: sourcePath,
      expectedSourceLength: expectedSourceLength,
      targetPath: targetPath,
      sensitivePending: sensitivePending,
      operationBudget: operationBudget,
    );
    try {
      await fileCryptoOpenTransactionHandles(
        state,
        expectedSourceLength,
        operationBudget,
      );
      final sourceHandle = state.sourceHandle!;
      final outputHandle = state.outputHandle!;
      final crypto = await operation(
        fileCryptoReadHandleExactly(
          sourceHandle,
          expectedSourceLength,
          digestInput: state.sourceDigestInput,
          operationBudget: operationBudget,
        ),
        (bytes) {
          operationBudget.checkpoint();
          return outputHandle.writeFrom(bytes);
        },
      );
      await fileCryptoValidateStreamResult(
        state: state,
        crypto: crypto,
        expectedSourceLength: expectedSourceLength,
        operationBudget: operationBudget,
      );
      await fileCryptoValidatePersistedOutput(
        state: state,
        crypto: crypto,
        operationBudget: operationBudget,
      );
      final promoted = await fileCryptoPromoteTransaction(
        state,
        operationBudget,
      );
      state.promoted = true;
      return ToolboxCryptoFileOperationResult(
        outputPath: promoted.path,
        crypto: crypto,
      );
    } finally {
      await fileCryptoCleanupTransaction(state);
    }
  }

  Future<CryptoFileTransactionState> fileCryptoPrepareTransaction({
    required String sourcePath,
    required int expectedSourceLength,
    required String targetPath,
    required bool sensitivePending,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    operationBudget.checkpoint();
    if (expectedSourceLength <= 0) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    final source = File(sourcePath).absolute;
    final target = File(targetPath).absolute;
    if (fileCryptoSamePath(source.path, target.path)) {
      throw const ToolboxCryptoException(
        'Source and output paths must be different.',
      );
    }
    await fileCryptoValidateTransactionPaths(
      source: source,
      target: target,
      operationBudget: operationBudget,
    );
    final sourceStat = await operationBudget.complete(source.stat);
    operationBudget.checkpoint();
    if (sourceStat.type != FileSystemEntityType.file ||
        sourceStat.size != expectedSourceLength) {
      throw const ToolboxCryptoException(
        'Input file changed before the operation started.',
      );
    }
    final digestSink = FileCryptoDigestSink();
    final digestInput = fileCryptoSha256Input(digestSink);
    final pending = await fileCryptoCreatePendingSibling(
      target,
      operationBudget,
    );
    return CryptoFileTransactionState(
      source: source,
      target: target,
      pending: pending,
      sourceStatBefore: sourceStat,
      sourceDigestSink: digestSink,
      sourceDigestInput: digestInput,
      sensitivePending: sensitivePending,
    );
  }

  Future<void> fileCryptoValidateTransactionPaths({
    required File source,
    required File target,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    final sourceType = await operationBudget.complete(
      () => FileSystemEntity.type(source.path, followLinks: false),
    );
    operationBudget.checkpoint();
    if (sourceType != FileSystemEntityType.file) {
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
    final parentType = await operationBudget.complete(
      () => FileSystemEntity.type(target.parent.path, followLinks: false),
    );
    operationBudget.checkpoint();
    if (parentType != FileSystemEntityType.directory) {
      throw const ToolboxCryptoException('Output directory is invalid.');
    }
    final targetType = await operationBudget.complete(
      () => FileSystemEntity.type(target.path, followLinks: false),
    );
    operationBudget.checkpoint();
    if (targetType != FileSystemEntityType.notFound) {
      throw const ToolboxCryptoException('Output file already exists.');
    }
  }

  Future<void> fileCryptoOpenTransactionHandles(
    CryptoFileTransactionState state,
    int expectedSourceLength,
    ToolboxCryptoOperationBudget operationBudget,
  ) async {
    operationBudget.checkpoint();
    final sourceHandle = await operationBudget.complete(
      () => state.source.open(mode: FileMode.read),
    );
    state.sourceHandle = sourceHandle;
    operationBudget.checkpoint();
    if (await operationBudget.complete(sourceHandle.length) !=
        expectedSourceLength) {
      throw const ToolboxCryptoException(
        'Input file changed before the operation started.',
      );
    }
    operationBudget.checkpoint();
    final pendingType = await operationBudget.complete(
      () => FileSystemEntity.type(state.pending.path, followLinks: false),
    );
    operationBudget.checkpoint();
    if (pendingType != FileSystemEntityType.file) {
      throw const ToolboxCryptoException(
        'Output file changed before the operation started.',
      );
    }
    final hook = beforePendingOutputOpenForTesting;
    if (hook != null) {
      await operationBudget.complete(
        () => Future<void>.sync(() => hook(state.pending)),
      );
      operationBudget.checkpoint();
    }
    final outputHandle = await operationBudget.complete(
      () => state.pending.open(mode: FileMode.append),
    );
    state.outputHandle = outputHandle;
    await fileCryptoValidateOpenedPending(
      state.pending,
      outputHandle,
      operationBudget,
    );
  }

  Future<void> fileCryptoValidateOpenedPending(
    File pending,
    RandomAccessFile outputHandle,
    ToolboxCryptoOperationBudget operationBudget,
  ) async {
    operationBudget.checkpoint();
    final openedLength = await operationBudget.complete(outputHandle.length);
    operationBudget.checkpoint();
    final pendingType = await operationBudget.complete(
      () => FileSystemEntity.type(pending.path, followLinks: false),
    );
    operationBudget.checkpoint();
    final pathLength = pendingType == FileSystemEntityType.file
        ? await operationBudget.complete(pending.length)
        : -1;
    operationBudget.checkpoint();
    if (openedLength != 0 ||
        pendingType != FileSystemEntityType.file ||
        pathLength != 0) {
      throw const ToolboxCryptoException(
        'Output file changed before the operation started.',
      );
    }
  }

  Future<void> fileCryptoValidateStreamResult({
    required CryptoFileTransactionState state,
    required ToolboxCryptoFileStreamResult crypto,
    required int expectedSourceLength,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    operationBudget.checkpoint();
    state.sourceDigestInput.close();
    state.sourceDigestClosed = true;
    final output = state.outputHandle!;
    final source = state.sourceHandle!;
    await operationBudget.complete(output.flush);
    operationBudget.checkpoint();
    final persistedLength = await operationBudget.complete(output.length);
    operationBudget.checkpoint();
    final sourceLength = await operationBudget.complete(source.length);
    operationBudget.checkpoint();
    if (persistedLength != crypto.outputBytes ||
        sourceLength != expectedSourceLength) {
      throw const ToolboxCryptoException(
        'Input or output file changed during the operation.',
      );
    }
    final hook = beforeSourceRevalidation;
    if (hook != null) {
      await operationBudget.complete(
        () => Future<void>.sync(() => hook(state.source)),
      );
      operationBudget.checkpoint();
    }
    await operationBudget.complete(() => source.setPosition(0));
    operationBudget.checkpoint();
    final digest = await fileCryptoSha256HandleBounded(
      source,
      expectedLength: expectedSourceLength,
      changedMessage: 'Input file changed during the operation.',
      operationBudget: operationBudget,
    );
    if (digest != state.sourceDigestSink.value.toString()) {
      throw const ToolboxCryptoException(
        'Input file changed during the operation.',
      );
    }
    final statAfter = await operationBudget.complete(state.source.stat);
    operationBudget.checkpoint();
    if (!fileCryptoSameStableStat(state.sourceStatBefore, statAfter)) {
      throw const ToolboxCryptoException(
        'Input file changed during the operation.',
      );
    }
  }

  Future<void> fileCryptoValidatePersistedOutput({
    required CryptoFileTransactionState state,
    required ToolboxCryptoFileStreamResult crypto,
    required ToolboxCryptoOperationBudget operationBudget,
  }) async {
    await operationBudget.complete(state.outputHandle!.close);
    state.outputHandle = null;
    operationBudget.checkpoint();
    final hook = beforePersistedOutputVerification;
    if (hook != null) {
      await operationBudget.complete(
        () => Future<void>.sync(() => hook(state.pending)),
      );
      operationBudget.checkpoint();
    }
    final persistedDigest = await fileCryptoSha256FileBounded(
      state.pending,
      expectedLength: crypto.outputBytes,
      operationBudget: operationBudget,
    );
    if (persistedDigest != crypto.outputSha256) {
      throw const ToolboxCryptoException(
        'Output file changed during the operation.',
      );
    }
    await operationBudget.complete(state.sourceHandle!.close);
    state.sourceHandle = null;
    operationBudget.checkpoint();
  }

  Future<File> fileCryptoPromoteTransaction(
    CryptoFileTransactionState state,
    ToolboxCryptoOperationBudget operationBudget,
  ) async {
    final targetType = await operationBudget.complete(
      () => FileSystemEntity.type(state.target.path, followLinks: false),
    );
    operationBudget.checkpoint();
    if (targetType != FileSystemEntityType.notFound) {
      throw const ToolboxCryptoException('Output file already exists.');
    }
    try {
      return publishNewFile(state.pending, state.target);
    } on PathExistsException {
      throw const ToolboxCryptoException('Output file already exists.');
    } on FileSystemException {
      throw const ToolboxCryptoFileWriteException(
        ToolboxCryptoFileWriteError.commitIndeterminate,
        'Output commit could not be confirmed; inspect it before retrying.',
      );
    }
  }

  Future<void> fileCryptoCleanupTransaction(
    CryptoFileTransactionState state,
  ) async {
    if (!state.sourceDigestClosed) {
      fileCryptoCloseDigestQuietly(state.sourceDigestInput);
    }
    await fileCryptoCloseQuietly(state.outputHandle);
    await fileCryptoCloseQuietly(state.sourceHandle);
    if (state.promoted) {
      return;
    }
    if (state.sensitivePending) {
      await fileCryptoBestEffortWipeAndDelete(state.pending);
    } else {
      await fileCryptoDeleteLeafQuietly(state.pending);
    }
  }
}
