import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import '../crypto_native/crypto_native.dart';
import 'crypto_hash_stream_models.dart';
import 'crypto_hash_stream_runtime.dart';

final class CryptoHashFileOperation {
  CryptoHashFileOperation({
    required this.filePath,
    required this.expectedLength,
    required this.algorithm,
    required this.cancellationToken,
    required this.maxBytes,
    required this.chunkBytes,
    required this.maxReadEvents,
    required this.maxDuration,
    required this.cancellationCleanupTimeout,
    required this.afterChunk,
  });

  final String filePath;
  final int expectedLength;
  final ToolboxCryptoStreamHashAlgorithm algorithm;
  final ToolboxCryptoHashCancellationToken? cancellationToken;
  final int maxBytes;
  final int chunkBytes;
  final int maxReadEvents;
  final Duration maxDuration;
  final Duration cancellationCleanupTimeout;
  final FutureOr<void> Function(int bytesRead)? afterChunk;

  final Stopwatch _deadline = Stopwatch();
  RandomAccessFile? _handle;
  late File _file;
  late String _canonicalBefore;
  late FileStat _statBefore;

  Future<ToolboxCryptoStreamHashResult> run() async {
    _validateInputs();
    _deadline.start();
    final session = CryptoHashStreamRuntime.newSession(algorithm);
    Uint8List? output;
    try {
      await _openValidatedSource();
      final total = await _hashContents(session);
      await _verifyStableSource();
      CryptoHashStreamRuntime.checkBudget(
        _deadline,
        maxDuration,
        cancellationToken,
      );
      output = session.finish();
      return CryptoHashStreamRuntime.buildResult(algorithm, output, total);
    } on ToolboxCryptoHashStreamException {
      rethrow;
    } on TimeoutException {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.timedOut,
      );
    } on Object {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      );
    } finally {
      CryptoHashStreamRuntime.wipe(output);
      session.dispose();
      final handle = _handle;
      if (handle != null) {
        try {
          await handle.close().timeout(cancellationCleanupTimeout);
        } on Object {
          // Dart exposes no force-close primitive; cleanup remains bounded.
        }
      }
    }
  }

  void _validateInputs() {
    CryptoHashStreamRuntime.validateLimits(
      expectedLength: expectedLength,
      maxBytes: maxBytes,
      chunkBytes: chunkBytes,
      maxEvents: maxReadEvents,
      maxDuration: maxDuration,
    );
    CryptoHashStreamRuntime.validateCleanupTimeout(cancellationCleanupTimeout);
    if (filePath.trim().isEmpty) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      );
    }
  }

  Future<void> _openValidatedSource() async {
    CryptoHashStreamRuntime.checkBudget(
      _deadline,
      maxDuration,
      cancellationToken,
    );
    final typeBefore = await _withinDeadline(
      FileSystemEntity.type(filePath, followLinks: false),
    );
    if (typeBefore != FileSystemEntityType.file) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      );
    }
    _file = File(filePath);
    _canonicalBefore = await _withinDeadline(_file.resolveSymbolicLinks());
    _statBefore = await _withinDeadline(_file.stat());
    if (_statBefore.type != FileSystemEntityType.file ||
        _statBefore.size != expectedLength) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceChanged,
      );
    }
    final openedHandle = await _withinDeadline(_file.open(mode: FileMode.read));
    _handle = openedHandle;
    if (await _withinDeadline(openedHandle.length()) != expectedLength) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceChanged,
      );
    }
  }

  Future<int> _hashContents(CryptoNativeHashSession session) async {
    var total = 0;
    var events = 0;
    while (total < expectedLength) {
      CryptoHashStreamRuntime.checkBudget(
        _deadline,
        maxDuration,
        cancellationToken,
      );
      events += 1;
      if (events > maxReadEvents) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.tooManyEvents,
        );
      }
      final remaining = expectedLength - total;
      final chunk = await _withinDeadline(
        _handle!.read(remaining < chunkBytes ? remaining : chunkBytes),
      );
      try {
        if (chunk.isEmpty) {
          throw const ToolboxCryptoHashStreamException(
            ToolboxCryptoHashStreamErrorCode.sourceChanged,
          );
        }
        session.update(chunk);
        total += chunk.length;
      } finally {
        CryptoHashStreamRuntime.wipe(chunk);
      }
      if (afterChunk != null) {
        await afterChunk!(total);
      }
    }
    return total;
  }

  Future<void> _verifyStableSource() async {
    CryptoHashStreamRuntime.checkBudget(
      _deadline,
      maxDuration,
      cancellationToken,
    );
    final extra = await _withinDeadline(_handle!.read(1));
    try {
      if (extra.isNotEmpty ||
          await _withinDeadline(_handle!.length()) != expectedLength) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.sourceChanged,
        );
      }
    } finally {
      CryptoHashStreamRuntime.wipe(extra);
    }
    final typeAfter = await _withinDeadline(
      FileSystemEntity.type(filePath, followLinks: false),
    );
    final canonicalAfter = await _withinDeadline(_file.resolveSymbolicLinks());
    final statAfter = await _withinDeadline(_file.stat());
    if (typeAfter != FileSystemEntityType.file ||
        canonicalAfter != _canonicalBefore ||
        !CryptoHashStreamRuntime.sameStableStat(_statBefore, statAfter)) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceChanged,
      );
    }
  }

  Future<T> _withinDeadline<T>(Future<T> future) {
    return CryptoHashStreamRuntime.withinDeadline(
      future,
      _deadline,
      maxDuration,
      cancellationToken,
    );
  }
}
