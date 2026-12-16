import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

import '../crypto_native/crypto_native.dart';
import 'crypto_hash_stream_models.dart';

abstract final class CryptoHashStreamRuntime {
  static const int defaultChunkBytes = 64 * 1024;
  static const int defaultDigestSliceBytes = 64 * 1024;
  static const int maxNativeFileBytes = 4 * 1024 * 1024 * 1024;
  static const int maxWebStreamBytes = 512 * 1024 * 1024;
  static const int maxWebBytesFallback = 16 * 1024 * 1024;
  static const int defaultMaxStreamEventBytes = 2 * 1024 * 1024;
  static const int defaultMaxStreamEvents = 131072;
  static const Duration defaultMaxDuration = Duration(minutes: 10);
  static const Duration defaultCancellationCleanupTimeout = Duration(
    seconds: 2,
  );

  static void validateLimits({
    required int expectedLength,
    required int maxBytes,
    required int chunkBytes,
    required int maxEvents,
    required Duration maxDuration,
  }) {
    if (expectedLength <= 0) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.empty,
      );
    }
    if (maxBytes <= 0 || expectedLength > maxBytes) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.tooLarge,
      );
    }
    if (chunkBytes <= 0 || maxEvents <= 0 || maxDuration <= Duration.zero) {
      throw ArgumentError('Hash resource limits must be positive.');
    }
  }

  static Future<bool> moveNext(
    StreamIterator<List<int>> iterator,
    Stopwatch deadline,
    Duration maxDuration,
    ToolboxCryptoHashCancellationToken? cancellationToken,
  ) {
    checkBudget(deadline, maxDuration, cancellationToken);
    return withinDeadline(
      iterator.moveNext(),
      deadline,
      maxDuration,
      cancellationToken,
    );
  }

  static Future<T> withinDeadline<T>(
    Future<T> future,
    Stopwatch deadline,
    Duration maxDuration, [
    ToolboxCryptoHashCancellationToken? cancellationToken,
  ]) {
    final remaining = maxDuration - deadline.elapsed;
    if (remaining <= Duration.zero) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.timedOut,
      );
    }
    final bounded = future.timeout(remaining);
    if (cancellationToken == null) {
      return bounded;
    }
    return Future.any<T>(<Future<T>>[
      bounded,
      cancellationToken.whenCancelled.then<T>((_) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.cancelled,
        );
      }),
    ]);
  }

  static void validateCleanupTimeout(Duration timeout) {
    if (timeout <= Duration.zero) {
      throw ArgumentError.value(
        timeout,
        'cancellationCleanupTimeout',
        'Must be positive.',
      );
    }
  }

  static void checkBudget(
    Stopwatch deadline,
    Duration maxDuration,
    ToolboxCryptoHashCancellationToken? cancellationToken,
  ) {
    if (cancellationToken?.isCancelled == true) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.cancelled,
      );
    }
    if (deadline.elapsed >= maxDuration) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.timedOut,
      );
    }
  }

  static bool sameStableStat(FileStat before, FileStat after) {
    return after.type == FileSystemEntityType.file &&
        after.size == before.size &&
        after.modified == before.modified &&
        after.changed == before.changed &&
        after.mode == before.mode;
  }

  static CryptoNativeHashSession newSession(
    ToolboxCryptoStreamHashAlgorithm algorithm,
  ) {
    return CryptoNative.createHashSession(_nativeAlgorithm(algorithm));
  }

  static CryptoNativeHashAlgorithm _nativeAlgorithm(
    ToolboxCryptoStreamHashAlgorithm algorithm,
  ) => switch (algorithm) {
    ToolboxCryptoStreamHashAlgorithm.md5 => CryptoNativeHashAlgorithm.md5,
    ToolboxCryptoStreamHashAlgorithm.sha1 => CryptoNativeHashAlgorithm.sha1,
    ToolboxCryptoStreamHashAlgorithm.sha256 => CryptoNativeHashAlgorithm.sha256,
    ToolboxCryptoStreamHashAlgorithm.sha384 => CryptoNativeHashAlgorithm.sha384,
    ToolboxCryptoStreamHashAlgorithm.sha512 => CryptoNativeHashAlgorithm.sha512,
    ToolboxCryptoStreamHashAlgorithm.sha3_256 =>
      CryptoNativeHashAlgorithm.sha3_256,
    ToolboxCryptoStreamHashAlgorithm.sha3_512 =>
      CryptoNativeHashAlgorithm.sha3_512,
    ToolboxCryptoStreamHashAlgorithm.blake2b256 =>
      CryptoNativeHashAlgorithm.blake2b256,
    ToolboxCryptoStreamHashAlgorithm.blake2b512 =>
      CryptoNativeHashAlgorithm.blake2b512,
    ToolboxCryptoStreamHashAlgorithm.whirlpool =>
      CryptoNativeHashAlgorithm.whirlpool,
    ToolboxCryptoStreamHashAlgorithm.sm3 => CryptoNativeHashAlgorithm.sm3,
  };

  static ToolboxCryptoStreamHashResult buildResult(
    ToolboxCryptoStreamHashAlgorithm algorithm,
    Uint8List digest,
    int bytesRead,
  ) {
    final hex = StringBuffer();
    for (final byte in digest) {
      hex.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return ToolboxCryptoStreamHashResult(
      algorithm: algorithm,
      hex: hex.toString(),
      base64: base64Encode(digest),
      bytesRead: bytesRead,
    );
  }

  static void wipe(Uint8List? bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}
