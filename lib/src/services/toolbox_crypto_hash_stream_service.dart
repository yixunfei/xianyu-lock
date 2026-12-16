import 'dart:async';
import 'dart:typed_data';

import 'package:meta/meta.dart';

import 'crypto_hash_stream/crypto_hash_file_operation.dart';
import 'crypto_hash_stream/crypto_hash_stream_models.dart';
import 'crypto_hash_stream/crypto_hash_stream_operation.dart';
import 'crypto_hash_stream/crypto_hash_stream_runtime.dart';

export 'crypto_hash_stream/crypto_hash_stream_models.dart';

/// Incremental, resource-bounded hashing for selected files and streams.
class ToolboxCryptoHashStreamService {
  static const int defaultChunkBytes =
      CryptoHashStreamRuntime.defaultChunkBytes;
  static const int defaultDigestSliceBytes =
      CryptoHashStreamRuntime.defaultDigestSliceBytes;
  static const int maxNativeFileBytes =
      CryptoHashStreamRuntime.maxNativeFileBytes;
  static const int maxWebStreamBytes =
      CryptoHashStreamRuntime.maxWebStreamBytes;
  static const int maxWebBytesFallback =
      CryptoHashStreamRuntime.maxWebBytesFallback;
  static const int defaultMaxStreamEventBytes =
      CryptoHashStreamRuntime.defaultMaxStreamEventBytes;
  static const int defaultMaxStreamEvents =
      CryptoHashStreamRuntime.defaultMaxStreamEvents;
  static const Duration defaultMaxDuration =
      CryptoHashStreamRuntime.defaultMaxDuration;
  static const Duration defaultCancellationCleanupTimeout =
      CryptoHashStreamRuntime.defaultCancellationCleanupTimeout;

  Future<ToolboxCryptoStreamHashResult> hashBytes({
    required Uint8List bytes,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = maxWebBytesFallback,
    Duration maxDuration = defaultMaxDuration,
  }) {
    return hashStream(
      Stream<List<int>>.value(bytes),
      expectedLength: bytes.length,
      algorithm: algorithm,
      cancellationToken: cancellationToken,
      maxBytes: maxBytes,
      maxStreamEventBytes: maxBytes,
      maxStreamEvents: 1,
      maxDuration: maxDuration,
    );
  }

  Future<ToolboxCryptoStreamHashResult> hashFile({
    required String filePath,
    required int expectedLength,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = maxNativeFileBytes,
    int chunkBytes = defaultChunkBytes,
    int maxReadEvents = defaultMaxStreamEvents,
    Duration maxDuration = defaultMaxDuration,
    Duration cancellationCleanupTimeout = defaultCancellationCleanupTimeout,
    @visibleForTesting FutureOr<void> Function(int bytesRead)? afterChunk,
  }) {
    return CryptoHashFileOperation(
      filePath: filePath,
      expectedLength: expectedLength,
      algorithm: algorithm,
      cancellationToken: cancellationToken,
      maxBytes: maxBytes,
      chunkBytes: chunkBytes,
      maxReadEvents: maxReadEvents,
      maxDuration: maxDuration,
      cancellationCleanupTimeout: cancellationCleanupTimeout,
      afterChunk: afterChunk,
    ).run();
  }

  Future<ToolboxCryptoStreamHashResult> hashStream(
    Stream<List<int>> stream, {
    required int expectedLength,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = maxWebStreamBytes,
    int maxStreamEventBytes = defaultMaxStreamEventBytes,
    int maxStreamEvents = defaultMaxStreamEvents,
    Duration maxDuration = defaultMaxDuration,
    Duration cancellationCleanupTimeout = defaultCancellationCleanupTimeout,
  }) {
    return CryptoHashStreamOperation(
      stream: stream,
      expectedLength: expectedLength,
      algorithm: algorithm,
      cancellationToken: cancellationToken,
      maxBytes: maxBytes,
      maxStreamEventBytes: maxStreamEventBytes,
      maxStreamEvents: maxStreamEvents,
      maxDuration: maxDuration,
      cancellationCleanupTimeout: cancellationCleanupTimeout,
    ).run();
  }
}
