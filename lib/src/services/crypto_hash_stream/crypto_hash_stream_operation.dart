import 'dart:async';
import 'dart:typed_data';

import '../crypto_native/crypto_native.dart';
import 'crypto_hash_stream_models.dart';
import 'crypto_hash_stream_runtime.dart';

final class CryptoHashStreamOperation {
  const CryptoHashStreamOperation({
    required this.stream,
    required this.expectedLength,
    required this.algorithm,
    required this.cancellationToken,
    required this.maxBytes,
    required this.maxStreamEventBytes,
    required this.maxStreamEvents,
    required this.maxDuration,
    required this.cancellationCleanupTimeout,
  });

  final Stream<List<int>> stream;
  final int expectedLength;
  final ToolboxCryptoStreamHashAlgorithm algorithm;
  final ToolboxCryptoHashCancellationToken? cancellationToken;
  final int maxBytes;
  final int maxStreamEventBytes;
  final int maxStreamEvents;
  final Duration maxDuration;
  final Duration cancellationCleanupTimeout;

  Future<ToolboxCryptoStreamHashResult> run() async {
    CryptoHashStreamRuntime.validateLimits(
      expectedLength: expectedLength,
      maxBytes: maxBytes,
      chunkBytes: maxStreamEventBytes,
      maxEvents: maxStreamEvents,
      maxDuration: maxDuration,
    );
    CryptoHashStreamRuntime.validateCleanupTimeout(cancellationCleanupTimeout);
    final deadline = Stopwatch()..start();
    final session = CryptoHashStreamRuntime.newSession(algorithm);
    final iterator = StreamIterator<List<int>>(stream);
    Uint8List? output;
    var total = 0;
    var events = 0;
    try {
      while (await CryptoHashStreamRuntime.moveNext(
        iterator,
        deadline,
        maxDuration,
        cancellationToken,
      )) {
        events += 1;
        total = await _consumeEvent(
          iterator.current,
          total: total,
          events: events,
          session: session,
          deadline: deadline,
        );
      }
      if (total != expectedLength) {
        throw const ToolboxCryptoHashStreamException(
          ToolboxCryptoHashStreamErrorCode.sourceChanged,
        );
      }
      CryptoHashStreamRuntime.checkBudget(
        deadline,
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
      try {
        await iterator.cancel().timeout(cancellationCleanupTimeout);
      } on Object {
        // Hostile provider cancellation cannot retain the admission lane.
      }
    }
  }

  Future<int> _consumeEvent(
    List<int> source, {
    required int total,
    required int events,
    required CryptoNativeHashSession session,
    required Stopwatch deadline,
  }) async {
    if (events > maxStreamEvents) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.tooManyEvents,
      );
    }
    if (source.length > maxStreamEventBytes) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.eventTooLarge,
      );
    }
    final nextTotal = total + source.length;
    if (nextTotal > maxBytes || nextTotal > expectedLength) {
      throw const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.tooLarge,
      );
    }
    CryptoHashStreamRuntime.checkBudget(
      deadline,
      maxDuration,
      cancellationToken,
    );
    final chunk = Uint8List.fromList(source);
    try {
      var offset = 0;
      while (offset < chunk.length) {
        CryptoHashStreamRuntime.checkBudget(
          deadline,
          maxDuration,
          cancellationToken,
        );
        final remaining = chunk.length - offset;
        final sliceLength =
            remaining < CryptoHashStreamRuntime.defaultDigestSliceBytes
            ? remaining
            : CryptoHashStreamRuntime.defaultDigestSliceBytes;
        session.update(
          Uint8List.sublistView(chunk, offset, offset + sliceLength),
        );
        offset += sliceLength;
        if (offset < chunk.length) {
          await Future<void>.delayed(Duration.zero);
        }
      }
    } finally {
      CryptoHashStreamRuntime.wipe(chunk);
    }
    return nextTotal;
  }
}
