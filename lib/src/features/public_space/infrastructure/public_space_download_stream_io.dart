import 'dart:async';
import 'dart:convert';

import 'public_space_digest_sink.dart';

import 'dart:io';

import 'package:crypto/crypto.dart';

import '../application/public_space_download_ports.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_error_details.dart';
import '../domain/public_space_limits.dart';
import '../domain/public_space_models.dart';

final class ToolboxPublicSpaceDownloadStreamOutcome {
  const ToolboxPublicSpaceDownloadStreamOutcome({
    required this.sizeBytes,
    required this.sha256,
  });

  final int sizeBytes;
  final String sha256;
}

final class ToolboxPublicSpaceDownloadThroughputGuard {
  ToolboxPublicSpaceDownloadThroughputGuard({
    required this.minimumBytesPerSecond,
    required this.measurementWindow,
  });

  final int minimumBytesPerSecond;
  final Duration measurementWindow;
  var _checkpointBytes = 0;
  var _checkpointElapsed = Duration.zero;

  bool isTooSlow({required int receivedBytes, required Duration elapsed}) {
    final interval = elapsed - _checkpointElapsed;
    if (interval < measurementWindow) {
      return false;
    }
    final intervalBytes = receivedBytes - _checkpointBytes;
    _checkpointBytes = receivedBytes;
    _checkpointElapsed = elapsed;
    return intervalBytes * Duration.microsecondsPerSecond <
        minimumBytesPerSecond * interval.inMicroseconds;
  }
}

final class ToolboxPublicSpaceDownloadStreamWriter {
  ToolboxPublicSpaceDownloadStreamWriter({
    required this.stream,
    required this.output,
    required this.maximumBytes,
    required this.expectedLength,
    required this.expectedSha256,
    required this.deadline,
    required this.cancellationToken,
    required this.onProgress,
    this.maximumEvents = ToolboxPublicShareLimits.maxDownloadEvents,
    this.maximumChunkBytes = ToolboxPublicShareLimits.maxDownloadChunkBytes,
    this.maximumConsecutiveEmptyChunks =
        ToolboxPublicShareLimits.maxConsecutiveEmptyDownloadChunks,
    this.idleTimeout = ToolboxPublicShareLimits.downloadIdleTimeout,
    this.minimumBytesPerSecond =
        ToolboxPublicShareLimits.minimumSustainedDownloadBytesPerSecond,
    this.throughputWindow = ToolboxPublicShareLimits.downloadThroughputWindow,
  });

  final Stream<List<int>> stream;
  final File output;
  final int maximumBytes;
  final int? expectedLength;
  final String? expectedSha256;
  final DateTime deadline;
  final ToolboxPublicShareCancellationToken cancellationToken;
  final ToolboxPublicSpaceProgressCallback? onProgress;
  final int maximumEvents;
  final int maximumChunkBytes;
  final int maximumConsecutiveEmptyChunks;
  final Duration idleTimeout;
  final int minimumBytesPerSecond;
  final Duration throughputWindow;

  Future<ToolboxPublicSpaceDownloadStreamOutcome> write() async {
    _validateConfiguration();
    final budget = deadline.difference(DateTime.now());
    final clock = Stopwatch()..start();
    Duration remaining() {
      final left = budget - clock.elapsed;
      if (left <= Duration.zero) {
        throw _transportFailure('The public-space download timed out.');
      }
      return left;
    }

    remaining();
    final digestSink = PublicSpaceDigestSink();
    final digestInput = sha256.startChunkedConversion(digestSink);
    final writer = await output.open(mode: FileMode.append);
    var received = 0;
    try {
      received = await _consume(writer, digestInput, remaining);
      remaining();
      await writer.flush();
    } on TimeoutException catch (error, stackTrace) {
      Error.throwWithStackTrace(
        ToolboxPublicSpaceDownloadException(
          'The public-space download stopped making progress.',
          kind: ToolboxPublicSpaceDownloadFailureKind.transport,
          technicalDetails: ToolboxPublicSpaceErrorDetails.describeUnexpected(
            error,
            stage: 'download_stream_idle',
          ),
        ),
        stackTrace,
      );
    } finally {
      try {
        await writer.close();
      } finally {
        digestInput.close();
      }
    }
    cancellationToken.throwIfCancelled();
    final storedLength = await output.length();
    remaining();
    cancellationToken.throwIfCancelled();
    return _validatedOutcome(
      received: received,
      storedLength: storedLength,
      digest: digestSink.value,
    );
  }

  Future<int> _consume(
    RandomAccessFile writer,
    ByteConversionSink digestInput,
    Duration Function() remaining,
  ) async {
    var received = 0;
    var events = 0;
    var consecutiveEmptyChunks = 0;
    final transferClock = Stopwatch()..start();
    final progressClock = Stopwatch()..start();
    final throughput = ToolboxPublicSpaceDownloadThroughputGuard(
      minimumBytesPerSecond: minimumBytesPerSecond,
      measurementWindow: throughputWindow,
    );
    final iterator = StreamIterator(stream);
    try {
      while (true) {
        final left = remaining();
        if (!await iterator.moveNext().timeout(
          left < idleTimeout ? left : idleTimeout,
        )) {
          break;
        }
        final chunk = iterator.current;
        cancellationToken.throwIfCancelled();
        remaining();
        events += 1;
        if (events > maximumEvents || chunk.length > maximumChunkBytes) {
          throw _downloadLimitFailure('The response stream is too fragmented.');
        }
        if (chunk.isEmpty) {
          consecutiveEmptyChunks += 1;
          if (consecutiveEmptyChunks > maximumConsecutiveEmptyChunks) {
            throw _invalidResponse('The response sent too many empty chunks.');
          }
          continue;
        }
        consecutiveEmptyChunks = 0;
        _validateNextLength(received, chunk.length);
        await writer.writeFrom(chunk);
        digestInput.add(chunk);
        received += chunk.length;
        if (throughput.isTooSlow(
          receivedBytes: received,
          elapsed: transferClock.elapsed,
        )) {
          // An observed foreground download can be stopped from its progress UI.
          // Unattended streams retain the minimum rate as well as the hard deadline.
          if (onProgress == null) {
            throw _transportFailure('The response transfer rate was too low.');
          }
          _emitProgress(received);
        }
        if (progressClock.elapsedMilliseconds >= 100) {
          progressClock.reset();
          _emitProgress(received);
        }
      }
    } finally {
      unawaited(iterator.cancel().catchError((Object _) {}));
    }
    return received;
  }

  void _validateConfiguration() {
    if (maximumBytes <= 0 ||
        maximumEvents <= 0 ||
        maximumChunkBytes <= 0 ||
        maximumConsecutiveEmptyChunks < 0 ||
        idleTimeout <= Duration.zero ||
        minimumBytesPerSecond <= 0 ||
        throughputWindow <= Duration.zero ||
        (expectedLength != null && expectedLength! < 0) ||
        (expectedLength != null && expectedLength! > maximumBytes)) {
      throw ArgumentError('Invalid public-space stream constraints.');
    }
  }

  void _validateNextLength(int received, int chunkLength) {
    if (chunkLength > maximumBytes - received) {
      throw _downloadLimitFailure('The file exceeds its download limit.');
    }
    final declared = expectedLength;
    if (declared != null && chunkLength > declared - received) {
      throw _invalidResponse('The response exceeded its declared length.');
    }
  }

  ToolboxPublicSpaceDownloadStreamOutcome _validatedOutcome({
    required int received,
    required int storedLength,
    required Digest? digest,
  }) {
    if (storedLength != received) {
      throw ToolboxPublicSpaceDownloadException(
        'The temporary file length changed after the stream was closed.',
        kind: ToolboxPublicSpaceDownloadFailureKind.storage,
        technicalDetails: 'receivedBytes=$received\nstoredBytes=$storedLength',
      );
    }
    if (received <= 0 ||
        (expectedLength != null && expectedLength != received) ||
        digest == null) {
      throw _invalidResponse('The public-space file was incomplete.');
    }
    final hash = digest.toString();
    if (expectedSha256 != null && hash != expectedSha256) {
      throw const ToolboxPublicSpaceDownloadException(
        'The downloaded file did not match the expected SHA-256.',
        kind: ToolboxPublicSpaceDownloadFailureKind.integrityMismatch,
      );
    }
    _emitProgress(received);
    return ToolboxPublicSpaceDownloadStreamOutcome(
      sizeBytes: received,
      sha256: hash,
    );
  }

  void _emitProgress(int received) {
    onProgress?.call(
      ToolboxPublicSpaceDownloadProgress(
        receivedBytes: received,
        totalBytes: expectedLength,
      ),
    );
  }
}

ToolboxPublicSpaceDownloadException _downloadLimitFailure(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
    );

ToolboxPublicSpaceDownloadException _invalidResponse(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
    );

ToolboxPublicSpaceDownloadException _transportFailure(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.transport,
    );
