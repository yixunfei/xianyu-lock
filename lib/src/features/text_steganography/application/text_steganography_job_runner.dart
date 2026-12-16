import 'dart:async';

import '../domain/text_steganography_models.dart';
import 'text_steganography_session.dart';

enum TextSteganographyJobFailureKind { native, cancelled, timedOut }

final class TextSteganographyJobFailure implements Exception {
  const TextSteganographyJobFailure(this.kind, {this.nativeCode});

  final TextSteganographyJobFailureKind kind;
  final int? nativeCode;

  @override
  String toString() => 'Text steganography job failed: ${kind.name}.';
}

typedef TextSteganographyJobDelay = Future<void> Function(Duration duration);

final class TextSteganographyJobRunner {
  TextSteganographyJobRunner({
    this.operationTimeout = const Duration(seconds: 120),
    this.pollInterval = const Duration(milliseconds: 24),
    TextSteganographyJobDelay? delay,
  }) : _delay = delay ?? Future<void>.delayed {
    if (operationTimeout <= Duration.zero || pollInterval <= Duration.zero) {
      throw ArgumentError('Text-steganography job durations must be positive.');
    }
  }

  final Duration operationTimeout;
  final Duration pollInterval;
  final TextSteganographyJobDelay _delay;

  Future<T> run<T>({
    required TextSteganographyJob job,
    required T Function() consume,
    required void Function(TextSteganographyJobSnapshot snapshot) onSnapshot,
  }) async {
    final elapsed = Stopwatch()..start();
    try {
      while (true) {
        final snapshot = job.poll();
        onSnapshot(snapshot);
        switch (snapshot.status) {
          case TextSteganographyJobStatus.succeeded:
            return consume();
          case TextSteganographyJobStatus.failed:
            throw TextSteganographyJobFailure(
              TextSteganographyJobFailureKind.native,
              nativeCode: snapshot.errorCode,
            );
          case TextSteganographyJobStatus.cancelled:
            throw const TextSteganographyJobFailure(
              TextSteganographyJobFailureKind.cancelled,
            );
          case TextSteganographyJobStatus.consumed:
            throw const TextSteganographyJobFailure(
              TextSteganographyJobFailureKind.native,
              nativeCode: 9,
            );
          case TextSteganographyJobStatus.queued:
          case TextSteganographyJobStatus.running:
          case TextSteganographyJobStatus.cancelling:
            break;
        }
        if (elapsed.elapsed >= operationTimeout) {
          job.cancel();
          throw const TextSteganographyJobFailure(
            TextSteganographyJobFailureKind.timedOut,
          );
        }
        final remaining = operationTimeout - elapsed.elapsed;
        await _delay(remaining < pollInterval ? remaining : pollInterval);
      }
    } finally {
      elapsed.stop();
      job.dispose();
    }
  }
}
