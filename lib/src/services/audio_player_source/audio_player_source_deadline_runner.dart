import 'dart:async';

import 'audio_player_source_deadline_policy.dart';

final class AudioPlayerDeadlineBudget {
  AudioPlayerDeadlineBudget(this.totalTimeout)
    : _stopwatch = Stopwatch()..start();

  final Duration totalTimeout;
  final Stopwatch _stopwatch;

  Duration get remaining => totalTimeout - _stopwatch.elapsed;
}

final class AudioPlayerOperationCancellation {
  final Completer<void> _completer = Completer<void>();

  bool get isCancelled => _completer.isCompleted;
  Future<void> get whenCancelled => _completer.future;

  void cancel() {
    if (!_completer.isCompleted) {
      _completer.complete();
    }
  }

  void throwIfCancelled() {
    if (isCancelled) {
      throw const AudioPlayerOperationCancelledException(
        'Audio source operation was cancelled.',
      );
    }
  }
}

final class AudioPlayerOperationCancelledException implements Exception {
  const AudioPlayerOperationCancelledException(this.message);

  final String message;

  @override
  String toString() => 'AudioPlayerOperationCancelledException($message)';
}

final class AudioPlayerSourceDeadlineException extends TimeoutException {
  AudioPlayerSourceDeadlineException({
    required String operationLabel,
    required bool totalDeadline,
    required Duration duration,
    required this.cancellationStarted,
    this.cancellationFuture,
  }) : super(
         '$operationLabel ${totalDeadline ? 'total' : 'idle'} deadline exceeded.',
         duration,
       );

  final bool cancellationStarted;
  final Future<void>? cancellationFuture;
}

final class AudioPlayerSourceDeadlineRunner {
  const AudioPlayerSourceDeadlineRunner();

  Future<void> runProviderStages({
    required Future<void> creationFuture,
    required Future<void> Function() providerOperation,
    required FutureOr<void> Function()? cancel,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    required String operationLabel,
  }) async {
    validateAudioPlayerSourceDeadlinePolicy(deadlinePolicy);
    final budget = AudioPlayerDeadlineBudget(
      deadlinePolicy.providerTotalTimeout,
    );
    await runFuture<void>(
      operation: () => creationFuture,
      idleTimeout: deadlinePolicy.creationIdleTimeout,
      budget: budget,
      operationLabel: '$operationLabel player creation',
      cancel: cancel,
      cancelLateCompletion: true,
    );
    await runFuture<void>(
      operation: providerOperation,
      idleTimeout: deadlinePolicy.providerIdleTimeout,
      budget: budget,
      operationLabel: '$operationLabel platform call',
      cancel: cancel,
      cancelLateCompletion: true,
    );
  }

  Future<T> runFuture<T>({
    required Future<T> Function() operation,
    required Duration idleTimeout,
    required AudioPlayerDeadlineBudget budget,
    required String operationLabel,
    FutureOr<void> Function()? cancel,
    bool cancelLateCompletion = false,
  }) async {
    final remaining = budget.remaining;
    if (remaining <= Duration.zero) {
      throw AudioPlayerSourceDeadlineException(
        operationLabel: operationLabel,
        totalDeadline: true,
        duration: Duration.zero,
        cancellationStarted: false,
      );
    }
    final totalDeadline = remaining <= idleTimeout;
    final effectiveTimeout = totalDeadline ? remaining : idleTimeout;
    final completer = Completer<T>();
    var timedOut = false;
    final timer = Timer(effectiveTimeout, () {
      if (completer.isCompleted) {
        return;
      }
      timedOut = true;
      final cancellationFuture = startBestEffortCancellation(cancel);
      completer.completeError(
        AudioPlayerSourceDeadlineException(
          operationLabel: operationLabel,
          totalDeadline: totalDeadline,
          duration: effectiveTimeout,
          cancellationStarted: cancellationFuture != null,
          cancellationFuture: cancellationFuture,
        ),
        StackTrace.current,
      );
    });
    final operationFuture = Future<T>.sync(operation);
    unawaited(
      operationFuture.then<void>(
        (value) {
          if (!completer.isCompleted) {
            completer.complete(value);
          } else if (timedOut && cancelLateCompletion) {
            startBestEffortCancellation(cancel);
          }
        },
        onError: (Object error, StackTrace stackTrace) {
          if (!completer.isCompleted) {
            completer.completeError(error, stackTrace);
          }
          // A late provider error is deliberately consumed here.
        },
      ),
    );
    try {
      return await completer.future;
    } finally {
      timer.cancel();
    }
  }

  Future<void>? startBestEffortCancellation(FutureOr<void> Function()? cancel) {
    if (cancel == null) {
      return null;
    }
    final cancellationFuture = Future<void>.sync(cancel).then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {
        // A hostile plugin can also hang or reject stop/release calls.
      },
    );
    unawaited(cancellationFuture);
    return cancellationFuture;
  }

  Future<void> waitForCancellationBarrier(
    Future<void>? cancellationFuture, {
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    required AudioPlayerDeadlineBudget strategyBudget,
  }) async {
    if (cancellationFuture == null) {
      return;
    }
    try {
      await runFuture<void>(
        operation: () => cancellationFuture,
        idleTimeout: deadlinePolicy.cancellationWaitTimeout,
        budget: strategyBudget,
        operationLabel: 'audio source cancellation',
      );
    } on TimeoutException {
      // The total strategy budget decides whether a fallback may still start.
    }
  }
}
