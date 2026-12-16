import 'dart:async';

import '../app_log_service.dart';
import 'audio_player_source_deadline_policy.dart';
import 'audio_player_source_deadline_runner.dart';
import 'audio_player_source_logging.dart';

final class AudioPlayerSourceAttempt {
  const AudioPlayerSourceAttempt({
    required this.label,
    required this.run,
    this.cancel,
  });

  final String label;
  final Future<void> Function() run;
  final FutureOr<void> Function()? cancel;
}

final class AudioPlayerSourceStrategyRunner {
  const AudioPlayerSourceStrategyRunner(this._log, this._deadlineRunner);

  final AppLogService _log;
  final AudioPlayerSourceDeadlineRunner _deadlineRunner;

  Future<void> attempt({
    required String tag,
    required Map<String, Object?> data,
    required List<AudioPlayerSourceAttempt> strategies,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    bool logFailures = true,
  }) async {
    validateAudioPlayerSourceDeadlinePolicy(deadlinePolicy);
    final budget = AudioPlayerDeadlineBudget(
      deadlinePolicy.strategyTotalTimeout,
    );
    Object? lastError;
    StackTrace? lastStackTrace;
    for (var index = 0; index < strategies.length; index += 1) {
      final strategy = strategies[index];
      try {
        await _deadlineRunner.runFuture<void>(
          operation: strategy.run,
          idleTimeout: deadlinePolicy.strategyIdleTimeout,
          budget: budget,
          operationLabel: 'strategy ${strategy.label}',
          cancel: strategy.cancel,
          cancelLateCompletion: true,
        );
        return;
      } catch (error, stackTrace) {
        lastError = error;
        lastStackTrace = stackTrace;
        final cancellationFuture = _cancellationFor(error, strategy.cancel);
        await _deadlineRunner.waitForCancellationBarrier(
          cancellationFuture,
          deadlinePolicy: deadlinePolicy,
          strategyBudget: budget,
        );
        if (logFailures) {
          _logFailure(tag, data, strategy, index, error);
        }
      }
    }
    _throwAllFailed(
      tag: tag,
      data: data,
      logFailures: logFailures,
      lastError: lastError,
      lastStackTrace: lastStackTrace,
    );
  }

  Future<void>? _cancellationFor(
    Object error,
    FutureOr<void> Function()? cancel,
  ) {
    if (error is AudioPlayerSourceDeadlineException &&
        error.cancellationStarted) {
      return error.cancellationFuture;
    }
    return _deadlineRunner.startBestEffortCancellation(cancel);
  }

  void _logFailure(
    String tag,
    Map<String, Object?> data,
    AudioPlayerSourceAttempt strategy,
    int index,
    Object error,
  ) {
    _log.w(
      tag,
      'audio source strategy failed',
      data: <String, Object?>{
        ...sanitizeAudioPlayerLogData(data),
        'strategy': strategy.label,
        'attempt': index + 1,
        'error': audioPlayerErrorForLog(error),
      },
    );
  }

  Never _throwAllFailed({
    required String tag,
    required Map<String, Object?> data,
    required bool logFailures,
    required Object? lastError,
    required StackTrace? lastStackTrace,
  }) {
    if (logFailures) {
      _log.e(
        tag,
        'all audio source strategies failed',
        data: <String, Object?>{
          ...sanitizeAudioPlayerLogData(data),
          'error': lastError == null
              ? 'unknown'
              : audioPlayerErrorForLog(lastError),
        },
      );
    }
    if (lastError != null) {
      Error.throwWithStackTrace(lastError, lastStackTrace!);
    }
    throw StateError('No audio source strategy was available.');
  }
}
