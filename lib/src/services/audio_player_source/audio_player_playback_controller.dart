import 'dart:async';

import 'package:audioplayers/audioplayers.dart';

import '../app_log_service.dart';
import 'audio_player_diagnostics.dart';
import 'audio_player_source_logging.dart';

final class AudioPlayerPlaybackController {
  const AudioPlayerPlaybackController(this._log, this._diagnostics);

  final AppLogService _log;
  final AudioPlayerDiagnosticsRegistry _diagnostics;

  Future<void> play(
    AudioPlayer player, {
    required Future<void> Function() setSource,
    required double volume,
    required double playbackRate,
    required String tag,
    AudioContext? context,
    PlayerMode? mode,
  }) async {
    _diagnostics.ensure(player, tag);
    if (mode != null) {
      await player.setPlayerMode(mode);
    }
    if (context != null) {
      await player.setAudioContext(context);
    }
    await player.setVolume(volume.clamp(0.0, 1.0));
    await setSource();
    await player.setPlaybackRate(playbackRate.clamp(0.5, 2.0).toDouble());
    await player.resume();
  }

  Future<Duration?> waitForDuration(
    AudioPlayer player, {
    required String tag,
    required Map<String, Object?> data,
    required Duration timeout,
    required Duration pollInterval,
  }) async {
    _diagnostics.ensure(player, tag);
    final baseData = <String, Object?>{
      'playerId': player.playerId,
      'timeoutMs': timeout.inMilliseconds,
      'pollIntervalMs': pollInterval.inMilliseconds,
      ...data,
    };
    final immediate = await player.getDuration();
    if (_hasPositiveDuration(immediate)) {
      return immediate;
    }
    final completer = Completer<Duration?>();
    final subscription = player.onDurationChanged.listen(
      (duration) {
        if (_hasPositiveDuration(duration) && !completer.isCompleted) {
          completer.complete(duration);
        }
      },
      onError: (Object error, StackTrace stackTrace) {
        if (!completer.isCompleted) {
          _log.w(
            tag,
            'waitForDuration stream error',
            data: <String, Object?>{
              ...sanitizeAudioPlayerLogData(baseData),
              'error': audioPlayerErrorForLog(error),
            },
          );
        }
      },
    );
    try {
      await _pollDuration(
        player,
        completer: completer,
        timeout: timeout,
        pollInterval: pollInterval,
      );
      if (!completer.isCompleted) {
        _log.w(
          tag,
          'waitForDuration timed out',
          data: sanitizeAudioPlayerLogData(baseData),
        );
        completer.complete(null);
      }
      return await completer.future;
    } finally {
      await subscription.cancel();
    }
  }

  Future<void> _pollDuration(
    AudioPlayer player, {
    required Completer<Duration?> completer,
    required Duration timeout,
    required Duration pollInterval,
  }) async {
    final deadline = DateTime.now().add(timeout);
    while (!completer.isCompleted && DateTime.now().isBefore(deadline)) {
      final polled = await player.getDuration();
      if (_hasPositiveDuration(polled)) {
        completer.complete(polled);
        return;
      }
      await Future.any<void>(<Future<void>>[
        completer.future.then((_) {}),
        Future<void>.delayed(pollInterval),
      ]);
    }
  }

  bool _hasPositiveDuration(Duration? duration) =>
      duration != null && duration.inMilliseconds > 0;
}
