import 'package:audioplayers/audioplayers.dart';

import '../app_log_service.dart';
import 'audio_player_source_logging.dart';

final class AudioPlayerDiagnosticsRegistry {
  AudioPlayerDiagnosticsRegistry(this._log);

  final AppLogService _log;
  final Expando<AudioPlayerDiagnostics> _diagnostics =
      Expando<AudioPlayerDiagnostics>('audio_player_diagnostics');
  final Expando<String> _tags = Expando<String>('audio_player_diagnostic_tag');

  void ensure(AudioPlayer player, String tag) {
    _tags[player] = tag;
    if (_diagnostics[player] != null) {
      return;
    }
    _diagnostics[player] = AudioPlayerDiagnostics(
      player,
      _log,
      () => _tags[player] ?? tag,
    );
  }
}

final class AudioPlayerDiagnostics {
  AudioPlayerDiagnostics(this._player, this._log, this._tagProvider) {
    _attachEventStream();
    _attachStateStream();
    _attachPositionStream();
  }

  final AudioPlayer _player;
  final AppLogService _log;
  final String Function() _tagProvider;
  bool _loggedFirstPosition = false;

  void _attachEventStream() {
    _player.eventStream.listen(
      _logEvent,
      onError: (Object error, StackTrace stackTrace) {
        _log.e(
          _tagProvider(),
          'player event stream error',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'error': audioPlayerErrorForLog(error),
          },
        );
      },
    );
  }

  void _logEvent(AudioEvent event) {
    final tag = _tagProvider();
    switch (event.eventType) {
      case AudioEventType.prepared:
        _log.d(
          tag,
          'player prepared event',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'isPrepared': event.isPrepared,
          },
        );
      case AudioEventType.duration:
        _log.d(
          tag,
          'player duration event',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'durationMs': event.duration?.inMilliseconds,
          },
        );
      case AudioEventType.seekComplete:
        _log.d(
          tag,
          'player seek complete event',
          data: <String, Object?>{'playerId': _player.playerId},
        );
      case AudioEventType.complete:
        _log.d(
          tag,
          'player complete event',
          data: <String, Object?>{'playerId': _player.playerId},
        );
      case AudioEventType.log:
        _log.d(
          tag,
          'player platform log',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'messagePresent': event.logMessage?.isNotEmpty == true,
          },
        );
    }
  }

  void _attachStateStream() {
    _player.onPlayerStateChanged.listen(
      (state) {
        _log.d(
          _tagProvider(),
          'player state changed',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'state': state.name,
          },
        );
      },
      onError: (Object error, StackTrace stackTrace) {
        _log.e(
          _tagProvider(),
          'player state stream error',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'error': audioPlayerErrorForLog(error),
          },
        );
      },
    );
  }

  void _attachPositionStream() {
    _player.onPositionChanged.listen(
      (position) {
        if (_loggedFirstPosition || position.inMilliseconds <= 0) {
          return;
        }
        _loggedFirstPosition = true;
        _log.d(
          _tagProvider(),
          'player position advanced',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'positionMs': position.inMilliseconds,
          },
        );
      },
      onError: (Object error, StackTrace stackTrace) {
        _log.e(
          _tagProvider(),
          'player position stream error',
          data: <String, Object?>{
            'playerId': _player.playerId,
            'error': audioPlayerErrorForLog(error),
          },
        );
      },
    );
  }
}
