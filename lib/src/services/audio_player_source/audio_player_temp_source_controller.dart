import 'dart:io';
import 'dart:typed_data';

import 'package:audioplayers/audioplayers.dart';

import '../app_log_service.dart';
import '../audio_player_temp_store.dart';
import 'audio_player_source_logging.dart';

final class AudioPlayerTempSourceController {
  AudioPlayerTempSourceController(this._log, {AudioPlayerTempStore? store})
    : _store = store ?? AudioPlayerTempStore();

  final AppLogService _log;
  final AudioPlayerTempStore _store;
  final Map<String, AudioPlayerTempLease> _leasesByPlayerId =
      <String, AudioPlayerTempLease>{};

  Future<void> prepare({required bool supported}) async {
    if (!supported) {
      return;
    }
    try {
      await _store.prepare();
    } catch (error) {
      _log.w(
        'audio_player_source',
        'temporary audio preview cleanup failed',
        data: <String, Object?>{'error': audioPlayerErrorForLog(error)},
      );
    }
  }

  Future<void> release(AudioPlayer player) async {
    final lease = _leasesByPlayerId.remove(player.playerId);
    await lease?.release();
    await _store.retryPendingDeletes();
  }

  Future<void> retainBytes({
    required AudioPlayer player,
    required Uint8List bytes,
    required String? mimeType,
    required String? hintPath,
    required Future<void> Function(String path) setSource,
  }) async {
    final lease = await _acquire(bytes, mimeType: mimeType, hintPath: hintPath);
    try {
      await setSource(lease.path);
      final previous = _leasesByPlayerId[player.playerId];
      _leasesByPlayerId[player.playerId] = lease;
      await previous?.release();
    } catch (error, stackTrace) {
      await lease.release();
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<AudioPlayerTempLease> _acquire(
    Uint8List bytes, {
    required String? mimeType,
    required String? hintPath,
  }) async {
    try {
      return await _store.acquire(
        bytes,
        mimeType: mimeType,
        hintPath: hintPath,
      );
    } catch (error) {
      if (error is FileSystemException ||
          error is StateError ||
          error is UnsupportedError) {
        throw const FileSystemException(
          'Temporary audio preview storage is unavailable.',
        );
      }
      rethrow;
    }
  }
}
