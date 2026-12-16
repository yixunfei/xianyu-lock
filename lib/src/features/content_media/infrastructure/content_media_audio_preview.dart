import 'dart:async';

import 'package:audioplayers/audioplayers.dart';

import '../../../services/audio_player_source_helper.dart';

final class ContentMediaAudioPreviewHandle {
  ContentMediaAudioPreviewHandle() : player = AudioPlayer();

  static const Duration cleanupStageTimeout = Duration(seconds: 3);

  final AudioPlayer player;
  int generation = 0;
  bool completionObserved = false;
  bool adopted = false;
  bool retired = false;
  StreamSubscription<void>? completionSubscription;
  Future<void>? _cleanupFuture;

  Future<void> cleanup() {
    retired = true;
    return _cleanupFuture ??= _cleanupInternal();
  }

  Future<void> cleanupAgainAfterLateStart() {
    retired = true;
    return _cleanupInternal();
  }

  Future<void> _cleanupInternal() async {
    final subscription = completionSubscription;
    completionSubscription = null;
    await _settleCleanupStage(() async {
      await subscription?.cancel();
    });
    await _settleCleanupStage(player.stop);
    await _settleCleanupStage(
      () => AudioPlayerSourceHelper.releaseTempSource(player),
    );
    await _settleCleanupStage(player.dispose);
  }

  Future<void> _settleCleanupStage(Future<void> Function() action) async {
    try {
      await action().timeout(cleanupStageTimeout);
    } on Object {
      // Ownership is invalidated before cleanup and player ids are not reused.
    }
  }
}
