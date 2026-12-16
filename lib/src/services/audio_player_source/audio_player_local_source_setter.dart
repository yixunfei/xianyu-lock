import 'dart:async';
import 'dart:io';

import '../../core/security/sensitive_bytes.dart';

import 'package:audioplayers/audioplayers.dart';
import 'package:audioplayers_platform_interface/audioplayers_platform_interface.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';

import '../app_log_service.dart';
import 'audio_player_local_file_reader.dart';
import 'audio_player_source_deadline_policy.dart';
import 'audio_player_source_deadline_runner.dart';
import 'audio_player_source_logging.dart';
import 'audio_player_source_strategy_runner.dart';

final class AudioPlayerLocalSourceSetter {
  const AudioPlayerLocalSourceSetter(
    this._log,
    this._fileReader,
    this._deadlineRunner,
    this._strategyRunner,
    this._deadlinePolicy,
  );

  final AppLogService _log;
  final AudioPlayerLocalFileReader _fileReader;
  final AudioPlayerSourceDeadlineRunner _deadlineRunner;
  final AudioPlayerSourceStrategyRunner _strategyRunner;
  final AudioPlayerSourceDeadlinePolicy Function() _deadlinePolicy;

  AudioplayersPlatformInterface get _platform =>
      AudioplayersPlatformInterface.instance;

  bool get usesWindowsNonBlockingSourceSet =>
      !kIsWeb && defaultTargetPlatform == TargetPlatform.windows;

  bool get canUseDesktopTempFile =>
      !kIsWeb &&
      (defaultTargetPlatform == TargetPlatform.windows ||
          defaultTargetPlatform == TargetPlatform.linux ||
          defaultTargetPlatform == TargetPlatform.macOS);

  bool get shouldPreferTempFileForBytesSource =>
      canUseDesktopTempFile && defaultTargetPlatform == TargetPlatform.windows;

  Future<void> setLocalFile(
    AudioPlayer player,
    String path, {
    required String? mimeType,
    required String tag,
    required Map<String, Object?> data,
  }) async {
    final file = File(path).absolute;
    final fileLength = await _fileReader.inspectLength(
      file,
      deadlinePolicy: _deadlinePolicy(),
    );
    final payload = <String, Object?>{
      ...data,
      'path': redactAudioPlayerSourceForLog(file.path),
      'mimeType': mimeType,
      'exists': true,
      'bytes': fileLength,
    };
    final hasNonAsciiPath = file.path.codeUnits.any((code) => code > 127);
    final strategies = <AudioPlayerSourceAttempt>[
      if (!hasNonAsciiPath)
        ..._nativeFileAttempts(player, file, mimeType: mimeType)
      else
        _localFileBytesAttempt(
          label: 'desktop_bytes_non_ascii',
          player: player,
          file: file,
          mimeType: mimeType,
        ),
      if (!hasNonAsciiPath)
        _localFileBytesAttempt(
          label: 'desktop_bytes',
          player: player,
          file: file,
          mimeType: mimeType,
        ),
    ];
    await _strategyRunner.attempt(
      tag: tag,
      data: payload,
      strategies: strategies,
      deadlinePolicy: _deadlinePolicy(),
    );
    if (usesWindowsNonBlockingSourceSet) {
      await _waitForPlayerPrepared(player, tag: tag, data: payload);
    }
  }

  List<AudioPlayerSourceAttempt> _nativeFileAttempts(
    AudioPlayer player,
    File file, {
    required String? mimeType,
  }) {
    return <AudioPlayerSourceAttempt>[
      AudioPlayerSourceAttempt(
        label: 'file_uri',
        run: () => usesWindowsNonBlockingSourceSet
            ? _setSourceUrlNonBlocking(
                player,
                file.uri.toString(),
                mimeType: mimeType,
                isLocal: true,
              )
            : player.setSourceUrl(file.uri.toString(), mimeType: mimeType),
        cancel: () => cancelPlatformSourceSet(player),
      ),
      AudioPlayerSourceAttempt(
        label: 'device_file',
        run: () => usesWindowsNonBlockingSourceSet
            ? _setSourceUrlNonBlocking(
                player,
                file.path,
                mimeType: mimeType,
                isLocal: true,
              )
            : player.setSourceDeviceFile(file.path, mimeType: mimeType),
        cancel: () => cancelPlatformSourceSet(player),
      ),
    ];
  }

  AudioPlayerSourceAttempt _localFileBytesAttempt({
    required String label,
    required AudioPlayer player,
    required File file,
    required String? mimeType,
  }) {
    final cancellation = AudioPlayerOperationCancellation();
    return AudioPlayerSourceAttempt(
      label: label,
      run: () => _setLocalFileBytesBounded(
        player,
        file,
        mimeType: mimeType,
        cancellation: cancellation,
      ),
      cancel: () async {
        cancellation.cancel();
        await cancelPlatformSourceSet(player);
      },
    );
  }

  Future<void> _setSourceUrlNonBlocking(
    AudioPlayer player,
    String url, {
    required bool isLocal,
    String? mimeType,
  }) async {
    try {
      // ignore: invalid_use_of_visible_for_testing_member
      final creationFuture = player.creatingCompleter.future;
      await _deadlineRunner.runProviderStages(
        creationFuture: creationFuture,
        providerOperation: () => _platform.setSourceUrl(
          player.playerId,
          url,
          isLocal: isLocal,
          mimeType: mimeType,
        ),
        cancel: () => cancelPlatformSourceSet(player),
        deadlinePolicy: _deadlinePolicy(),
        operationLabel: 'setSourceUrl',
      );
    } on PlatformException catch (error) {
      _log.w(
        'audio_player_source',
        'setSourceUrl platform exception',
        data: <String, Object?>{'code': error.code},
      );
      rethrow;
    }
  }

  Future<void> _setSourceBytesNonBlocking(
    AudioPlayer player,
    Uint8List bytes, {
    String? mimeType,
  }) async {
    try {
      // ignore: invalid_use_of_visible_for_testing_member
      final creationFuture = player.creatingCompleter.future;
      await _deadlineRunner.runProviderStages(
        creationFuture: creationFuture,
        providerOperation: () => _platform.setSourceBytes(
          player.playerId,
          bytes,
          mimeType: mimeType,
        ),
        cancel: () => cancelPlatformSourceSet(player),
        deadlinePolicy: _deadlinePolicy(),
        operationLabel: 'setSourceBytes',
      );
    } on PlatformException catch (error) {
      _log.w(
        'audio_player_source',
        'setSourceBytes platform exception',
        data: <String, Object?>{'code': error.code},
      );
      rethrow;
    }
  }

  Future<void> _setLocalFileBytesBounded(
    AudioPlayer player,
    File file, {
    required String? mimeType,
    required AudioPlayerOperationCancellation cancellation,
  }) async {
    final policy = _deadlinePolicy();
    cancellation.throwIfCancelled();
    final bytes = await _fileReader.read(
      file,
      maximumBytes: audioPlayerMaximumInMemoryAudioBytes,
      deadlinePolicy: policy,
      cancellation: cancellation,
    );
    try {
      cancellation.throwIfCancelled();
      if (usesWindowsNonBlockingSourceSet) {
        await _setSourceBytesNonBlocking(player, bytes, mimeType: mimeType);
      } else {
        await _deadlineRunner.runFuture<void>(
          operation: () => player.setSourceBytes(bytes, mimeType: mimeType),
          idleTimeout: policy.providerIdleTimeout,
          budget: AudioPlayerDeadlineBudget(policy.providerTotalTimeout),
          operationLabel: 'setSourceBytes player call',
          cancel: () => cancelPlatformSourceSet(player),
          cancelLateCompletion: true,
        );
      }
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  Future<void> cancelPlatformSourceSet(AudioPlayer player) async {
    final platform = _platform;
    await Future.wait<void>(<Future<void>>[
      _swallow(Future<void>.sync(() => platform.stop(player.playerId))),
      _swallow(Future<void>.sync(() => platform.release(player.playerId))),
    ]);
  }

  Future<void> _swallow(Future<void> future) {
    return future.then<void>(
      (_) {},
      onError: (Object error, StackTrace stackTrace) {},
    );
  }

  Future<void> _waitForPlayerPrepared(
    AudioPlayer player, {
    required String tag,
    required Map<String, Object?> data,
    Duration timeout = const Duration(seconds: 12),
  }) async {
    final payload = <String, Object?>{
      'playerId': player.playerId,
      'timeoutMs': timeout.inMilliseconds,
      ...data,
    };
    final immediateDuration = await player.getDuration();
    if (_hasPositiveDuration(immediateDuration)) {
      return;
    }
    try {
      await Future.any<Object?>(<Future<Object?>>[
        player.eventStream
            .where(
              (event) =>
                  event.eventType == AudioEventType.prepared &&
                  event.isPrepared == true,
            )
            .first
            .then<Object?>((_) => 'prepared'),
        player.onDurationChanged
            .firstWhere(_hasPositiveDuration)
            .then<Object?>((duration) => duration),
      ]).timeout(timeout);
    } on TimeoutException {
      _log.w(
        tag,
        'prepared wait timed out',
        data: sanitizeAudioPlayerLogData(payload),
      );
    }
  }

  bool _hasPositiveDuration(Duration? duration) =>
      duration != null && duration.inMilliseconds > 0;
}
