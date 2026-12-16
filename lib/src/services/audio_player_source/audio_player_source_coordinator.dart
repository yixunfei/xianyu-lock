import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:audioplayers/audioplayers.dart';

import '../app_log_service.dart';
import 'audio_player_diagnostics.dart';
import 'audio_player_local_file_reader.dart';
import 'audio_player_local_source_setter.dart';
import 'audio_player_playback_controller.dart';
import 'audio_player_source_deadline_policy.dart';
import 'audio_player_source_deadline_runner.dart';
import 'audio_player_source_logging.dart';
import 'audio_player_source_strategy_runner.dart';
import 'audio_player_temp_source_controller.dart';

final class AudioPlayerSourceCoordinator {
  AudioPlayerSourceCoordinator({
    required AudioPlayerSourceDeadlinePolicy Function() deadlinePolicy,
  }) : _deadlinePolicy = deadlinePolicy {
    final log = AppLogService.instance;
    const deadlineRunner = AudioPlayerSourceDeadlineRunner();
    final diagnostics = AudioPlayerDiagnosticsRegistry(log);
    final fileReader = AudioPlayerLocalFileReader(
      deadlineRunner,
      maximumAllowedBytes: audioPlayerMaximumInMemoryAudioBytes,
    );
    final strategyRunner = AudioPlayerSourceStrategyRunner(log, deadlineRunner);
    _deadlineRunner = deadlineRunner;
    _diagnostics = diagnostics;
    _fileReader = fileReader;
    _strategyRunner = strategyRunner;
    _localSourceSetter = AudioPlayerLocalSourceSetter(
      log,
      fileReader,
      deadlineRunner,
      strategyRunner,
      deadlinePolicy,
    );
    _tempSourceController = AudioPlayerTempSourceController(log);
    _playbackController = AudioPlayerPlaybackController(log, diagnostics);
  }

  final AudioPlayerSourceDeadlinePolicy Function() _deadlinePolicy;
  late final AudioPlayerSourceDeadlineRunner _deadlineRunner;
  late final AudioPlayerDiagnosticsRegistry _diagnostics;
  late final AudioPlayerLocalFileReader _fileReader;
  late final AudioPlayerSourceStrategyRunner _strategyRunner;
  late final AudioPlayerLocalSourceSetter _localSourceSetter;
  late final AudioPlayerTempSourceController _tempSourceController;
  late final AudioPlayerPlaybackController _playbackController;

  Future<void> setSource(
    AudioPlayer player,
    Source source, {
    required String tag,
    required Map<String, Object?> data,
  }) async {
    _diagnostics.ensure(player, tag);
    var retainedTempSource = false;
    switch (source) {
      case DeviceFileSource():
        await _setDeviceFile(player, source, tag: tag, data: data);
      case AssetSource():
        await _setAsset(player, source, tag: tag, data: data);
      case UrlSource():
        await _setUrl(player, source, tag: tag, data: data);
      case BytesSource():
        retainedTempSource = await _setBytes(
          player,
          source,
          tag: tag,
          data: data,
        );
      default:
        await player.setSource(source);
    }
    if (!retainedTempSource) {
      await releaseTempSource(player);
    }
  }

  Future<void> _setDeviceFile(
    AudioPlayer player,
    DeviceFileSource source, {
    required String tag,
    required Map<String, Object?> data,
  }) {
    return _localSourceSetter.setLocalFile(
      player,
      source.path,
      mimeType: source.mimeType,
      tag: tag,
      data: data,
    );
  }

  Future<void> _setAsset(
    AudioPlayer player,
    AssetSource source, {
    required String tag,
    required Map<String, Object?> data,
  }) async {
    final cachePath = await player.audioCache.loadPath(source.path);
    await _localSourceSetter.setLocalFile(
      player,
      cachePath,
      mimeType: source.mimeType,
      tag: tag,
      data: <String, Object?>{...data, 'assetPath': source.path},
    );
  }

  Future<void> _setUrl(
    AudioPlayer player,
    UrlSource source, {
    required String tag,
    required Map<String, Object?> data,
  }) {
    return _strategyRunner.attempt(
      tag: tag,
      data: <String, Object?>{
        ...data,
        'url': redactAudioPlayerSourceForLog(source.url),
        'mimeType': source.mimeType,
      },
      strategies: <AudioPlayerSourceAttempt>[
        AudioPlayerSourceAttempt(
          label: 'url_source',
          run: () => player.setSourceUrl(source.url, mimeType: source.mimeType),
          cancel: () => _localSourceSetter.cancelPlatformSourceSet(player),
        ),
      ],
      deadlinePolicy: _deadlinePolicy(),
    );
  }

  Future<bool> _setBytes(
    AudioPlayer player,
    BytesSource source, {
    required String tag,
    required Map<String, Object?> data,
  }) async {
    final payload = <String, Object?>{
      ...data,
      'bytes': source.bytes.length,
      'mimeType': source.mimeType,
    };
    final preferTemp = _localSourceSetter.shouldPreferTempFileForBytesSource;
    var retainedTempSource = false;
    final tempAttempt = AudioPlayerSourceAttempt(
      label: 'desktop_temp_file',
      run: () async {
        await _setBytesViaTempFile(
          player,
          source.bytes,
          mimeType: source.mimeType,
          tag: tag,
          data: payload,
        );
        retainedTempSource = true;
      },
      cancel: () => _localSourceSetter.cancelPlatformSourceSet(player),
    );
    await _strategyRunner.attempt(
      tag: tag,
      data: payload,
      strategies: <AudioPlayerSourceAttempt>[
        if (preferTemp) tempAttempt,
        AudioPlayerSourceAttempt(
          label: 'bytes_source',
          run: () =>
              player.setSourceBytes(source.bytes, mimeType: source.mimeType),
          cancel: () => _localSourceSetter.cancelPlatformSourceSet(player),
        ),
        if (!preferTemp) tempAttempt,
      ],
      deadlinePolicy: _deadlinePolicy(),
    );
    return retainedTempSource;
  }

  Future<void> _setBytesViaTempFile(
    AudioPlayer player,
    Uint8List bytes, {
    required String? mimeType,
    required String tag,
    required Map<String, Object?> data,
  }) async {
    if (!_localSourceSetter.canUseDesktopTempFile) {
      throw UnsupportedError(
        'Temporary file byte playback fallback is only supported on desktop.',
      );
    }
    await _tempSourceController.retainBytes(
      player: player,
      bytes: bytes,
      mimeType: mimeType,
      hintPath: extractAudioPlayerSourcePathHint(data),
      setSource: (path) => _localSourceSetter.setLocalFile(
        player,
        path,
        mimeType: mimeType,
        tag: tag,
        data: <String, Object?>{...data, 'temporarySessionSource': true},
      ),
    );
  }

  Future<void> prepareTempStorage() {
    return _tempSourceController.prepare(
      supported: _localSourceSetter.canUseDesktopTempFile,
    );
  }

  Future<void> releaseTempSource(AudioPlayer player) {
    return _tempSourceController.release(player);
  }

  Future<void> play(
    AudioPlayer player,
    Source source, {
    required double volume,
    required double playbackRate,
    required String tag,
    required Map<String, Object?> data,
    AudioContext? context,
    PlayerMode? mode,
  }) {
    return _playbackController.play(
      player,
      setSource: () => setSource(player, source, tag: tag, data: data),
      volume: volume,
      playbackRate: playbackRate,
      tag: tag,
      context: context,
      mode: mode,
    );
  }

  Future<Duration?> waitForDuration(
    AudioPlayer player, {
    required String tag,
    required Map<String, Object?> data,
    required Duration timeout,
    required Duration pollInterval,
  }) {
    return _playbackController.waitForDuration(
      player,
      tag: tag,
      data: data,
      timeout: timeout,
      pollInterval: pollInterval,
    );
  }

  Future<void> debugRunProviderStages({
    required Future<void> creationFuture,
    required Future<void> Function() providerOperation,
    required FutureOr<void> Function() cancel,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
  }) {
    return _deadlineRunner.runProviderStages(
      creationFuture: creationFuture,
      providerOperation: providerOperation,
      cancel: cancel,
      deadlinePolicy: deadlinePolicy,
      operationLabel: 'test provider',
    );
  }

  Future<void> debugRunStrategies({
    required List<Future<void> Function()> operations,
    required List<FutureOr<void> Function()> cancellations,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
  }) {
    return _strategyRunner.attempt(
      tag: 'audio_player_source_test',
      data: const <String, Object?>{},
      deadlinePolicy: deadlinePolicy,
      logFailures: false,
      strategies: List<AudioPlayerSourceAttempt>.generate(
        operations.length,
        (index) => AudioPlayerSourceAttempt(
          label: 'test_strategy_$index',
          run: operations[index],
          cancel: cancellations[index],
        ),
        growable: false,
      ),
    );
  }

  Future<Uint8List> debugReadLocalFile(
    File file, {
    required int maximumBytes,
    required AudioPlayerSourceDeadlinePolicy deadlinePolicy,
    FutureOr<void> Function(File file)? afterInitialMetadata,
    AudioPlayerLocalStreamFactory? streamFactory,
    void Function(Uint8List chunk)? onOwnedChunkWiped,
    Future<void>? cancelWhen,
  }) {
    final cancellation = AudioPlayerOperationCancellation();
    if (cancelWhen != null) {
      unawaited(
        cancelWhen.then<void>(
          (_) => cancellation.cancel(),
          onError: (Object error, StackTrace stackTrace) {
            cancellation.cancel();
          },
        ),
      );
    }
    return _fileReader.read(
      file.absolute,
      maximumBytes: maximumBytes,
      deadlinePolicy: deadlinePolicy,
      afterInitialMetadata: afterInitialMetadata,
      streamFactory: streamFactory,
      onOwnedChunkWiped: onOwnedChunkWiped,
      cancellation: cancellation,
    );
  }
}
