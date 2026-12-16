import 'dart:async';
import 'dart:io';

import 'package:audioplayers/audioplayers.dart';
import 'package:path_provider/path_provider.dart';

import '../../core/security/sensitive_bytes.dart';
import '../secure_keyboard_signal/secure_keyboard_audio_cue.dart';
import 'secure_keyboard_audio_playback.dart';
import 'secure_keyboard_ephemeral_audio_file.dart';
import 'secure_keyboard_policy.dart';
import 'secure_keyboard_private_audio_route.dart';
import 'secure_keyboard_signal_models.dart';

typedef SecureKeyboardAudioCacheDirectoryProvider =
    Future<Directory> Function();

final class SecureKeyboardPrivateAudioPlayer {
  SecureKeyboardPrivateAudioPlayer(
    this._routeVerifier, {
    Duration routePollInterval = const Duration(milliseconds: 50),
    Duration operationTimeout = const Duration(seconds: 3),
    Duration cleanupTimeout = const Duration(seconds: 1),
    SecureKeyboardAudioPlaybackFactory? playbackFactory,
    SecureKeyboardAudioCacheDirectoryProvider? cacheDirectoryProvider,
  }) : _routePollInterval = routePollInterval,
       _operationTimeout = operationTimeout,
       _cleanupTimeout = cleanupTimeout,
       _playbackFactory = playbackFactory ?? createSecureKeyboardAudioPlayback,
       _cacheDirectoryProvider =
           cacheDirectoryProvider ?? getApplicationCacheDirectory {
    if (routePollInterval <= Duration.zero) {
      throw ArgumentError.value(routePollInterval, 'routePollInterval');
    }
    if (operationTimeout <= Duration.zero) {
      throw ArgumentError.value(operationTimeout, 'operationTimeout');
    }
    if (cleanupTimeout <= Duration.zero) {
      throw ArgumentError.value(cleanupTimeout, 'cleanupTimeout');
    }
  }

  final SecureKeyboardPrivateAudioRouteVerifier _routeVerifier;
  final Duration _routePollInterval;
  final Duration _operationTimeout;
  final Duration _cleanupTimeout;
  final SecureKeyboardAudioPlaybackFactory _playbackFactory;
  final SecureKeyboardAudioCacheDirectoryProvider _cacheDirectoryProvider;

  SecureKeyboardAudioPlayback? _player;
  StreamSubscription<void>? _completionSubscription;
  Completer<void>? _completion;
  Timer? _minimumTimer;
  Future<void>? _routeMonitor;
  Future<void>? _resetFuture;
  Future<void>? _disposeFuture;
  bool _playbackCompleted = false;
  bool _minimumElapsed = false;
  bool _playing = false;
  bool _disposed = false;

  Future<void> play(
    SecureKeyboardAudioCue cue,
    SecureKeyboardSideChannelConfig config,
  ) async {
    if (_disposed || _playing) {
      wipeSensitiveBytes(cue.bytes);
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackRejected,
      );
    }
    _playing = true;
    SecureKeyboardEphemeralAudioFile? ephemeralFile;
    var cleanupFailed = false;
    var operationFailed = false;
    try {
      final player = _player ??= _playbackFactory();
      await _bounded(player.stop());
      await _bounded(player.setReleaseMode(ReleaseMode.stop));
      final expectedFingerprint = await _routeVerifier.requireRoute(config);
      final source = await _bounded(
        _createSource(cue, (file) => ephemeralFile = file),
      );
      await _primeRoute(player, source, config, expectedFingerprint);
      final completion = _prepareCompletion(player);
      await _awaitPlayerOperation(player.play(source, volume: 0), completion);
      await _routeVerifier.requireRoute(
        config,
        expectedFingerprint: expectedFingerprint,
        requirePlaybackSession: true,
      );
      await _ensurePending(completion);
      await _awaitPlayerOperation(player.seek(Duration.zero), completion);
      await _routeVerifier.requireRoute(
        config,
        expectedFingerprint: expectedFingerprint,
        requirePlaybackSession: true,
      );
      await _ensurePending(completion);
      _routeMonitor = _monitorRoute(
        player,
        completion,
        config,
        expectedFingerprint,
      );
      await _awaitPlayerOperation(player.setVolume(0.72), completion);
      _minimumTimer = Timer(cue.duration, () {
        _minimumElapsed = true;
        _completeIfReady(completion);
      });
      await completion.future.timeout(
        cue.duration + const Duration(seconds: 2),
      );
      if (_disposed) {
        throw const SecureKeyboardSignalException(
          SecureKeyboardSignalFailure.playbackRejected,
        );
      }
    } on SecureKeyboardSignalException {
      operationFailed = true;
      rethrow;
    } on TimeoutException {
      operationFailed = true;
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackTimedOut,
      );
    } on Object {
      operationFailed = true;
      throw const SecureKeyboardSignalException(
        SecureKeyboardSignalFailure.playbackRejected,
      );
    } finally {
      try {
        cleanupFailed = !await _cleanupPlayback(ephemeralFile);
      } finally {
        wipeSensitiveBytes(cue.bytes);
        _playing = false;
      }
      if (cleanupFailed && !operationFailed) {
        throw const SecureKeyboardSignalException(
          SecureKeyboardSignalFailure.playbackRejected,
        );
      }
    }
  }

  Future<bool> _cleanupPlayback(
    SecureKeyboardEphemeralAudioFile? ephemeralFile,
  ) async {
    var succeeded = true;
    try {
      await _resetPlayback();
    } on Object {
      succeeded = false;
    }
    try {
      final disposal = ephemeralFile?.dispose();
      if (disposal != null) {
        await _boundedCleanup(disposal);
      }
    } on Object {
      succeeded = false;
    }
    return succeeded;
  }

  Future<Source> _createSource(
    SecureKeyboardAudioCue cue,
    void Function(SecureKeyboardEphemeralAudioFile file) onFileCreated,
  ) async {
    if (!SecureKeyboardEphemeralAudioFile.requiredForCurrentPlatform) {
      return BytesSource(cue.bytes, mimeType: 'audio/wav');
    }
    final cacheDirectory = await _cacheDirectoryProvider();
    final file = await SecureKeyboardEphemeralAudioFile.create(
      cue.bytes,
      parentDirectory: cacheDirectory,
    );
    onFileCreated(file);
    return DeviceFileSource(file.path, mimeType: 'audio/wav');
  }

  Future<void> _primeRoute(
    SecureKeyboardAudioPlayback player,
    Source source,
    SecureKeyboardSideChannelConfig config,
    String? expectedFingerprint,
  ) async {
    await _bounded(player.play(source, volume: 0));
    try {
      await _routeVerifier.requireRoute(
        config,
        expectedFingerprint: expectedFingerprint,
        requirePlaybackSession: true,
      );
    } finally {
      await _boundedCleanup(player.stop());
    }
    await _routeVerifier.requireRoute(
      config,
      expectedFingerprint: expectedFingerprint,
    );
  }

  Completer<void> _prepareCompletion(SecureKeyboardAudioPlayback player) {
    final completion = Completer<void>();
    _completion = completion;
    _playbackCompleted = false;
    _minimumElapsed = false;
    _completionSubscription = player.onPlayerComplete.listen(
      (_) {
        _playbackCompleted = true;
        _completeIfReady(completion);
      },
      onError: (Object error, StackTrace stackTrace) {
        if (!completion.isCompleted) {
          completion.completeError(error, stackTrace);
        }
      },
      cancelOnError: true,
    );
    return completion;
  }

  Future<void> _monitorRoute(
    SecureKeyboardAudioPlayback player,
    Completer<void> completion,
    SecureKeyboardSideChannelConfig config,
    String? expectedFingerprint,
  ) async {
    while (_isCurrent(completion)) {
      try {
        await _routeVerifier.requireRoute(
          config,
          expectedFingerprint: expectedFingerprint,
          requirePlaybackSession: true,
        );
      } on Object catch (error, stackTrace) {
        try {
          await _muteAndStop(player);
        } on Object {
          // Route loss remains authoritative even if native teardown rejects.
        }
        if (_isCurrent(completion)) {
          completion.completeError(error, stackTrace);
        }
        return;
      }
      await Future<void>.delayed(_routePollInterval);
    }
  }

  bool _isCurrent(Completer<void> completion) =>
      !_disposed &&
      identical(_completion, completion) &&
      !completion.isCompleted;

  Future<void> _awaitPlayerOperation(
    Future<void> operation,
    Completer<void> completion,
  ) async {
    await Future.any<void>(<Future<void>>[operation, completion.future])
        .timeout(_operationTimeout);
    await _ensurePending(completion);
  }

  Future<void> _ensurePending(Completer<void> completion) async {
    if (_isCurrent(completion)) {
      return;
    }
    if (completion.isCompleted) {
      await completion.future;
    }
    throw const SecureKeyboardSignalException(
      SecureKeyboardSignalFailure.playbackRejected,
    );
  }

  void _completeIfReady(Completer<void> completion) {
    if (identical(_completion, completion) &&
        _playbackCompleted &&
        _minimumElapsed &&
        !completion.isCompleted) {
      completion.complete();
    }
  }

  Future<void> _resetPlayback() {
    final pending = _resetFuture;
    if (pending != null) {
      return pending;
    }
    late final Future<void> guarded;
    guarded = _performResetPlayback().whenComplete(() {
      if (identical(_resetFuture, guarded)) {
        _resetFuture = null;
      }
    });
    _resetFuture = guarded;
    return guarded;
  }

  Future<void> _performResetPlayback() async {
    final completion = _completion;
    _completion = null;
    _minimumTimer?.cancel();
    _minimumTimer = null;
    if (completion != null && !completion.isCompleted) {
      completion.complete();
    }
    final monitor = _routeMonitor;
    _routeMonitor = null;
    final subscription = _completionSubscription;
    _completionSubscription = null;
    final player = _player;

    Object? failure;
    StackTrace? failureStack;
    if (player != null) {
      try {
        await _muteAndStop(player);
      } on Object catch (error, stackTrace) {
        failure = error;
        failureStack = stackTrace;
        if (identical(_player, player)) {
          _player = null;
        }
        try {
          await _boundedCleanup(player.dispose());
        } on Object {
          // The original stop failure remains authoritative.
        }
      }
    }
    try {
      final cancellation = subscription?.cancel();
      if (cancellation != null) {
        await _boundedCleanup(cancellation);
      }
    } on Object catch (error, stackTrace) {
      failure ??= error;
      failureStack ??= stackTrace;
    }
    try {
      if (monitor != null) {
        await _boundedCleanup(monitor);
      }
    } on Object catch (error, stackTrace) {
      failure ??= error;
      failureStack ??= stackTrace;
    }
    if (player != null && identical(_player, player)) {
      _player = null;
      try {
        await _boundedCleanup(player.dispose());
      } on Object catch (error, stackTrace) {
        failure ??= error;
        failureStack ??= stackTrace;
      }
    }
    _playbackCompleted = false;
    _minimumElapsed = false;
    if (failure != null) {
      Error.throwWithStackTrace(failure, failureStack ?? StackTrace.current);
    }
  }

  Future<void> _muteAndStop(SecureKeyboardAudioPlayback player) async {
    try {
      await _boundedCleanup(player.setVolume(0));
    } on Object {
      // Stopping remains the authoritative playback boundary.
    }
    await _boundedCleanup(player.stop());
  }

  Future<T> _bounded<T>(Future<T> operation) =>
      operation.timeout(_operationTimeout);

  Future<T> _boundedCleanup<T>(Future<T> operation) =>
      operation.timeout(_cleanupTimeout);

  Future<void> dispose() => _disposeFuture ??= _dispose();

  Future<void> _dispose() async {
    _disposed = true;
    try {
      await _resetPlayback();
    } on Object {
      // Player disposal below remains the final native playback boundary.
    }
    final player = _player;
    _player = null;
    try {
      if (player != null) {
        await _boundedCleanup(player.dispose());
      }
    } on Object {
      // The owner is already invalidated and never reuses this player.
    }
  }
}
