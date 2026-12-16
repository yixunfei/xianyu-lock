import 'dart:async';
import 'dart:io';

import 'package:audioplayers/audioplayers.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_audio_playback.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_private_audio_player.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_private_audio_route.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_keyboard_signal/secure_keyboard_audio_cue.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('secure_keyboard_private_audio_player_test');
const _fingerprintA =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const _fingerprintB =
    'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() => messenger.setMockMethodCallHandler(_channel, null));

  _registerRouteChangeRaceTest(messenger);
  _registerDisposalRaceTest(messenger);
  _registerTransactionTimeoutTest(messenger);
}

void _registerRouteChangeRaceTest(TestDefaultBinaryMessenger messenger) {
  test('route change remains authoritative when native playback cleanup also fails', () async {
    var routeChanged = false;
    final playbackRequirements = <bool>[];
    messenger.setMockMethodCallHandler(_channel, (call) async {
      playbackRequirements.add(
        (call.arguments as Map<Object?, Object?>)['requirePlaybackSession']
            as bool,
      );
      return _windowsRoute(routeChanged ? _fingerprintB : _fingerprintA);
    });
    final backend = _RouteChangingAudioPlayback(
      onUnmute: () => routeChanged = true,
    );
    final player = SecureKeyboardPrivateAudioPlayer(
      SecureKeyboardPrivateAudioRouteVerifier(
        _channel,
        protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
      ),
      routePollInterval: const Duration(milliseconds: 1),
      playbackFactory: () => backend,
      cacheDirectoryProvider: () async => Directory.systemTemp,
    );
    addTearDown(player.dispose);
    final bytes = Uint8List.fromList(<int>[1, 2, 3, 4]);

    await expectLater(
      player.play(
        SecureKeyboardAudioCue(
          bytes: bytes,
          duration: const Duration(milliseconds: 10),
        ),
        const SecureKeyboardSideChannelConfig(
          signalMode: SecureKeyboardSignalMode.privateAudio,
          privateAudioAcknowledged: true,
          privateAudioRouteFingerprint: _fingerprintA,
        ),
      ),
      throwsA(
        isA<SecureKeyboardSignalException>().having(
          (error) => error.failure,
          'failure',
          SecureKeyboardSignalFailure.privateAudioRouteChanged,
        ),
      ),
    );

    expect(routeChanged, isTrue);
    expect(playbackRequirements.first, isFalse);
    expect(playbackRequirements, contains(true));
    expect(backend.disposed, isTrue);
    expect(bytes.every((value) => value == 0), isTrue);
  });
}

void _registerTransactionTimeoutTest(TestDefaultBinaryMessenger messenger) {
  test(
    'blocked native playback and cleanup operations remain bounded',
    () async {
      messenger.setMockMethodCallHandler(
        _channel,
        (_) async => _windowsRoute(_fingerprintA),
      );
      final backend = _NeverCompletingStopPlayback();
      final player = SecureKeyboardPrivateAudioPlayer(
        SecureKeyboardPrivateAudioRouteVerifier(
          _channel,
          protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
        ),
        operationTimeout: const Duration(milliseconds: 10),
        cleanupTimeout: const Duration(milliseconds: 10),
        playbackFactory: () => backend,
        cacheDirectoryProvider: () async => Directory.systemTemp,
      );
      addTearDown(player.dispose);
      final bytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
      final elapsed = Stopwatch()..start();

      await expectLater(
        player.play(
          SecureKeyboardAudioCue(
            bytes: bytes,
            duration: const Duration(milliseconds: 10),
          ),
          const SecureKeyboardSideChannelConfig(
            signalMode: SecureKeyboardSignalMode.privateAudio,
            privateAudioAcknowledged: true,
            privateAudioRouteFingerprint: _fingerprintA,
          ),
        ),
        throwsA(
          isA<SecureKeyboardSignalException>().having(
            (error) => error.failure,
            'failure',
            SecureKeyboardSignalFailure.playbackTimedOut,
          ),
        ),
      );

      expect(elapsed.elapsed, lessThan(const Duration(seconds: 1)));
      expect(backend.disposed, isTrue);
      expect(bytes.every((value) => value == 0), isTrue);
    },
  );
}

void _registerDisposalRaceTest(TestDefaultBinaryMessenger messenger) {
  test('dispose serializes teardown with active playback cleanup', () async {
    messenger.setMockMethodCallHandler(
      _channel,
      (_) async => _windowsRoute(_fingerprintA),
    );
    final backend = _DisposalRacingAudioPlayback();
    final player = SecureKeyboardPrivateAudioPlayer(
      SecureKeyboardPrivateAudioRouteVerifier(
        _channel,
        protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
      ),
      routePollInterval: const Duration(milliseconds: 1),
      playbackFactory: () => backend,
      cacheDirectoryProvider: () async => Directory.systemTemp,
    );
    final bytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
    final playback = player.play(
      SecureKeyboardAudioCue(
        bytes: bytes,
        duration: const Duration(milliseconds: 10),
      ),
      const SecureKeyboardSideChannelConfig(
        signalMode: SecureKeyboardSignalMode.privateAudio,
        privateAudioAcknowledged: true,
        privateAudioRouteFingerprint: _fingerprintA,
      ),
    );
    await backend.unmuteStarted.future;

    final disposal = player.dispose();
    await expectLater(
      playback,
      throwsA(
        isA<SecureKeyboardSignalException>().having(
          (error) => error.failure,
          'failure',
          SecureKeyboardSignalFailure.playbackRejected,
        ),
      ),
    );
    await disposal;

    expect(backend.concurrentStopDetected, isFalse);
    expect(backend.disposed, isTrue);
    expect(bytes.every((value) => value == 0), isTrue);
  });
}

Map<String, Object?> _windowsRoute(String fingerprint) => <String, Object?>{
  'protocolVersion': 1,
  'routeKind': 'recognizedPrivate',
  'endpointFingerprint': fingerprint,
};

final class _RouteChangingAudioPlayback implements SecureKeyboardAudioPlayback {
  _RouteChangingAudioPlayback({required this.onUnmute});

  final void Function() onUnmute;
  final StreamController<void> _completion = StreamController<void>.broadcast();
  final Completer<void> _blockedUnmute = Completer<void>();
  bool _unmuted = false;
  bool disposed = false;

  @override
  Stream<void> get onPlayerComplete => _completion.stream;

  @override
  Future<void> play(Source source, {required double volume}) async {}

  @override
  Future<void> seek(Duration position) async {}

  @override
  Future<void> setReleaseMode(ReleaseMode releaseMode) async {}

  @override
  Future<void> setVolume(double volume) {
    if (volume > 0) {
      _unmuted = true;
      onUnmute();
      return _blockedUnmute.future;
    }
    return Future<void>.value();
  }

  @override
  Future<void> stop() async {
    if (_unmuted) {
      throw StateError('simulated native stop failure');
    }
  }

  @override
  Future<void> dispose() async {
    disposed = true;
  }
}

final class _DisposalRacingAudioPlayback
    implements SecureKeyboardAudioPlayback {
  final StreamController<void> _completion = StreamController<void>.broadcast();
  final Completer<void> _blockedUnmute = Completer<void>();
  final Completer<void> unmuteStarted = Completer<void>();
  bool _unmuted = false;
  bool _stopInProgress = false;
  bool concurrentStopDetected = false;
  bool disposed = false;

  @override
  Stream<void> get onPlayerComplete => _completion.stream;

  @override
  Future<void> play(Source source, {required double volume}) async {}

  @override
  Future<void> seek(Duration position) async {}

  @override
  Future<void> setReleaseMode(ReleaseMode releaseMode) async {}

  @override
  Future<void> setVolume(double volume) {
    if (volume > 0) {
      _unmuted = true;
      if (!unmuteStarted.isCompleted) {
        unmuteStarted.complete();
      }
      return _blockedUnmute.future;
    }
    return Future<void>.value();
  }

  @override
  Future<void> stop() async {
    if (!_unmuted) {
      return;
    }
    if (_stopInProgress) {
      concurrentStopDetected = true;
    }
    _stopInProgress = true;
    await Future<void>.delayed(const Duration(milliseconds: 10));
    _stopInProgress = false;
  }

  @override
  Future<void> dispose() async {
    disposed = true;
  }
}

final class _NeverCompletingStopPlayback
    implements SecureKeyboardAudioPlayback {
  final StreamController<void> _completion = StreamController<void>.broadcast();
  final Completer<void> _stop = Completer<void>();
  bool disposed = false;

  @override
  Stream<void> get onPlayerComplete => _completion.stream;

  @override
  Future<void> play(Source source, {required double volume}) async {}

  @override
  Future<void> seek(Duration position) async {}

  @override
  Future<void> setReleaseMode(ReleaseMode releaseMode) async {}

  @override
  Future<void> setVolume(double volume) async {}

  @override
  Future<void> stop() => _stop.future;

  @override
  Future<void> dispose() async {
    disposed = true;
  }
}
