import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/secure_keyboard_signal/secure_keyboard_audio_cue.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_challenge.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal_io.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal_models.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('secure_keyboard_signal_test');
const _hapticConfig = SecureKeyboardSideChannelConfig(
  layerCount: 3,
  signalMode: SecureKeyboardSignalMode.haptic,
  hapticStrength: SecureKeyboardHapticStrength.strong,
  signalRepeats: 2,
  ruleRevision: 1,
);
late final TestDefaultBinaryMessenger _messenger;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => _messenger.setMockMethodCallHandler(_channel, null));

  group('secure keyboard WAV cue', _registerAudioCueTests);
  group('platform secure keyboard signal protocol', () {
    _registerCapabilityProtocolTests();
    _registerPlaybackSchemaTests();
    _registerPlaybackLifecycleTests();
    _registerCapabilityCacheTests();
  });
}

void _registerAudioCueTests() {
  test('writes a valid mono 16-bit PCM RIFF envelope', () {
    final cue = buildSecureKeyboardAudioCue(cue: 3, repeats: 2);
    final bytes = cue.bytes;
    final data = ByteData.sublistView(bytes);

    expect(ascii.decode(bytes.sublist(0, 4)), 'RIFF');
    expect(ascii.decode(bytes.sublist(8, 12)), 'WAVE');
    expect(ascii.decode(bytes.sublist(12, 16)), 'fmt ');
    expect(ascii.decode(bytes.sublist(36, 40)), 'data');
    expect(data.getUint32(4, Endian.little), bytes.length - 8);
    expect(data.getUint16(20, Endian.little), 1);
    expect(data.getUint16(22, Endian.little), 1);
    expect(data.getUint32(24, Endian.little), 44100);
    expect(data.getUint16(34, Endian.little), 16);
    expect(data.getUint32(40, Endian.little), bytes.length - 44);
    expect(bytes.skip(44).any((value) => value != 0), isTrue);
  });

  test('reports exact cue durations across supported bounds', () {
    expect(
      buildSecureKeyboardAudioCue(cue: 1, repeats: 1).duration,
      const Duration(milliseconds: 1625),
    );
    expect(
      buildSecureKeyboardAudioCue(cue: 4, repeats: 2).duration,
      const Duration(milliseconds: 3030),
    );
    for (var repeats = 1; repeats <= 2; repeats += 1) {
      final durations = <Duration>{
        for (var cue = 1; cue <= 4; cue += 1)
          buildSecureKeyboardAudioCue(cue: cue, repeats: repeats).duration,
      };
      expect(durations, hasLength(1));
    }
  });

  test('keeps the route-attestation window silent before every cue', () {
    final cue = buildSecureKeyboardAudioCue(cue: 1, repeats: 1);
    final guardSamples =
        44100 *
        secureKeyboardPrivateAudioRouteGuardDuration.inMilliseconds ~/
        1000;
    final pcm = Int16List.view(
      cue.bytes.buffer,
      cue.bytes.offsetInBytes + 44,
      guardSamples,
    );

    expect(pcm.every((sample) => sample == 0), isTrue);
    expect(
      cue.bytes.skip(44 + guardSamples * 2).any((value) => value != 0),
      isTrue,
    );
  });

  test('rejects every cue or repetition outside the protocol bounds', () {
    for (final values in <(int, int)>[(0, 1), (5, 1), (1, 0), (1, 3)]) {
      expect(
        () => buildSecureKeyboardAudioCue(cue: values.$1, repeats: values.$2),
        throwsArgumentError,
      );
    }
  });
}

void _registerCapabilityProtocolTests() {
  test(
    'sends an exact capability request and decodes a valid response',
    () async {
      MethodCall? recorded;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        recorded = call;
        return _validCapabilityResponse;
      });
      final emitter = _mobileEmitter();
      addTearDown(emitter.dispose);

      final capability = await emitter.probe(_hapticConfig);

      expect(recorded?.method, 'getCapabilities');
      expect(recorded?.arguments, <String, Object?>{'protocolVersion': 1});
      expect(capability.available, isTrue);
      expect(capability.channel, SecureKeyboardSignalChannel.haptic);
      expect(capability.supportsAmplitudeControl, isTrue);
    },
  );

  test('rejects extra response fields and exact-type mismatches', () async {
    final responses = <Object?>[
      <String, Object?>{..._validCapabilityResponse, 'extra': false},
      <String, Object?>{
        'protocolVersion': 1,
        'hapticAvailable': 1,
        'amplitudeControl': true,
      },
    ];
    for (final response in responses) {
      _messenger.setMockMethodCallHandler(_channel, (_) async => response);
      final emitter = _mobileEmitter();
      final capability = await emitter.probe(_hapticConfig);
      await emitter.dispose();
      expect(capability.available, isFalse);
      expect(
        capability.failure,
        SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    }
  });

  test('maps a bounded capability timeout without throwing', () async {
    final pending = Completer<Object?>();
    _messenger.setMockMethodCallHandler(_channel, (_) => pending.future);
    final emitter = _mobileEmitter(timeout: const Duration(milliseconds: 10));
    addTearDown(emitter.dispose);

    final capability = await emitter.probe(_hapticConfig);

    expect(capability.available, isFalse);
    expect(capability.failure, SecureKeyboardSignalFailure.capabilityTimedOut);
  });
}

void _registerPlaybackSchemaTests() {
  test(
    'sends exact cue fields and accepts only the exact success schema',
    () async {
      MethodCall? playback;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        if (call.method == 'getCapabilities') {
          return _validCapabilityResponse;
        }
        if (call.method == 'playHapticCue') {
          playback = call;
          return _validPlaybackResponse;
        }
        return null;
      });
      final emitter = _mobileEmitter();
      addTearDown(emitter.dispose);

      await emitter.emit(SecureKeyboardChallenge(3), _hapticConfig);

      expect(playback?.arguments, <String, Object?>{
        'protocolVersion': 1,
        'cue': 3,
        'repeats': 2,
        'strength': 'strong',
      });
    },
  );

  test('malformed playback acknowledgement is a protocol failure', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      return <String, Object?>{..._validPlaybackResponse, 'extra': true};
    });
    final emitter = _mobileEmitter();
    addTearDown(emitter.dispose);

    await expectLater(
      emitter.emit(SecureKeyboardChallenge(1), _hapticConfig),
      throwsA(
        isA<SecureKeyboardSignalException>().having(
          (error) => error.failure,
          'failure',
          SecureKeyboardSignalFailure.platformProtocolRejected,
        ),
      ),
    );
  });

  test('maps playback timeout and rejects out-of-layer challenges', () async {
    final pending = Completer<Object?>();
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      return pending.future;
    });
    final emitter = _mobileEmitter(timeout: const Duration(milliseconds: 10));
    addTearDown(emitter.dispose);

    await expectLater(
      emitter.emit(SecureKeyboardChallenge(1), _hapticConfig),
      _signalFailure(SecureKeyboardSignalFailure.playbackTimedOut),
    );
    await expectLater(
      emitter.emit(
        SecureKeyboardChallenge(4),
        _hapticConfig.copyWith(layerCount: 3),
      ),
      _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
    );
  });

  test('maps a native vibration permission rejection explicitly', () async {
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      throw PlatformException(code: 'vibration_permission_rejected');
    });
    final emitter = _mobileEmitter();
    addTearDown(emitter.dispose);

    await expectLater(
      emitter.emit(SecureKeyboardChallenge(1), _hapticConfig),
      _signalFailure(SecureKeyboardSignalFailure.permissionRejected),
    );
  });
}

void _registerPlaybackLifecycleTests() {
  _registerPlaybackConcurrencyTests();
  _registerPlaybackDisposalTests();
}

void _registerPlaybackConcurrencyTests() {
  test('different emitters cannot overlap process-wide playback', () async {
    final playbackStarted = Completer<void>();
    final playbackReply = Completer<Object?>();
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      if (call.method == 'playHapticCue') {
        if (!playbackStarted.isCompleted) {
          playbackStarted.complete();
        }
        return playbackReply.future;
      }
      return null;
    });
    final firstEmitter = _mobileEmitter();
    final secondEmitter = _mobileEmitter();
    addTearDown(firstEmitter.dispose);
    addTearDown(secondEmitter.dispose);

    final first = firstEmitter.emit(SecureKeyboardChallenge(1), _hapticConfig);
    await playbackStarted.future;
    await expectLater(
      secondEmitter.emit(SecureKeyboardChallenge(2), _hapticConfig),
      _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
    );
    playbackReply.complete(_validPlaybackResponse);
    await first;
  });

  test('a second playback is rejected while the first is unresolved', () async {
    final playbackStarted = Completer<void>();
    final playbackReply = Completer<Object?>();
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      if (call.method == 'playHapticCue') {
        if (!playbackStarted.isCompleted) {
          playbackStarted.complete();
        }
        return playbackReply.future;
      }
      return null;
    });
    final emitter = _mobileEmitter();
    addTearDown(emitter.dispose);

    final first = emitter.emit(SecureKeyboardChallenge(1), _hapticConfig);
    await playbackStarted.future;
    await expectLater(
      emitter.emit(SecureKeyboardChallenge(2), _hapticConfig),
      _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
    );
    playbackReply.complete(_validPlaybackResponse);

    await first;
  });
}

void _registerPlaybackDisposalTests() {
  test('disposal during capability probing can never start playback', () async {
    final probeStarted = Completer<void>();
    final probeReply = Completer<Object?>();
    final methods = <String>[];
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      methods.add(call.method);
      if (call.method == 'getCapabilities') {
        probeStarted.complete();
        return probeReply.future;
      }
      return null;
    });
    final emitter = _mobileEmitter();
    final emission = emitter.emit(SecureKeyboardChallenge(1), _hapticConfig);
    await probeStarted.future;

    await emitter.dispose();
    probeReply.complete(_validCapabilityResponse);

    await expectLater(
      emission,
      _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
    );
    expect(methods, <String>['getCapabilities']);
  });

  test('disposal cancels native haptics and the local duration wait', () async {
    final playbackStarted = Completer<void>();
    var cancelCalls = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      if (call.method == 'getCapabilities') {
        return _validCapabilityResponse;
      }
      if (call.method == 'playHapticCue') {
        playbackStarted.complete();
        return <String, Object?>{..._validPlaybackResponse, 'durationMs': 5000};
      }
      if (call.method == 'cancel') {
        cancelCalls += 1;
      }
      return null;
    });
    final emitter = _mobileEmitter();
    final emission = emitter.emit(SecureKeyboardChallenge(1), _hapticConfig);
    await playbackStarted.future;
    await Future<void>.delayed(Duration.zero);

    final rejected = expectLater(
      emission,
      _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
    );
    await emitter.dispose();
    await rejected;
    await Future<void>.delayed(Duration.zero);

    expect(cancelCalls, greaterThanOrEqualTo(1));
  });
}

void _registerCapabilityCacheTests() {
  _registerCapabilityCacheInvalidationTests();
  _registerPrivateAudioCapabilityTests();
}

void _registerCapabilityCacheInvalidationTests() {
  test(
    'successful probes cache, but playback failure forces a fresh probe',
    () async {
      var probes = 0;
      _messenger.setMockMethodCallHandler(_channel, (call) async {
        if (call.method == 'getCapabilities') {
          probes += 1;
          return _validCapabilityResponse;
        }
        if (call.method == 'playHapticCue') {
          throw PlatformException(code: 'haptic_playback_rejected');
        }
        return null;
      });
      final emitter = _mobileEmitter();
      addTearDown(emitter.dispose);

      await emitter.probe(_hapticConfig);
      await emitter.probe(_hapticConfig);
      expect(probes, 1);
      await expectLater(
        emitter.emit(SecureKeyboardChallenge(2), _hapticConfig),
        _signalFailure(SecureKeyboardSignalFailure.playbackRejected),
      );
      await emitter.probe(_hapticConfig);

      expect(probes, 2);
    },
  );

  test(
    'desktop private audio remains unavailable without acknowledgement',
    () async {
      final emitter = PlatformSecureKeyboardSignalEmitter(
        channel: _channel,
        hostPlatform: SecureKeyboardSignalHostPlatform.windows,
      );
      addTearDown(emitter.dispose);

      final capability = await emitter.probe(
        _hapticConfig.copyWith(
          signalMode: SecureKeyboardSignalMode.privateAudio,
          privateAudioAcknowledged: false,
        ),
      );

      expect(capability.available, isFalse);
      expect(
        capability.failure,
        SecureKeyboardSignalFailure.privateAudioNotAcknowledged,
      );
    },
  );
}

void _registerPrivateAudioCapabilityTests() {
  test('private audio verifies the current route on every probe', () async {
    var routeProbes = 0;
    _messenger.setMockMethodCallHandler(_channel, (call) async {
      expect(call.method, 'getPrivateAudioRoute');
      expect(call.arguments, <String, Object?>{
        'protocolVersion': 1,
        'requirePlaybackSession': false,
      });
      routeProbes += 1;
      return _recognizedWindowsRoute;
    });
    final emitter = PlatformSecureKeyboardSignalEmitter(
      channel: _channel,
      hostPlatform: SecureKeyboardSignalHostPlatform.windows,
    );
    addTearDown(emitter.dispose);
    final config = _hapticConfig.copyWith(
      signalMode: SecureKeyboardSignalMode.privateAudio,
      privateAudioAcknowledged: true,
      privateAudioRouteFingerprint: _routeFingerprint,
    );

    expect((await emitter.probe(config)).available, isTrue);
    expect((await emitter.probe(config)).available, isTrue);
    expect(routeProbes, 2);
  });

  test('private audio rejects absent and malformed route evidence', () async {
    for (final response in <Object?>[
      <String, Object?>{
        'protocolVersion': 1,
        'routeKind': 'unavailable',
        'endpointFingerprint': null,
      },
      <String, Object?>{..._recognizedWindowsRoute, 'extra': true},
    ]) {
      _messenger.setMockMethodCallHandler(_channel, (_) async => response);
      final emitter = PlatformSecureKeyboardSignalEmitter(
        channel: _channel,
        hostPlatform: SecureKeyboardSignalHostPlatform.windows,
      );
      final capability = await emitter.probe(
        _hapticConfig.copyWith(
          signalMode: SecureKeyboardSignalMode.privateAudio,
          privateAudioAcknowledged: true,
          privateAudioRouteFingerprint: _routeFingerprint,
        ),
      );
      await emitter.dispose();

      expect(capability.available, isFalse);
      expect(
        capability.failure,
        response is Map && response.length == 3
            ? SecureKeyboardSignalFailure.privateAudioRouteUnavailable
            : SecureKeyboardSignalFailure.platformProtocolRejected,
      );
    }
  });

  test('unattested desktop platforms reject private audio', () async {
    final emitter = PlatformSecureKeyboardSignalEmitter(
      channel: _channel,
      hostPlatform: SecureKeyboardSignalHostPlatform.macOS,
    );
    addTearDown(emitter.dispose);

    final capability = await emitter.probe(
      _hapticConfig.copyWith(
        signalMode: SecureKeyboardSignalMode.privateAudio,
        privateAudioAcknowledged: true,
      ),
    );

    expect(capability.available, isFalse);
    expect(capability.failure, SecureKeyboardSignalFailure.unsupportedPlatform);
  });
}

PlatformSecureKeyboardSignalEmitter _mobileEmitter({
  Duration timeout = const Duration(seconds: 1),
}) {
  return PlatformSecureKeyboardSignalEmitter(
    channel: _channel,
    hostPlatform: SecureKeyboardSignalHostPlatform.android,
    platformTimeout: timeout,
  );
}

Matcher _signalFailure(SecureKeyboardSignalFailure failure) {
  return throwsA(
    isA<SecureKeyboardSignalException>().having(
      (error) => error.failure,
      'failure',
      failure,
    ),
  );
}

const Map<String, Object?> _validCapabilityResponse = <String, Object?>{
  'protocolVersion': 1,
  'hapticAvailable': true,
  'amplitudeControl': true,
};

const Map<String, Object?> _validPlaybackResponse = <String, Object?>{
  'protocolVersion': 1,
  'accepted': true,
  'durationMs': 1,
};

const String _routeFingerprint =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

const Map<String, Object?> _recognizedWindowsRoute = <String, Object?>{
  'protocolVersion': 1,
  'routeKind': 'recognizedPrivate',
  'endpointFingerprint': _routeFingerprint,
};
