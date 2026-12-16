import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_private_audio_route.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_signal_models.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel('secure_keyboard_private_audio_route_test');
const _fingerprintA =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const _fingerprintB =
    'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  tearDown(() => messenger.setMockMethodCallHandler(_channel, null));

  _registerWindowsAuthorizationTests(messenger);
  _registerRouteDecoderTests();
}

void _registerWindowsAuthorizationTests(TestDefaultBinaryMessenger messenger) {
  test(
    'recognized Windows route requires the calibrated fingerprint',
    () async {
      messenger.setMockMethodCallHandler(_channel, (call) async {
        expect(call.method, 'getPrivateAudioRoute');
        expect(call.arguments, <String, Object?>{
          'protocolVersion': 1,
          'requirePlaybackSession': false,
        });
        return _windowsRoute('recognizedPrivate', _fingerprintA);
      });
      final verifier = _windowsVerifier();

      expect(
        (await verifier.probe(_windowsConfig(_fingerprintA))).available,
        isTrue,
      );
      final unbound = await verifier.probe(_windowsConfig(null));
      expect(unbound.available, isFalse);
      expect(
        unbound.failure,
        SecureKeyboardSignalFailure.privateAudioRouteConfirmationRequired,
      );
      final changed = await verifier.probe(_windowsConfig(_fingerprintB));
      expect(changed.available, isFalse);
      expect(
        changed.failure,
        SecureKeyboardSignalFailure.privateAudioRouteChanged,
      );
    },
  );

  test(
    'unverified Windows route requires matching manual confirmation',
    () async {
      messenger.setMockMethodCallHandler(
        _channel,
        (_) async => _windowsRoute('unverified', _fingerprintA),
      );
      final verifier = _windowsVerifier();

      final unconfirmed = await verifier.probe(_windowsConfig(_fingerprintA));
      expect(
        unconfirmed.failure,
        SecureKeyboardSignalFailure.privateAudioRouteConfirmationRequired,
      );
      final confirmed = await verifier.probe(
        _windowsConfig(_fingerprintA, manuallyConfirmed: true),
      );
      expect(confirmed.available, isTrue);
    },
  );

  test(
    'runtime endpoint switch fails closed against the pinned route',
    () async {
      var fingerprint = _fingerprintA;
      final playbackRequirements = <bool>[];
      messenger.setMockMethodCallHandler(_channel, (call) async {
        playbackRequirements.add(
          (call.arguments as Map<Object?, Object?>)['requirePlaybackSession']
              as bool,
        );
        return _windowsRoute('recognizedPrivate', fingerprint);
      });
      final verifier = _windowsVerifier();
      final config = _windowsConfig(_fingerprintA);

      expect(await verifier.requireRoute(config), _fingerprintA);
      fingerprint = _fingerprintB;
      await expectLater(
        verifier.requireRoute(
          config,
          expectedFingerprint: _fingerprintA,
          requirePlaybackSession: true,
        ),
        throwsA(
          isA<SecureKeyboardSignalException>().having(
            (error) => error.failure,
            'failure',
            SecureKeyboardSignalFailure.privateAudioRouteChanged,
          ),
        ),
      );
      expect(playbackRequirements, <bool>[false, true]);
    },
  );
}

void _registerRouteDecoderTests() {
  test('Windows route decoder rejects malformed or identifying data', () {
    for (final raw in <Object?>[
      _windowsRoute('recognizedPrivate', null),
      _windowsRoute('recognizedPrivate', _fingerprintA.toUpperCase()),
      _windowsRoute('unknown', _fingerprintA),
      <String, Object?>{
        ..._windowsRoute('recognizedPrivate', _fingerprintA),
        'endpointId': r'{raw-device-id}',
      },
      <String, Object?>{
        'protocolVersion': 1,
        'routeKind': 'unavailable',
        'endpointFingerprint': _fingerprintA,
      },
    ]) {
      expect(
        () => decodeSecureKeyboardPrivateAudioRoute(
          raw,
          protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
        ),
        throwsFormatException,
      );
    }
  });

  test('legacy mobile proof remains strict and never grants an exception', () {
    final available = decodeSecureKeyboardPrivateAudioRoute(
      const <String, Object?>{'protocolVersion': 1, 'privateAudioRoute': true},
      protocol: SecureKeyboardPrivateAudioRouteProtocol.mobileV1,
    );
    final unavailable = decodeSecureKeyboardPrivateAudioRoute(
      const <String, Object?>{'protocolVersion': 1, 'privateAudioRoute': false},
      protocol: SecureKeyboardPrivateAudioRouteProtocol.mobileV1,
    );

    expect(
      available.kind,
      SecureKeyboardPrivateAudioRouteKind.recognizedPrivate,
    );
    expect(unavailable.kind, SecureKeyboardPrivateAudioRouteKind.unavailable);
    expect(available.endpointFingerprint, isNull);
  });
}

SecureKeyboardPrivateAudioRouteVerifier _windowsVerifier() {
  return SecureKeyboardPrivateAudioRouteVerifier(
    _channel,
    protocol: SecureKeyboardPrivateAudioRouteProtocol.windowsBoundV1,
  );
}

SecureKeyboardSideChannelConfig _windowsConfig(
  String? fingerprint, {
  bool manuallyConfirmed = false,
}) {
  return SecureKeyboardSideChannelConfig(
    signalMode: SecureKeyboardSignalMode.privateAudio,
    privateAudioAcknowledged: true,
    privateAudioRouteFingerprint: fingerprint,
    privateAudioRouteManuallyConfirmed: manuallyConfirmed,
  );
}

Map<String, Object?> _windowsRoute(String kind, String? fingerprint) {
  return <String, Object?>{
    'protocolVersion': 1,
    'routeKind': kind,
    'endpointFingerprint': fingerprint,
  };
}
