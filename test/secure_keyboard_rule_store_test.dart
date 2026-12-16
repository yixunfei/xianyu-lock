import 'dart:convert';

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_rule_store.dart';
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:flutter_test/flutter_test.dart';

const _storageKey = 'secure_keyboard_protected_rule_v1';
const _scopeStorageKey = 'secure_keyboard_layer_scope_v1';
const _routeFingerprint =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';
const _storage = FlutterSecureStorage();

void main() {
  setUp(() => FlutterSecureStorage.setMockInitialValues(<String, String>{}));

  _registerRoundTripTest();
  _registerLayerScopeTests();
  _registerValidationTests();
}

void _registerLayerScopeTests() {
  test('layer scope uses a separate revision-bound v1 record', () async {
    final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
    const scope = SecureKeyboardProtectedLayerScope(
      revision: 9,
      scope: SecureKeyboardLayerScope(
        digits: true,
        letters: false,
        symbols: true,
      ),
    );

    await store.writeLayerScope(scope);

    expect(await store.readLayerScope(), scope);
    final raw = jsonDecode(
      (await _storage.read(key: _scopeStorageKey))!,
    ) as Map<String, Object?>;
    expect(raw, <String, Object?>{'version': 1, 'revision': 9, 'scopeMask': 5});
  });

  test('malformed or empty layer scope records fail closed', () async {
    final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
    for (final encoded in <String>[
      '',
      jsonEncode(<String, Object?>{
        'version': 1,
        'revision': 1,
        'scopeMask': 0,
      }),
      jsonEncode(<String, Object?>{
        'version': 1,
        'revision': 1,
        'scopeMask': 1,
        'extra': true,
      }),
    ]) {
      FlutterSecureStorage.setMockInitialValues(<String, String>{
        _scopeStorageKey: encoded,
      });
      await expectLater(store.readLayerScope(), throwsFormatException);
    }
  });
}

void _registerRoundTripTest() {
  test(
    'protected calibration profile round-trips as an exact v1 record',
    () async {
      final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
      const config = SecureKeyboardSideChannelConfig(
        enabled: true,
        layerCount: 2,
        paletteId: 1,
        challengePolicy: SecureKeyboardChallengePolicy.everyNCharacters,
        challengeIntervalCharacters: 7,
        ruleTemplate: SecureKeyboardRuleTemplate.oddEven,
        ruleRevision: 9,
        signalMode: SecureKeyboardSignalMode.privateAudio,
        hapticStrength: SecureKeyboardHapticStrength.strong,
        signalRepeats: 2,
        privateAudioAcknowledged: true,
        privateAudioRouteFingerprint: _routeFingerprint,
        privateAudioRouteManuallyConfirmed: true,
        calibrationPassed: true,
        systemAuthGate: true,
      );

      await store.write(config.protectedRule);

      expect(await store.read(), config.protectedRule);
      final encoded = await _storage.read(key: _storageKey);
      final raw = jsonDecode(encoded!) as Map<String, Object?>;
      expect(raw['version'], 1);
      expect(raw, hasLength(17));
      expect(raw['paletteId'], 1);
      expect(raw['privateAudioRouteFingerprint'], _routeFingerprint);
      expect(raw['privateAudioRouteManuallyConfirmed'], isTrue);
      expect(raw['calibrationPassed'], isTrue);
      expect(raw['systemAuthGate'], isTrue);
    },
  );
}

void _registerValidationTests() {
  test(
    'legacy and extra-field records are rejected without migration',
    () async {
      final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
      for (final raw in <Map<String, Object?>>[
        <String, Object?>{
          'version': 1,
          'template': 'directCount',
          'offset': 0,
          'revision': 1,
        },
        <String, Object?>{
          'version': 3,
          ...const SecureKeyboardSideChannelConfig(ruleRevision: 1)
              .protectedRule
              .toJson(),
        },
        <String, Object?>{
          'version': 1,
          ...const SecureKeyboardSideChannelConfig(ruleRevision: 1)
              .protectedRule
              .toJson(),
          'extra': false,
        },
      ]) {
        FlutterSecureStorage.setMockInitialValues(<String, String>{
          _storageKey: jsonEncode(raw),
        });

        await expectLater(store.read(), throwsFormatException);
      }
    },
  );

  test('an enabled but uncalibrated profile is never persisted', () async {
    final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
    const config = SecureKeyboardSideChannelConfig(
      enabled: true,
      ruleRevision: 1,
      calibrationPassed: false,
    );

    await expectLater(store.write(config.protectedRule), throwsArgumentError);
    expect(await _storage.read(key: _storageKey), isNull);
  });

  test('invalid or contradictory endpoint bindings are rejected', () async {
    final store = PlatformSecureKeyboardRuleStore(secureStorage: _storage);
    for (final config in <SecureKeyboardSideChannelConfig>[
      const SecureKeyboardSideChannelConfig(
        ruleRevision: 1,
        privateAudioAcknowledged: true,
        privateAudioRouteFingerprint: 'not-a-sha256',
      ),
      const SecureKeyboardSideChannelConfig(
        ruleRevision: 1,
        privateAudioAcknowledged: true,
        privateAudioRouteManuallyConfirmed: true,
      ),
      const SecureKeyboardSideChannelConfig(
        ruleRevision: 1,
        privateAudioRouteFingerprint: _routeFingerprint,
      ),
    ]) {
      await expectLater(store.write(config.protectedRule), throwsArgumentError);
    }
  });
}
