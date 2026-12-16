import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_policy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('calibration rounds cap adaptive blind guessing after coverage', () {
    expect(secureKeyboardCalibrationRounds(2), 11);
    expect(secureKeyboardCalibrationRounds(3), 8);
    expect(secureKeyboardCalibrationRounds(4), 7);
    expect(() => secureKeyboardCalibrationRounds(1), throwsRangeError);
    for (var layers = 2; layers <= 4; layers += 1) {
      final rounds = secureKeyboardCalibrationRounds(layers);
      final searchSpace =
          _factorial(layers) * _integerPower(layers, rounds - layers);
      final shorterSearchSpace =
          _factorial(layers) * _integerPower(layers, rounds - layers - 1);
      expect(searchSpace, greaterThanOrEqualTo(1024));
      expect(shorterSearchSpace, lessThan(1024));
    }
  });

  _registerDefaultPolicyTests();
  _registerProtectedRuleRoundTripTests();
  _registerProtectedRuleTamperingTests();
  _registerSanitizationTests();
  _registerCalibrationProfileTests();
  _registerPageFamilyTest();
}

int _integerPower(int base, int exponent) {
  var result = 1;
  for (var index = 0; index < exponent; index += 1) {
    result *= base;
  }
  return result;
}

int _factorial(int value) {
  var result = 1;
  for (var factor = 2; factor <= value; factor += 1) {
    result *= factor;
  }
  return result;
}

void _registerDefaultPolicyTests() {
  group('SecureKeyboardPolicy defaults', () {
    test('balances digit security with letter and symbol usability', () {
      const policy = SecureKeyboardPolicy();

      expect(policy.digits, SecureKeyboardRandomizationMode.perCharacter);
      expect(policy.letters, SecureKeyboardRandomizationMode.perSession);
      expect(policy.symbols, SecureKeyboardRandomizationMode.perSession);
      expect(policy.sideChannel.enabled, isFalse);
      expect(
        policy.sideChannel.challengePolicy,
        SecureKeyboardChallengePolicy.everyNCharacters,
      );
      expect(policy.sideChannel.challengeIntervalCharacters, 1);
      expect(
        policy.sideChannel.layerScope,
        SecureKeyboardLayerScope.digitsOnly,
      );
      expect(
        policy.sideChannel.hapticStrength,
        SecureKeyboardHapticStrength.gentle,
      );
      expect(policy.sideChannel.systemAuthGate, isFalse);
      expect(policy.isValid, isTrue);
    });

    test('produces independent layout flags and the correct initial page', () {
      const policy = SecureKeyboardPolicy(
        digits: SecureKeyboardRandomizationMode.off,
        letters: SecureKeyboardRandomizationMode.perSession,
        symbols: SecureKeyboardRandomizationMode.perCharacter,
      );

      final password = policy.layoutConfigurationFor(
        SensitiveValueKind.masterPassword,
      );
      expect(password.initialPage, SecureKeyboardPage.lowercase);
      expect(password.randomizeDigits, isFalse);
      expect(password.randomizeLetters, isTrue);
      expect(password.randomizeSymbols, isTrue);

      final pin = policy.layoutConfigurationFor(SensitiveValueKind.pin);
      expect(pin.initialPage, SecureKeyboardPage.digits);
    });

    test('default layered scope applies only to the digits page family', () {
      const policy = SecureKeyboardPolicy(
        sideChannel: SecureKeyboardSideChannelConfig(
          enabled: true,
          ruleRevision: 1,
          calibrationPassed: true,
        ),
      );

      final layout = policy.layoutConfigurationFor(
        SensitiveValueKind.masterPassword,
      );
      expect(layout.layerCountFor(SecureKeyboardPage.digits), 3);
      expect(layout.layerCountFor(SecureKeyboardPage.lowercase), 1);
      expect(layout.layerCountFor(SecureKeyboardPage.uppercase), 1);
      expect(layout.layerCountFor(SecureKeyboardPage.symbols), 1);
    });
  });
}

void _registerProtectedRuleRoundTripTests() {
  group('protected meta-rule persistence', () {
    _registerProtectedRuleSuccessfulRestoreTests();
    _registerProtectedRuleFailureTests();
  });
}

void _registerProtectedRuleSuccessfulRestoreTests() {
  test('public JSON never contains the rule body', () {
    final encoded = _configuredPolicy.toPublicJson();
    final side = encoded['sideChannel']! as Map<String, Object?>;

    expect(side['ruleRevision'], 42);
    expect(side, isNot(contains('ruleTemplate')));
    expect(side, isNot(contains('ruleOffset')));
    expect(side, isNot(contains('privateAudioRouteFingerprint')));
    expect(side, isNot(contains('privateAudioRouteManuallyConfirmed')));
    expect(side, isNot(contains('layerScope')));
    expect(encoded.toString(), isNot(contains('countPlusOffset')));
    expect(encoded.toString(), isNot(contains(_routeFingerprint)));
  });

  test('matching protected revision restores enabled mode and rule', () {
    final decoded = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
      protectedRule: _configuredRule,
      protectedLayerScope: _configuredPolicy.sideChannel.protectedLayerScope,
    );

    expect(decoded, _configuredPolicy);
    expect(decoded.sideChannel.enabled, isTrue);
    expect(decoded.sideChannel.systemAuthGate, isTrue);
  });

  test('protected companion restores a non-default category scope', () {
    final configured = _configuredPolicy.copyWith(
      sideChannel: _configuredPolicy.sideChannel.copyWith(
        layerScope: SecureKeyboardLayerScope.all,
      ),
    );

    final decoded = SecureKeyboardPolicy.fromPublicJson(
      configured.toPublicJson(),
      protectedRule: configured.sideChannel.protectedRule,
      protectedLayerScope: configured.sideChannel.protectedLayerScope,
    );

    expect(decoded, configured);
    expect(decoded.sideChannel.layerScope, SecureKeyboardLayerScope.all);
  });
}

void _registerProtectedRuleFailureTests() {
  test('mismatched scope companion disables layered input', () {
    final decoded = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
      protectedRule: _configuredRule,
      protectedLayerScope: const SecureKeyboardProtectedLayerScope(
        revision: 41,
        scope: SecureKeyboardLayerScope.all,
      ),
    );

    expect(decoded.sideChannel.enabled, isFalse);
    expect(decoded.sideChannel.calibrationPassed, isFalse);
    expect(decoded.sideChannel.ruleRevision, 0);
    expect(decoded.sideChannel.layerScope, SecureKeyboardLayerScope.digitsOnly);
  });

  test('missing or mismatched protected rule disables side channel', () {
    final missing = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
    );
    final mismatched = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
      protectedRule: _configuredPolicy.sideChannel
          .copyWith(ruleRevision: 41)
          .protectedRule,
      protectedLayerScope: _configuredPolicy.sideChannel.protectedLayerScope,
    );

    for (final decoded in <SecureKeyboardPolicy>[missing, mismatched]) {
      expect(decoded.sideChannel.enabled, isFalse);
      expect(decoded.sideChannel.calibrationPassed, isFalse);
      expect(decoded.sideChannel.ruleRevision, 0);
      expect(
        decoded.sideChannel.ruleTemplate,
        SecureKeyboardRuleTemplate.directCount,
      );
      expect(decoded.sideChannel.ruleOffset, 0);
      expect(decoded.sideChannel.systemAuthGate, isTrue);
    }
  });

  test('missing scope companion disables an otherwise valid rule', () {
    final decoded = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
      protectedRule: _configuredRule,
    );

    expect(decoded.sideChannel.enabled, isFalse);
    expect(decoded.sideChannel.calibrationPassed, isFalse);
    expect(decoded.sideChannel.ruleRevision, 0);
    expect(decoded.sideChannel.systemAuthGate, isTrue);
  });

  test('public calibration cannot forge the protected calibration state', () {
    final uncalibratedRule = _configuredPolicy.sideChannel
        .copyWith(enabled: false, calibrationPassed: false)
        .protectedRule;

    final decoded = SecureKeyboardPolicy.fromPublicJson(
      _configuredPolicy.toPublicJson(),
      protectedRule: uncalibratedRule,
      protectedLayerScope: _configuredPolicy.sideChannel.protectedLayerScope,
    );

    expect(decoded.sideChannel.enabled, isFalse);
    expect(decoded.sideChannel.calibrationPassed, isFalse);
  });
}

void _registerProtectedRuleTamperingTests() {
  group('protected meta-rule tampering', () {
    test('tampering with a protected profile disables layered input', () {
      for (final mutation
          in <Map<String, Object?> Function(Map<String, Object?>)>[
            (side) => side..['layerCount'] = 3,
            (side) => side..['paletteId'] = 2,
            (side) => side..['signalRepeats'] = 2,
            (side) => side..['challengePolicy'] = 'manualOnly',
          ]) {
        final encoded = _configuredPolicy.toPublicJson();
        final side = Map<String, Object?>.of(
          encoded['sideChannel']! as Map<String, Object?>,
        );
        encoded['sideChannel'] = mutation(side);

        final decoded = SecureKeyboardPolicy.fromPublicJson(
          encoded,
          protectedRule: _configuredRule,
          protectedLayerScope:
              _configuredPolicy.sideChannel.protectedLayerScope,
        );

        expect(decoded.sideChannel.enabled, isFalse);
        expect(decoded.sideChannel.calibrationPassed, isFalse);
        expect(decoded.sideChannel.ruleRevision, 0);
      }
    });

    test('a public settings rewrite cannot disable protected system auth', () {
      final encoded = _configuredPolicy.toPublicJson();
      final side = Map<String, Object?>.of(
        encoded['sideChannel']! as Map<String, Object?>,
      )..['systemAuthGate'] = false;
      encoded['sideChannel'] = side;

      final decoded = SecureKeyboardPolicy.fromPublicJson(
        encoded,
        protectedRule: _configuredRule,
        protectedLayerScope: _configuredPolicy.sideChannel.protectedLayerScope,
      );

      expect(decoded.sideChannel.systemAuthGate, isTrue);
      expect(decoded.sideChannel.enabled, isTrue);
    });
  });
}

void _registerSanitizationTests() {
  group('fail-closed sanitization', () {
    test('enabled mode requires a protected revision and calibration', () {
      final noRevision = const SecureKeyboardSideChannelConfig(
        enabled: true,
        calibrationPassed: true,
      ).sanitize();
      final noCalibration = const SecureKeyboardSideChannelConfig(
        enabled: true,
        ruleRevision: 1,
      ).sanitize();

      expect(noRevision.enabled, isFalse);
      expect(noCalibration.enabled, isFalse);
    });

    test(
      'private audio requires an explicit private-headphone acknowledgement',
      () {
        final sanitized = const SecureKeyboardSideChannelConfig(
          enabled: true,
          ruleRevision: 1,
          calibrationPassed: true,
          signalMode: SecureKeyboardSignalMode.privateAudio,
        ).sanitize();

        expect(sanitized.enabled, isFalse);
        expect(sanitized.calibrationPassed, isTrue);
      },
    );

    test('invalid bounds and odd-even combinations are normalized', () {
      final sanitized = const SecureKeyboardSideChannelConfig(
        layerCount: 99,
        paletteId: 99,
        challengeIntervalCharacters: 0,
        ruleTemplate: SecureKeyboardRuleTemplate.oddEven,
        ruleOffset: 99,
        signalRepeats: 99,
        ruleRevision: 1,
      ).sanitize();

      expect(
        sanitized.layerCount,
        SecureKeyboardSideChannelConfig.maximumLayerCount,
      );
      expect(sanitized.paletteId, secureKeyboardPalettePresets.length - 1);
      expect(
        sanitized.challengeIntervalCharacters,
        SecureKeyboardSideChannelConfig.minimumChallengeIntervalCharacters,
      );
      expect(sanitized.ruleTemplate, SecureKeyboardRuleTemplate.directCount);
      expect(
        sanitized.ruleOffset,
        SecureKeyboardSideChannelConfig.maximumRuleOffset,
      );
      expect(
        sanitized.signalRepeats,
        SecureKeyboardSideChannelConfig.maximumSignalRepeats,
      );
    });

    test('layered mode floors only selected page families', () {
      const policy = SecureKeyboardPolicy(
        digits: SecureKeyboardRandomizationMode.off,
        letters: SecureKeyboardRandomizationMode.off,
        symbols: SecureKeyboardRandomizationMode.off,
        sideChannel: SecureKeyboardSideChannelConfig(
          enabled: true,
          ruleRevision: 1,
          calibrationPassed: true,
        ),
      );

      final sanitized = policy.sanitize();
      expect(sanitized.sideChannel.enabled, isTrue);
      expect(sanitized.digits, SecureKeyboardRandomizationMode.perSession);
      expect(sanitized.letters, SecureKeyboardRandomizationMode.off);
      expect(sanitized.symbols, SecureKeyboardRandomizationMode.off);
      expect(sanitized.isValid, isTrue);
    });

    _registerEndpointBindingSanitizationTest();
  });
}

void _registerEndpointBindingSanitizationTest() {
  test(
    'contradictory endpoint binding is cleared and invalidates calibration',
    () {
      final sanitized = const SecureKeyboardSideChannelConfig(
        enabled: true,
        ruleRevision: 1,
        signalMode: SecureKeyboardSignalMode.haptic,
        privateAudioAcknowledged: true,
        privateAudioRouteFingerprint: _routeFingerprint,
        privateAudioRouteManuallyConfirmed: true,
        calibrationPassed: true,
      ).sanitize();

      expect(sanitized.privateAudioRouteFingerprint, isNull);
      expect(sanitized.privateAudioRouteManuallyConfirmed, isFalse);
      expect(sanitized.calibrationPassed, isFalse);
      expect(sanitized.enabled, isFalse);
    },
  );
}

void _registerCalibrationProfileTests() {
  test('haptic strength changes require a fresh calibration', () {
    const calibrated = SecureKeyboardSideChannelConfig(
      hapticStrength: SecureKeyboardHapticStrength.gentle,
    );

    expect(
      calibrated.hasSameCalibrationProfile(
        calibrated.copyWith(
          hapticStrength: SecureKeyboardHapticStrength.strong,
        ),
      ),
      isFalse,
    );
    expect(
      calibrated.hasSameCalibrationProfile(
        calibrated.copyWith(
          challengePolicy: SecureKeyboardChallengePolicy.pageSwitch,
          challengeIntervalCharacters: 7,
        ),
      ),
      isTrue,
    );
  });
}

void _registerPageFamilyTest() {
  test('all pages map to the intended configurable family', () {
    expect(SecureKeyboardPage.digits.family, SecureKeyboardPageFamily.digits);
    expect(
      SecureKeyboardPage.lowercase.family,
      SecureKeyboardPageFamily.letters,
    );
    expect(
      SecureKeyboardPage.uppercase.family,
      SecureKeyboardPageFamily.letters,
    );
    expect(SecureKeyboardPage.symbols.family, SecureKeyboardPageFamily.symbols);
  });
}

const _configuredPolicy = SecureKeyboardPolicy(
  sideChannel: SecureKeyboardSideChannelConfig(
    enabled: true,
    layerCount: 4,
    paletteId: 1,
    ruleTemplate: SecureKeyboardRuleTemplate.countPlusOffset,
    ruleOffset: 7,
    ruleRevision: 42,
    signalMode: SecureKeyboardSignalMode.privateAudio,
    privateAudioAcknowledged: true,
    privateAudioRouteFingerprint: _routeFingerprint,
    privateAudioRouteManuallyConfirmed: true,
    calibrationPassed: true,
    systemAuthGate: true,
  ),
);

const _routeFingerprint =
    '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

final _configuredRule = _configuredPolicy.sideChannel.protectedRule;
