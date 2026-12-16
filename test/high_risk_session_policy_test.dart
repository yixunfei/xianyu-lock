import 'package:cipher_vault_toolbox/src/services/secure_input/high_risk_session_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

void main() {
  setUp(resetSecureInputRuntimeForTesting);
  tearDown(resetSecureInputRuntimeForTesting);

  test('sensitive surfaces fail closed before runtime installation', () {
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isFalse);
  });

  test('Linux high-risk mode reports protected display unsupported', () {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);

    expect(
      HighRiskSessionPolicy.supportsProtectedDisplay(
        platform: TargetPlatform.linux,
      ),
      isFalse,
    );
  });

  test('standard mode remains usable on Linux', () {
    installSecureInputModeForTesting(SecureInputMode.platformNative);
    debugDefaultTargetPlatformOverride = TargetPlatform.linux;
    try {
      expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
    } finally {
      debugDefaultTargetPlatformOverride = null;
    }
  });

  test('high-risk TTL policy limits output exposure', () {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);

    expect(
      HighRiskSessionPolicy.clipboardTtl(const Duration(seconds: 30)),
      const Duration(seconds: 10),
    );
    expect(
      HighRiskSessionPolicy.revealTtl(const Duration(seconds: 30)),
      const Duration(seconds: 10),
    );
  });

  test('blocked runtime retains its latched high-risk identity', () {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);

    SecureInputRuntime.blockAndInvalidate();

    expect(SecureInputRuntime.blocked, isTrue);
    expect(HighRiskSessionPolicy.enabled, isTrue);
    expect(HighRiskSessionPolicy.sensitiveOperationsAvailable, isFalse);
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isFalse);
  });
}
