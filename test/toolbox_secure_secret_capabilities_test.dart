import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:flutter/foundation.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/secure-secret-capabilities');

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

  tearDown(() {
    debugDefaultTargetPlatformOverride = null;
    messenger.setMockMethodCallHandler(_channel, null);
    resetSecureInputRuntimeForTesting();
  });

  _registerRuntimeStateTests(messenger);
  _registerHighRiskProbeTests(messenger);
  _registerBoundaryReadinessTests();
  _registerBoundaryEpochTest();
  _registerStandardDiagnosticTest(messenger);
}

void _registerRuntimeStateTests(TestDefaultBinaryMessenger messenger) {
  test('runtime absence returns unavailable without calling native', () async {
    var nativeCalls = 0;
    messenger.setMockMethodCallHandler(_channel, (_) async {
      nativeCalls += 1;
      return _availableResponse;
    });

    final result = await ToolboxSecureSecretService(channel: _channel)
        .capabilities();

    expect(result.available, isFalse);
    expect(nativeCalls, 0);
  });

  test('late native availability is rejected after runtime blocking', () async {
    installSecureInputModeForTesting(SecureInputMode.platformNative);
    final response = Completer<Object?>();
    messenger.setMockMethodCallHandler(_channel, (_) => response.future);
    final resultFuture = ToolboxSecureSecretService(channel: _channel)
        .capabilities();
    await Future<void>.delayed(Duration.zero);

    SecureInputRuntime.blockAndInvalidate();
    response.complete(_availableResponse);
    final result = await resultFuture;

    expect(result.available, isFalse);
  });
}

void _registerHighRiskProbeTests(TestDefaultBinaryMessenger messenger) {
  test('Linux high-risk mode does not probe an unprotected surface', () async {
    debugDefaultTargetPlatformOverride = TargetPlatform.linux;
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    var nativeCalls = 0;
    messenger.setMockMethodCallHandler(_channel, (_) async {
      nativeCalls += 1;
      return _availableResponse;
    });

    final result = await ToolboxSecureSecretService(channel: _channel)
        .capabilities();

    expect(result.available, isFalse);
    expect(
      result.diagnostic?.reason,
      ToolboxSecureInputFailureReason.protectedDisplayUnsupported,
    );
    expect(nativeCalls, 0);
  });

  test(
    'high-risk capability uses the local probe, not the method channel',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      var nativeCalls = 0;
      var localCalls = 0;
      messenger.setMockMethodCallHandler(_channel, (_) async {
        nativeCalls += 1;
        return _availableResponse;
      });

      final result = await ToolboxSecureSecretService(
        channel: _channel,
        localCapabilityProbe: () {
          localCalls += 1;
          return const ToolboxSecureSecretCapabilities(
            available: true,
            maximumUtf8Bytes: 64 * 1024,
          );
        },
      ).capabilities();

      expect(result.available, isTrue);
      expect(localCalls, 1);
      expect(nativeCalls, 0);
    },
  );
}

void _registerBoundaryReadinessTests() {
  test('boundary readiness completes before a high-risk local probe', () async {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    final synchronizationEpoch =
        SecureInputRuntime.requireNativeBoundarySynchronization();
    var localCalls = 0;
    final service = ToolboxSecureSecretService(
      channel: _channel,
      boundaryReadinessTimeout: const Duration(seconds: 1),
      localCapabilityProbe: () {
        localCalls += 1;
        return const ToolboxSecureSecretCapabilities(
          available: true,
          maximumUtf8Bytes: 64 * 1024,
        );
      },
    );

    final resultFuture = service.capabilities();
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 0);
    SecureInputRuntime.updateNativeSecurityBoundary(
      synchronizationEpoch: synchronizationEpoch,
      sensitiveSurfaceAllowed: true,
    );

    expect((await resultFuture).available, isTrue);
    expect(localCalls, 1);
  });

  test(
    'boundary denial blocks the high-risk local probe with diagnostics',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      final synchronizationEpoch =
          SecureInputRuntime.requireNativeBoundarySynchronization();
      SecureInputRuntime.updateNativeSecurityBoundary(
        synchronizationEpoch: synchronizationEpoch,
        sensitiveSurfaceAllowed: false,
      );
      var localCalls = 0;

      final result = await ToolboxSecureSecretService(
        channel: _channel,
        localCapabilityProbe: () {
          localCalls += 1;
          return const ToolboxSecureSecretCapabilities(
            available: true,
            maximumUtf8Bytes: 64 * 1024,
          );
        },
      ).capabilities();

      expect(result.available, isFalse);
      expect(localCalls, 0);
      expect(
        result.diagnostic?.reason,
        ToolboxSecureInputFailureReason.displayProtectionDenied,
      );
    },
  );
}

void _registerBoundaryEpochTest() {
  test(
    'stale boundary epochs cannot satisfy a newer readiness request',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      final firstEpoch =
          SecureInputRuntime.requireNativeBoundarySynchronization();
      final firstWait = SecureInputRuntime.waitForNativeBoundary();
      final secondEpoch =
          SecureInputRuntime.requireNativeBoundarySynchronization();

      expect(await firstWait, SecureInputBoundaryReadiness.denied);
      expect(
        SecureInputRuntime.updateNativeSecurityBoundary(
          synchronizationEpoch: firstEpoch,
          sensitiveSurfaceAllowed: true,
        ),
        isFalse,
      );
      expect(SecureInputRuntime.nativeSensitiveSurfaceAvailable, isFalse);
      expect(
        SecureInputRuntime.updateNativeSecurityBoundary(
          synchronizationEpoch: secondEpoch,
          sensitiveSurfaceAllowed: true,
        ),
        isTrue,
      );
      expect(
        await SecureInputRuntime.waitForNativeBoundary(),
        SecureInputBoundaryReadiness.ready,
      );
    },
  );
}

void _registerStandardDiagnosticTest(TestDefaultBinaryMessenger messenger) {
  test(
    'standard capability denial receives a sanitized actionable diagnostic',
    () async {
      installSecureInputModeForTesting(SecureInputMode.platformNative);
      messenger.setMockMethodCallHandler(
        _channel,
        (_) async => const {
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'available': false,
          'maxUtf8Bytes': 64 * 1024,
        },
      );

      final result = await ToolboxSecureSecretService(channel: _channel)
          .capabilities();

      expect(result.available, isFalse);
      expect(
        result.diagnostic?.reason,
        ToolboxSecureInputFailureReason.platformRejected,
      );
      expect(result.diagnostic?.operation, 'native_capabilities');
      expect(
        result.diagnostic?.recoveryAction,
        ToolboxSecureInputRecoveryAction.restartApplication,
      );
      expect(result.diagnostic?.nativeCode, isNull);
    },
  );
}

const _availableResponse = <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'available': true,
  'maxUtf8Bytes': 64 * 1024,
};
