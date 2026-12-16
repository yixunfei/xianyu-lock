import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_secret.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_window_focus_recovery.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const _channel = MethodChannel('test/secure-secret-prompt-interaction');
const _prompt = ToolboxSecureSecretPrompt(
  title: 'Credential',
  message: 'Enter a test credential.',
  confirmLabel: 'OK',
  cancelLabel: 'Cancel',
  invalidLabel: 'Invalid',
  maximumUtf8Bytes: 1024,
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  tearDown(() {
    resetSecureInputRuntimeForTesting();
    _messenger.setMockMethodCallHandler(_channel, null);
  });
  _registerPromptAdoptionTests();
  _registerPromptStartRecoveryTests();
}

void _registerPromptAdoptionTests() {
  test('service adopts a returned result only after host recovery', () async {
    final response = Completer<Object?>();
    final invoked = Completer<void>();
    _messenger.setMockMethodCallHandler(_channel, (_) {
      invoked.complete();
      return response.future;
    });
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final service = ToolboxSecureSecretService(
      channel: _channel,
      promptInteractionCoordinator: coordinator,
    );
    installPlatformSecureInputServiceForTesting(service);

    final resultFuture = service.promptCredential(_prompt);
    await invoked.future;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    response.complete(_unavailableResponse());
    var completed = false;
    resultFuture.whenComplete(() => completed = true);
    await Future<void>.delayed(Duration.zero);
    expect(completed, isFalse);

    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(completed, isFalse);
    coordinator.updateViewFocused(true);

    final result = await resultFuture;
    expect(result.status, ToolboxSecureSecretStatus.unavailable);
  });

  test('service rejects a result that returns after a hard boundary', () async {
    final response = Completer<Object?>();
    final invoked = Completer<void>();
    _messenger.setMockMethodCallHandler(_channel, (_) {
      invoked.complete();
      return response.future;
    });
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final service = ToolboxSecureSecretService(
      channel: _channel,
      promptInteractionCoordinator: coordinator,
    );
    installPlatformSecureInputServiceForTesting(service);

    final resultFuture = service.promptCredential(_prompt);
    await invoked.future;
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
    response.complete(_unavailableResponse());

    final result = await resultFuture;
    expect(result.status, ToolboxSecureSecretStatus.cancelled);
  });

  test('queued Windows focus events stay inside the prompt boundary', () async {
    final response = Completer<Object?>();
    final invoked = Completer<void>();
    _messenger.setMockMethodCallHandler(_channel, (_) {
      invoked.complete();
      return response.future;
    });
    final coordinator = ToolboxNativePromptInteractionCoordinator();
    addTearDown(coordinator.dispose);
    final service = ToolboxSecureSecretService(
      channel: _channel,
      promptInteractionCoordinator: coordinator,
    );
    installPlatformSecureInputServiceForTesting(service);

    final resultFuture = service.promptCredential(_prompt);
    await invoked.future;
    response.complete(_unavailableResponse());
    scheduleMicrotask(() {
      coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
      coordinator.updateViewFocused(false);
    });

    var completed = false;
    resultFuture.whenComplete(() => completed = true);
    await Future<void>.delayed(Duration.zero);
    expect(completed, isFalse);
    expect(isControlledNativePromptSoftBoundary(coordinator.active), isTrue);

    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
    coordinator.updateViewFocused(true);
    final result = await resultFuture;
    expect(result.status, ToolboxSecureSecretStatus.unavailable);
  });
}

void _registerPromptStartRecoveryTests() {
  test(
    'service repairs a missing Windows focus event before prompting',
    () async {
      var invocationCount = 0;
      _messenger.setMockMethodCallHandler(_channel, (_) async {
        invocationCount += 1;
        return _unavailableResponse();
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      final focusRecovery = _FakeWindowFocusRecovery(result: true);
      addTearDown(coordinator.dispose);
      coordinator.updateViewFocused(false);
      final service = ToolboxSecureSecretService(
        channel: _channel,
        promptInteractionCoordinator: coordinator,
        windowFocusRecovery: focusRecovery,
      );
      installPlatformSecureInputServiceForTesting(service);

      final result = await service.promptCredential(_prompt);

      expect(result.status, ToolboxSecureSecretStatus.unavailable);
      expect(focusRecovery.calls, 1);
      expect(invocationCount, 1);
      expect(coordinator.hostReady, isTrue);
      expect(coordinator.active, isNull);
    },
  );

  test(
    'service fails unavailable when Windows focus cannot be confirmed',
    () async {
      var invocationCount = 0;
      _messenger.setMockMethodCallHandler(_channel, (_) async {
        invocationCount += 1;
        return _unavailableResponse();
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      final focusRecovery = _FakeWindowFocusRecovery(result: false);
      addTearDown(coordinator.dispose);
      coordinator.updateViewFocused(false);
      final service = ToolboxSecureSecretService(
        channel: _channel,
        promptInteractionCoordinator: coordinator,
        windowFocusRecovery: focusRecovery,
      );
      installPlatformSecureInputServiceForTesting(service);

      final result = await service.promptCredential(_prompt);

      expect(result.status, ToolboxSecureSecretStatus.unavailable);
      expect(focusRecovery.calls, 1);
      expect(invocationCount, 0);
      expect(coordinator.hostReady, isFalse);
    },
  );

  test(
    'service reports busy without recovering focus for an active prompt',
    () async {
      var invocationCount = 0;
      _messenger.setMockMethodCallHandler(_channel, (_) async {
        invocationCount += 1;
        return _unavailableResponse();
      });
      final coordinator = ToolboxNativePromptInteractionCoordinator();
      final focusRecovery = _FakeWindowFocusRecovery(result: true);
      addTearDown(coordinator.dispose);
      final active = coordinator.tryBegin(purpose: 'existing-prompt')!;
      final service = ToolboxSecureSecretService(
        channel: _channel,
        promptInteractionCoordinator: coordinator,
        windowFocusRecovery: focusRecovery,
      );
      installPlatformSecureInputServiceForTesting(service);

      final result = await service.promptCredential(_prompt);

      expect(result.status, ToolboxSecureSecretStatus.busy);
      expect(focusRecovery.calls, 0);
      expect(invocationCount, 0);
      coordinator.cancel(active);
    },
  );
}

TestDefaultBinaryMessenger get _messenger =>
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;

final class _FakeWindowFocusRecovery implements ToolboxWindowFocusRecovery {
  _FakeWindowFocusRecovery({required this.result});

  final bool result;
  int calls = 0;

  @override
  Future<bool> restoreAndConfirmForeground() async {
    calls += 1;
    return result;
  }
}

Map<String, Object?> _unavailableResponse() => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'status': 'unavailable',
  'handle': null,
  'utf16Length': null,
  'protection': null,
  'nativeCode': null,
};
