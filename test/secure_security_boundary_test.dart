import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/secure_input/high_risk_session_policy.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_runtime.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_security_boundary.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/secure_input_runtime_test_support.dart';

const MethodChannel _channel = MethodChannel('test/security-boundary');

void main() {
  test('navigation retention admits only opted-in ordinary soft host loss', () {
    for (final enabled in [false, true]) {
      for (final kind in SecureSecurityBoundaryKind.values) {
        for (final failure in SecureSecurityBoundaryFailure.values) {
          final state = SecureSecurityBoundaryState(
            generation: 1,
            sensitiveSurfaceAllowed: false,
            kind: kind,
            failure: failure,
            nativeCode: null,
          );
          expect(
            retainNonSensitiveContextForBoundary(state, enabled: enabled),
            enabled &&
                kind == SecureSecurityBoundaryKind.soft &&
                failure == SecureSecurityBoundaryFailure.hostInactive,
          );
        }
      }
    }
  });

  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    resetSecureInputRuntimeForTesting();
    ControlledExternalOperationRegistry.resetForTesting();
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null);
  });
  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, null);
    resetSecureInputRuntimeForTesting();
    ControlledExternalOperationRegistry.resetForTesting();
  });
  _registerMainPart1();
  _registerMainPart2();
  _registerMainPart3();
  _registerMainPart4();
  _registerMainPart5();
  _registerMainPart6();
  _registerMainPart7();
  _registerNativeBlurTests();
  _registerHardBoundaryCancelsPicker();
  _registerUnrelatedLeaseCannotInheritDeferredBlur();
}

void _registerNativeBlurTests() {
  test(
    'a newer denied generation ends the picker even without a resume event',
    () async {
      final picker = ToolboxPickerInteractionCoordinator();
      addTearDown(picker.dispose);
      final boundaries = <SecureSecurityBoundaryState>[];
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: boundaries.add,
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            _channel,
            (_) async => _state(generation: 0, allowed: true),
          );
      await controller.start(highRiskMode: true);
      final interaction = picker.begin(purpose: 'file');
      for (final generation in [1, 2]) {
        await _sendBoundary(
          generation: generation,
          allowed: false,
          kind: SecureSecurityBoundaryKind.soft,
        );
      }
      expect(interaction.isCancelled, isTrue);
      expect(boundaries.single.generation, 2);
    },
  );
  test(
    'late configuration snapshot cannot reopen a denied generation',
    () async {
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final reply = Completer<Object?>();
      final configureStarted = Completer<void>();
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (_) {
            configureStarted.complete();
            return reply.future;
          });
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: (_) {},
      );
      addTearDown(controller.dispose);
      final start = controller.start(highRiskMode: true);
      await configureStarted.future;
      await _sendBoundary(generation: 1, allowed: false);
      reply.complete(_state(generation: 1, allowed: true));
      await start;
      expect(SecureInputRuntime.nativeSensitiveSurfaceAvailable, isFalse);
    },
  );
  test(
    'one picker cannot defer a second native-only blur after recovery',
    () async {
      final picker = ToolboxPickerInteractionCoordinator();
      addTearDown(picker.dispose);
      final boundaries = <SecureSecurityBoundaryState>[];
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: boundaries.add,
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            _channel,
            (_) async => _state(generation: 0, allowed: true),
          );
      await controller.start(highRiskMode: true);
      final interaction = picker.begin(purpose: 'select-file');
      await _sendBoundary(
        generation: 1,
        allowed: false,
        kind: SecureSecurityBoundaryKind.soft,
      );
      expect(boundaries, isEmpty);
      await _sendBoundary(
        generation: 1,
        allowed: true,
        kind: SecureSecurityBoundaryKind.none,
      );
      await _sendBoundary(
        generation: 2,
        allowed: false,
        kind: SecureSecurityBoundaryKind.soft,
      );
      expect(interaction.isCancelled, isTrue);
      expect(boundaries.single.generation, 2);
    },
  );
}

void _registerUnrelatedLeaseCannotInheritDeferredBlur() {
  test('a new lease cannot extend an already deferred host blur', () async {
    final boundaries = <SecureSecurityBoundaryState>[];
    final controller = SecureSecurityBoundaryController(
      channel: _channel,
      onBoundary: boundaries.add,
    );
    addTearDown(controller.dispose);
    var nativeState = _state(generation: 0, allowed: true);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (_) async => nativeState);
    await controller.start(highRiskMode: true);
    final first = ControlledExternalOperationRegistry.acquire(
      purpose: 'first-picker',
    );
    nativeState = _state(
      generation: 1,
      allowed: false,
      kind: SecureSecurityBoundaryKind.soft,
    );
    await _sendBoundary(
      generation: 1,
      allowed: false,
      kind: SecureSecurityBoundaryKind.soft,
    );
    final other = ControlledExternalOperationRegistry.acquire(
      purpose: 'unrelated-picker',
    );
    addTearDown(other.release);
    first.release();
    await Future<void>.delayed(Duration.zero);

    expect(other.isActive, isTrue);
    expect(boundaries.single.kind, SecureSecurityBoundaryKind.soft);
  });
}

void _registerHardBoundaryCancelsPicker() {
  for (final allowsSoftBlur in [true, false]) {
    test(
      'native boundary revokes a pending picker, soft allowance $allowsSoftBlur',
      () async {
        final picker = ToolboxPickerInteractionCoordinator(
          allowHostSuspensionWhilePickerOwnsUi: true,
          allowsNativeHostBlur: allowsSoftBlur,
        );
        final controller = SecureSecurityBoundaryController(
          channel: _channel,
          onBoundary: (_) => expect(picker.active, isNull),
        );
        addTearDown(picker.dispose);
        addTearDown(controller.dispose);
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
            .setMockMethodCallHandler(
              _channel,
              (_) async => _state(generation: 0, allowed: true),
            );
        await controller.start(highRiskMode: false);
        final interaction = picker.begin(purpose: 'key-import');
        await _sendBoundary(
          generation: 1,
          allowed: false,
          kind: SecureSecurityBoundaryKind.soft,
        );
        if (allowsSoftBlur) {
          expect(picker.active, same(interaction));
          await _sendBoundary(generation: 1, allowed: false);
        }

        expect(interaction.isCancelled, isTrue);
        expect(picker.markPickerReturned(interaction), isFalse);
        expect(
          ControlledExternalOperationRegistry.hasActiveOperations,
          isFalse,
        );
      },
    );
  }
}

Map<String, Object?> _state({
  required int generation,
  required bool allowed,
  SecureSecurityBoundaryKind kind = SecureSecurityBoundaryKind.none,
  SecureSecurityBoundaryFailure? failure,
  int? nativeCode,
}) => <String, Object?>{
  'protocolVersion': toolboxSecureSecretProtocolVersion,
  'generation': generation,
  'sensitiveSurfaceAllowed': allowed,
  'boundaryKind': kind.name,
  'failureReason':
      (failure ??
              (allowed
                  ? SecureSecurityBoundaryFailure.none
                  : SecureSecurityBoundaryFailure.hostInactive))
          .name,
  'nativeCode': nativeCode,
};

Future<void> _sendBoundary({
  required int generation,
  required bool allowed,
  SecureSecurityBoundaryKind kind = SecureSecurityBoundaryKind.hard,
  SecureSecurityBoundaryFailure? failure,
  int? nativeCode,
}) => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
    .handlePlatformMessage(
      _channel.name,
      const StandardMethodCodec().encodeMethodCall(
        MethodCall(secureSecurityBoundaryEventMethod, <String, Object?>{
          'protocolVersion': toolboxSecureSecretProtocolVersion,
          'generation': generation,
          'sensitiveSurfaceAllowed': allowed,
          'boundaryKind': kind.name,
          'failureReason':
              (failure ??
                      (allowed
                          ? SecureSecurityBoundaryFailure.none
                          : SecureSecurityBoundaryFailure.hostInactive))
                  .name,
          'nativeCode': nativeCode,
        }),
      ),
      (_) {},
    );

void _registerMainPart1() {
  test(
    'configuration replays a missed boundary and ignores an older event',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final boundaries = <SecureSecurityBoundaryState>[];
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: boundaries.add,
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (call) async {
            expect(call.method, configureSecureSecurityBoundaryMethod);
            expect(call.arguments, <String, Object?>{
              'protocolVersion': toolboxSecureSecretProtocolVersion,
              'highRiskMode': true,
            });
            return _state(generation: 4, allowed: true);
          });

      await controller.start(highRiskMode: true);
      expect(boundaries, hasLength(1));
      expect(boundaries.single.generation, 4);
      expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);

      await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .handlePlatformMessage(
            _channel.name,
            const StandardMethodCodec().encodeMethodCall(
              MethodCall(secureSecurityBoundaryEventMethod, <String, Object?>{
                'protocolVersion': toolboxSecureSecretProtocolVersion,
                'generation': 3,
                'sensitiveSurfaceAllowed': false,
                'boundaryKind': 'hard',
                'failureReason': 'hostInactive',
                'nativeCode': null,
              }),
            ),
            (_) {},
          );

      expect(boundaries, hasLength(1));
      expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
    },
  );
}

void _registerMainPart2() {
  test('new boundary event invalidates high-risk sensitive surfaces', () async {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    SecureInputRuntime.requireNativeBoundarySynchronization();
    final boundaries = <SecureSecurityBoundaryState>[];
    final controller = SecureSecurityBoundaryController(
      channel: _channel,
      onBoundary: boundaries.add,
    );
    addTearDown(controller.dispose);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          _channel,
          (_) async => _state(generation: 0, allowed: true),
        );
    await controller.start(highRiskMode: true);
    expect(boundaries, isEmpty);

    await TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .handlePlatformMessage(
          _channel.name,
          const StandardMethodCodec().encodeMethodCall(
            MethodCall(secureSecurityBoundaryEventMethod, <String, Object?>{
              'protocolVersion': toolboxSecureSecretProtocolVersion,
              'generation': 1,
              'sensitiveSurfaceAllowed': false,
              'boundaryKind': 'hard',
              'failureReason': 'hostInactive',
              'nativeCode': null,
            }),
          ),
          (_) {},
        );

    expect(boundaries, hasLength(1));
    expect(boundaries.single.generation, 1);
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isFalse);
    expect(SecureInputRuntime.blocked, isFalse);

    await _sendBoundary(generation: 1, allowed: false);
    expect(boundaries, hasLength(1));

    await _sendBoundary(generation: 1, allowed: true);
    expect(boundaries, hasLength(1));
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
  });

  test('malformed configuration fails closed', () async {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    SecureInputRuntime.requireNativeBoundarySynchronization();
    final boundaries = <SecureSecurityBoundaryState>[];
    final controller = SecureSecurityBoundaryController(
      channel: _channel,
      onBoundary: boundaries.add,
    );
    addTearDown(controller.dispose);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(_channel, (_) async => <String, Object?>{});

    await controller.start(highRiskMode: true);

    expect(boundaries, hasLength(1));
    expect(boundaries.single.sensitiveSurfaceAllowed, isFalse);
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isFalse);
  });
}

void _registerMainPart3() {
  test(
    'native boundary denial preserves a safe actionable diagnostic',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: (_) {},
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            _channel,
            (_) async => _state(
              generation: 0,
              allowed: false,
              kind: SecureSecurityBoundaryKind.hard,
              failure: SecureSecurityBoundaryFailure.nativeCoreIntegrity,
              nativeCode: 577,
            ),
          );

      await controller.start(highRiskMode: true);

      final diagnostic = SecureInputRuntime.nativeBoundaryDiagnostic;
      expect(
        diagnostic?.reason,
        ToolboxSecureInputFailureReason.nativeCoreUnavailable,
      );
      expect(diagnostic?.operation, 'native_core_integrity');
      expect(
        diagnostic?.recoveryAction,
        ToolboxSecureInputRecoveryAction.repairInstallation,
      );
      expect(diagnostic?.nativeCode, 577);
    },
  );

  test(
    'standard mode remains available when native high-risk surface is denied',
    () async {
      installSecureInputModeForTesting(SecureInputMode.platformNative);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: (_) {},
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            _channel,
            (_) async => _state(generation: 1, allowed: false),
          );

      await controller.start(highRiskMode: false);

      expect(HighRiskSessionPolicy.enabled, isFalse);
      expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
    },
  );
}

void _registerMainPart4() {
  test('controlled soft boundary is cleared when the host recovers', () async {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    SecureInputRuntime.requireNativeBoundarySynchronization();
    final boundaries = <SecureSecurityBoundaryState>[];
    final controller = SecureSecurityBoundaryController(
      channel: _channel,
      onBoundary: boundaries.add,
    );
    addTearDown(controller.dispose);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          _channel,
          (_) async => _state(generation: 0, allowed: true),
        );
    await controller.start(highRiskMode: true);
    final lease = ControlledExternalOperationRegistry.acquire(
      purpose: 'test-picker',
    );

    await _sendBoundary(
      generation: 1,
      allowed: false,
      kind: SecureSecurityBoundaryKind.soft,
    );
    expect(boundaries, isEmpty);
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isFalse);

    await _sendBoundary(
      generation: 1,
      allowed: true,
      kind: SecureSecurityBoundaryKind.none,
    );
    lease.release();
    await Future<void>.delayed(Duration.zero);

    expect(boundaries, isEmpty);
    expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
  });
}

void _registerMainPart5() {
  test(
    'last overlapping lease release compensates an unrecovered boundary',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final boundaries = <SecureSecurityBoundaryState>[];
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: boundaries.add,
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(
            _channel,
            (_) async => _state(generation: 0, allowed: true),
          );
      await controller.start(highRiskMode: true);
      final first = ControlledExternalOperationRegistry.acquire(
        purpose: 'first-picker',
      );
      final second = ControlledExternalOperationRegistry.acquire(
        purpose: 'second-picker',
      );
      await _sendBoundary(
        generation: 1,
        allowed: false,
        kind: SecureSecurityBoundaryKind.soft,
      );

      first.release();
      await Future<void>.delayed(Duration.zero);
      expect(boundaries, isEmpty);

      second.release();
      await Future<void>.delayed(Duration.zero);
      expect(boundaries, hasLength(1));
      expect(boundaries.single.kind, SecureSecurityBoundaryKind.soft);
    },
  );
}

void _registerMainPart6() {
  test(
    'late recovery event wins over an older boundary reconciliation response',
    () async {
      installSecureInputModeForTesting(SecureInputMode.flutterSecure);
      SecureInputRuntime.requireNativeBoundarySynchronization();
      final boundaries = <SecureSecurityBoundaryState>[];
      final reconciliationResponse = Completer<Object?>();
      var configureCalls = 0;
      final controller = SecureSecurityBoundaryController(
        channel: _channel,
        onBoundary: boundaries.add,
      );
      addTearDown(controller.dispose);
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(_channel, (call) async {
            configureCalls += 1;
            if (configureCalls == 1) {
              return _state(generation: 0, allowed: true);
            }
            return reconciliationResponse.future;
          });
      await controller.start(highRiskMode: true);
      final lease = ControlledExternalOperationRegistry.acquire(
        purpose: 'late-recovery-picker',
      );
      await _sendBoundary(
        generation: 1,
        allowed: false,
        kind: SecureSecurityBoundaryKind.soft,
      );

      lease.release();
      await Future<void>.delayed(Duration.zero);
      expect(configureCalls, 2);
      expect(boundaries, isEmpty);

      await _sendBoundary(
        generation: 1,
        allowed: true,
        kind: SecureSecurityBoundaryKind.none,
      );
      reconciliationResponse.complete(
        _state(
          generation: 1,
          allowed: false,
          kind: SecureSecurityBoundaryKind.soft,
        ),
      );
      await Future<void>.delayed(Duration.zero);

      expect(boundaries, isEmpty);
      expect(HighRiskSessionPolicy.canUseSensitiveSurface, isTrue);
    },
  );
}

void _registerMainPart7() {
  test('hard boundary ignores an active external-operation lease', () async {
    installSecureInputModeForTesting(SecureInputMode.flutterSecure);
    SecureInputRuntime.requireNativeBoundarySynchronization();
    final boundaries = <SecureSecurityBoundaryState>[];
    final controller = SecureSecurityBoundaryController(
      channel: _channel,
      onBoundary: boundaries.add,
    );
    addTearDown(controller.dispose);
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          _channel,
          (_) async => _state(generation: 0, allowed: true),
        );
    await controller.start(highRiskMode: true);
    final lease = ControlledExternalOperationRegistry.acquire(
      purpose: 'test-picker',
    );

    await _sendBoundary(
      generation: 1,
      allowed: false,
      kind: SecureSecurityBoundaryKind.hard,
    );

    expect(boundaries, hasLength(1));
    expect(boundaries.single.kind, SecureSecurityBoundaryKind.hard);
    lease.release();
  });
}
