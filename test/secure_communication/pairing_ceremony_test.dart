import 'package:cipher_vault_toolbox/src/core/security/communication_native_reference.dart';

import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/durable_pairing_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/platform/secure_communication_pairing_ceremony.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

const _channel = MethodChannel(
  'app.vocabulary.cipher_vault_toolbox/secure_communication_pairing',
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  final messenger =
      TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
  late ToolboxNativePromptInteractionCoordinator coordinator;
  late SecureCommunicationPlatformPairingCeremony ceremony;
  late List<String> calls;
  late Completer<Map<String, Object?>> response;
  setUp(() {
    coordinator = ToolboxNativePromptInteractionCoordinator();
    calls = [];
    response = Completer<Map<String, Object?>>();
    ceremony = SecureCommunicationPlatformPairingCeremony(
      SecureCommunicationDurablePairingUseCases(_UnusedPairingGateway()),
      revalidate: () async {},
      coordinator: coordinator,
    );
    messenger.setMockMethodCallHandler(_channel, (call) async {
      calls.add(call.method);
      if (call.method == 'confirm') return response.future;
      return null;
    });
  });
  tearDown(() {
    coordinator.dispose();
    messenger.setMockMethodCallHandler(_channel, null);
  });

  test('busy ceremony cannot cancel the current native prompt', () async {
    final current = coordinator.tryBegin(purpose: 'existing')!;
    await expectLater(
      _confirm(ceremony),
      throwsA(CommunicationOperationIssue.cancelled),
    );
    expect(coordinator.active, same(current));
    expect(calls, isEmpty);
  });

  test('hard background ends a pending native prompt without waiting for its reply', () async {
    final result = _confirm(ceremony);
    final rejected = expectLater(
      result,
      throwsA(CommunicationOperationIssue.cancelled),
    );
    await Future<void>.delayed(Duration.zero);
    expect(calls, ['confirm']);
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.hidden);
    await rejected.timeout(const Duration(seconds: 1));
    expect(coordinator.active, isNull);
    expect(calls, contains('cancel'));
    response.complete({'protocolVersion': 1, 'status': 'cancelled'});
    await Future<void>.delayed(Duration.zero);
  });

  test('soft focus loss preserves ownership until host adoption', () async {
    final result = _confirm(ceremony);
    var completed = false;
    final rejected = expectLater(
      result,
      throwsA(CommunicationOperationIssue.cancelled),
    ).then((_) => completed = true);
    await Future<void>.delayed(Duration.zero);
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    response.complete({'protocolVersion': 1, 'status': 'cancelled'});
    await Future<void>.delayed(const Duration(milliseconds: 10));
    expect(completed, isFalse);
    expect(
      coordinator.active?.phase,
      ToolboxNativePromptInteractionPhase.awaitingHostAdoption,
    );
    coordinator.updateLifecycle(ToolboxNativePromptHostLifecycle.resumed);
    coordinator.updateViewFocused(true);
    await rejected;
    expect(coordinator.active, isNull);
  });
}

Future<SecureCommunicationPairingConfirmation> _confirm(
  SecureCommunicationPlatformPairingCeremony ceremony,
) => ceremony.confirm(
  localInvitation: _Invitation(),
  peerInvitation: _Invitation(),
  currentSlot: () => 20,
);

class _Invitation
    implements
        SecureCommunicationDurableInvitationHandle,
        NativeSecureCommunicationDurablePairingHandle {
  @override
  CommunicationNativeReference get nativeReference =>
      CommunicationNativeReference(() => 1);
  @override
  void dispose() {}
  @override
  SecureCommunicationDurablePairingFacts get facts =>
      throw UnimplementedError();
}

class _UnusedPairingGateway
    implements SecureCommunicationDurablePairingGateway {
  @override
  dynamic noSuchMethod(Invocation invocation) =>
      throw StateError('Cancelled ceremony accessed pairing facts.');
}
