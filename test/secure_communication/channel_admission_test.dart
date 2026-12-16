import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';

import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_platform_channel.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

import 'channel_session_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _registerAdmittedRebindingTest();
  test(
    'cancelled capability lookup cannot initiate a transport send',
    () async {
      final adapter = _DelayedProbe();
      final registry = SecureTransportRegistry([adapter]);
      var current = true;
      final pending = registry.sendExact(
        capsule: OpaqueDeliveryCapsule(channelArtifact().encode()),
        selection: channelMailboxSelection,
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
        isCurrent: () => current,
      );
      final failure = expectLater(
        pending,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      current = false;
      adapter.probe.complete(
        const SecureTransportCapability(
          kind: SecureTransportKind.mailbox,
          state: SecureCapabilityState.supported,
          reasonCode: 'test_ready',
          maxBytes: 768 * 1024,
        ),
      );
      await failure;
      expect(adapter.sends, 0);
    },
  );

  test('BLE configuration preserves unverified native evidence and refuses sending', () async {
    const channel = MethodChannel(
      MethodChannelSecureBlePlatformAdapter.channelName,
    );
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    var sends = 0;
    messenger.setMockMethodCallHandler(channel, (call) async {
      if (call.method == 'sendFrames') sends++;
      return {
        'protocolVersion': 1,
        'state': 'unverified',
        'reasonCode': 'android_ble_backend_ready_peer_gate',
        'maxBytes': 491520,
      };
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));
    final session = channelSession();
    addTearDown(session.dispose);
    await session.configureBle('01:23:45:67:89:AB');
    final capability = session.capabilities.singleWhere(
      (value) => value.kind == SecureTransportKind.ble,
    );
    expect(capability.state, SecureCapabilityState.unverified);
    expect(capability.usable, isFalse);
    await expectLater(
      session.send(
        artifact: channelArtifact(),
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.ble,
          explicitUserChoice: true,
        ),
      ),
      throwsA(CommunicationOperationIssue.transportUnavailable),
    );
    expect(sends, 0);
  });
}

final class _DelayedProbe implements SecureTransportAdapter {
  final probe = Completer<SecureTransportCapability>();
  int sends = 0;
  @override
  SecureTransportKind get kind => SecureTransportKind.mailbox;
  @override
  Future<SecureTransportCapability> capability() => probe.future;
  @override
  Future<void> cancel(String id) async {}
  @override
  Stream<SecureTransportProgress> watchProgress(String id) =>
      const Stream.empty();
  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    sends++;
    throw StateError('Cancelled operation reached the sender');
  }
}

void _registerAdmittedRebindingTest() {
  test(
    'admitted transport rebinding installs and then closes replaced adapters',
    () async {
      final session = channelSession();
      addTearDown(session.dispose);
      final first = _ClosableDirectAdapter();
      await session.bindAdmittedTransports(
        directAdapter: first,
        relayAdapter: null,
      );
      final installed = session.capabilities.singleWhere(
        (value) => value.kind == SecureTransportKind.direct,
      );
      expect(installed.kind, SecureTransportKind.direct);
      expect(installed.maxBytes, greaterThan(0));

      await session.bindAdmittedTransports(
        directAdapter: null,
        relayAdapter: null,
      );
      expect(
        (await first.capability()).state,
        SecureCapabilityState.unavailable,
      );
    },
  );
}

final class _ClosableDirectAdapter
    implements SecureTransportAdapter, SecureTransportClosable {
  bool closed = false;

  @override
  SecureTransportKind get kind => SecureTransportKind.direct;

  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: closed
            ? SecureCapabilityState.unavailable
            : SecureCapabilityState.supported,
        reasonCode: closed ? 'test_closed' : 'test_ready',
        maxBytes: closed ? 0 : 768 * 1024,
      );

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async => throw StateError('Lifecycle fixture cannot send.');

  @override
  Future<void> cancel(String operationId) async {}

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream.empty();

  @override
  Future<void> close() async {
    closed = true;
  }
}
