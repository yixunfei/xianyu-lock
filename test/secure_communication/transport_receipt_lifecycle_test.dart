import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

void main() {
  _invalidReceipts();
  _crossOperationOwnership();
  _cancelledReceipts();
}

final _capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));

Future<TransportDispatchReceipt> _send(
  SecureTransportRegistry registry,
  SecureTransportKind kind, {
  void Function(String)? onStarted,
}) => registry.sendExact(
  capsule: kind == SecureTransportKind.lan
      ? _capsule
      : OpaqueDeliveryCapsule(Uint8List.fromList([4, 5])),
  selection: SecureTransportSelection(kind: kind, explicitUserChoice: true),
  totalTimeout: const Duration(seconds: 1),
  idleTimeout: const Duration(milliseconds: 500),
  onOperationStarted: onStarted,
);

void _invalidReceipts() {
  for (final status in SecureTransportReceiptStatus.values.skip(1)) {
    test('registry rejects $status and releases capsule ownership', () async {
      final adapter = _Adapter(SecureTransportKind.lan, 'owned')
        ..status = status;
      final registry = SecureTransportRegistry([adapter]);
      await expectLater(_send(registry, adapter.kind), throwsStateError);
      expect(adapter.cancelled, ['owned']);
      adapter.status = SecureTransportReceiptStatus.transportAccepted;
      expect((await _send(registry, adapter.kind)).accepted, isTrue);
    });
  }

  test(
    'invalid receipt cleanup is bounded even when adapter abort hangs',
    () async {
      final abort = Completer<void>();
      final adapter = _Adapter(SecureTransportKind.lan, 'owned')
        ..returnedId = 'forged'
        ..abort = abort;
      final registry = SecureTransportRegistry([adapter]);
      await expectLater(
        _send(registry, adapter.kind).timeout(const Duration(seconds: 1)),
        throwsStateError,
      );
      expect(adapter.cancelled, ['owned']);
      expect((await registry.capabilities()).single.usable, isFalse);
      await expectLater(
        _send(registry, adapter.kind),
        throwsA(CommunicationOperationIssue.transportUnavailable),
      );
      abort.completeError(StateError('late cleanup failure'));
    },
  );
}

void _crossOperationOwnership() {
  test('forged receipt cannot cancel another active dispatch', () async {
    final first = _Adapter(SecureTransportKind.lan, 'first')
      ..sendBarrier = Completer<void>();
    final second = _Adapter(SecureTransportKind.ble, 'second')
      ..returnedId = 'first';
    final registry = SecureTransportRegistry([first, second]);
    final ready = Completer<void>();
    final pending = _send(
      registry,
      first.kind,
      onStarted: (_) => ready.complete(),
    );
    await ready.future;
    await expectLater(_send(registry, second.kind), throwsStateError);
    expect(second.cancelled, ['second']);
    expect(first.cancelled, isEmpty);
    first.sendBarrier!.complete();
    expect((await pending).operationId, 'first');
  });
}

void _cancelledReceipts() {
  test(
    'late accepted receipt after registry cancellation stays cancelled',
    () async {
      final adapter = _Adapter(SecureTransportKind.lan, 'owned')
        ..sendBarrier = Completer<void>();
      final registry = SecureTransportRegistry([adapter]);
      final ready = Completer<void>();
      final pending = _send(
        registry,
        adapter.kind,
        onStarted: (_) => ready.complete(),
      );
      final failure = expectLater(
        pending,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await ready.future;
      await registry.cancel('owned');
      adapter.sendBarrier!.complete();
      await failure;
    },
  );
}

final class _Adapter
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  _Adapter(this.kind, this.id);
  @override
  final SecureTransportKind kind;
  final String id;
  String? returnedId;
  Completer<void>? abort;
  Completer<void>? sendBarrier;
  final cancelled = <String>[];
  SecureTransportReceiptStatus status =
      SecureTransportReceiptStatus.transportAccepted;

  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) => id;
  @override
  Future<SecureTransportCapability> capability() async =>
      SecureTransportCapability(
        kind: kind,
        state: SecureCapabilityState.supported,
        reasonCode: 'host_oracle',
        maxBytes: 1024,
      );
  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    await sendBarrier?.future;
    return TransportDispatchReceipt(
      operationId: returnedId ?? id,
      transport: kind,
      accepted: true,
      capsuleDigest: capsule.sha256Digest,
      capsuleLength: capsule.byteLength,
      status: status,
    );
  }

  @override
  Future<void> cancel(String operationId) async {
    cancelled.add(operationId);
    await abort?.future;
  }

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream.empty();
}
