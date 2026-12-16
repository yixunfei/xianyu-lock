import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_ble_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

import 'transport_lifecycle_support.dart';

void main() {
  _lanCancellationIsolation();
  _progressBounds();
  _timeouts();
  _unconfirmedAbort();
  _bleCancellation();
  _registryCapacity();
}

final _capsule = OpaqueDeliveryCapsule(Uint8List.fromList(List.filled(100, 7)));
const _selection = SecureTransportSelection(
  kind: SecureTransportKind.lan,
  explicitUserChoice: true,
);

Future<TransportDispatchReceipt> _send(
  SecureLanTransportAdapter adapter, {
  Duration idle = const Duration(milliseconds: 80),
  Duration total = const Duration(seconds: 2),
}) => adapter.sendExact(
  capsule: _capsule,
  selection: _selection,
  totalTimeout: total,
  idleTimeout: idle,
);

void _lanCancellationIsolation() {
  test(
    'cancel removes old watchdog and paused listeners cannot retain ownership',
    () async {
      final endpoint = ControlledLanEndpoint();
      final adapter = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final id = adapter.operationIdFor(_capsule);
      final first = _send(adapter);
      final failure = expectLater(
        first,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      final listener = adapter.watchProgress(id).listen((_) {});
      listener.pause();
      await adapter.cancel(id);
      await failure.timeout(const Duration(seconds: 1));
      final nextId = adapter.operationIdFor(_capsule);
      expect(nextId, isNot(id));
      final next = _send(adapter, idle: const Duration(seconds: 1));
      endpoint.progress.first(1000);
      endpoint.sends.first.complete();
      await Future<void>.delayed(const Duration(milliseconds: 160));
      expect(endpoint.cancellations, 1);
      endpoint.sends.last.complete();
      expect((await next).accepted, isTrue);
      expect(endpoint.payloads.last, orderedEquals(endpoint.payloads.first));
      await listener.cancel();
    },
  );

  test(
    'one endpoint rejects concurrent sends before touching native state',
    () async {
      final endpoint = ControlledLanEndpoint();
      final adapter = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final first = _send(adapter);
      await expectLater(_send(adapter), throwsStateError);
      expect(endpoint.sends, hasLength(1));
      endpoint.sends.single.complete();
      expect((await first).accepted, isTrue);
    },
  );
}

void _progressBounds() {
  for (final invalid in [-1, 101, 9]) {
    test('LAN rejects invalid or regressing progress $invalid', () async {
      final endpoint = ControlledLanEndpoint();
      final adapter = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final pending = _send(adapter);
      final result = expectLater(pending, throwsStateError);
      endpoint.progress.single(10);
      endpoint.progress.single(invalid);
      await result;
      expect(endpoint.cancellations, 1);
      endpoint.sends.single.complete();
    });
  }
}

void _timeouts() {
  test(
    'repeated zero progress does not renew idle and abort runs once',
    () async {
      final endpoint = ControlledLanEndpoint();
      final adapter = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final pending = _send(adapter);
      final timer = Timer.periodic(
        const Duration(milliseconds: 10),
        (_) => endpoint.progress.single(0),
      );
      try {
        await expectLater(
          pending,
          throwsA(
            isA<TimeoutException>().having(
              (e) => e.message,
              'code',
              'idle_timeout',
            ),
          ),
        );
        await Future<void>.delayed(const Duration(milliseconds: 100));
        expect(endpoint.cancellations, 1);
        endpoint.sends.single.complete();
      } finally {
        timer.cancel();
      }
    },
  );

  test('real progress cannot extend total timeout and total expiry aborts native send', () async {
    final endpoint = ControlledLanEndpoint();
    final adapter = SecureLanTransportAdapter(
      endpoint: endpoint,
      peerCode: 'peer',
    );
    final pending = _send(
      adapter,
      total: const Duration(milliseconds: 180),
      idle: const Duration(milliseconds: 100),
    );
    var bytes = 0;
    final timer = Timer.periodic(
      const Duration(milliseconds: 20),
      (_) => endpoint.progress.single(++bytes),
    );
    try {
      await expectLater(
        pending,
        throwsA(
          isA<TimeoutException>().having(
            (e) => e.message,
            'code',
            'total_timeout',
          ),
        ),
      );
      expect(endpoint.cancellations, 1);
      endpoint.sends.single.complete();
    } finally {
      timer.cancel();
    }
  });
}

void _unconfirmedAbort() {
  test('unconfirmed abort is bounded, consumes late errors and quarantines endpoint', () async {
    final never = Completer<void>();
    final endpoint = ControlledLanEndpoint()..abort = () => never.future;
    final adapter = SecureLanTransportAdapter(
      endpoint: endpoint,
      peerCode: 'peer',
    );
    final id = adapter.operationIdFor(_capsule);
    final pending = _send(adapter);
    final failure = expectLater(
      pending,
      throwsA(isA<SecureTransportIndeterminateException>()),
    );
    await adapter.cancel(id).timeout(const Duration(seconds: 1));
    await failure;
    expect((await adapter.capability()).usable, isFalse);
    await expectLater(_send(adapter), throwsStateError);
    never.completeError(StateError('late abort failure'));
    endpoint.sends.single.completeError(StateError('late send failure'));
  });
}

void _bleCancellation() {
  test(
    'BLE cancel during probe never starts frames after probe resolves',
    () async {
      final backend = ControlledBleBackend()
        ..probe = Completer<SecureTransportCapability>();
      final adapter = SecureBleTransportAdapter(
        backend: backend,
        admissionState: SecureCapabilityState.supported,
      );
      final id = adapter.operationIdFor(_capsule);
      final pending = adapter.sendExact(
        capsule: _capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.ble,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      );
      final failure = expectLater(
        pending,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await adapter.cancel(id);
      await failure;
      backend.probe!.complete(ControlledBleBackend.available);
      await Future<void>.delayed(Duration.zero);
      expect(backend.started.isCompleted, isFalse);
      expect(backend.cancellations, [id]);
    },
  );

  test('registry publishes BLE id, payload progress and cancellation before receipt', () async {
    final backend = ControlledBleBackend();
    final adapter = SecureBleTransportAdapter(
      backend: backend,
      admissionState: SecureCapabilityState.supported,
    );
    final registry = SecureTransportRegistry([adapter]);
    final events = <SecureTransportProgress>[];
    final ready = Completer<String>();
    final pending = registry.sendExact(
      capsule: _capsule,
      selection: const SecureTransportSelection(
        kind: SecureTransportKind.ble,
        explicitUserChoice: true,
      ),
      totalTimeout: const Duration(seconds: 2),
      idleTimeout: const Duration(seconds: 1),
      onOperationStarted: (id) {
        registry.watchProgress(id).listen(events.add);
        ready.complete(id);
      },
    );
    final failure = expectLater(
      pending,
      throwsA(isA<SecureTransportCancelledException>()),
    );
    final id = await ready.future;
    expect(await backend.started.future, id);
    backend.progress!(12);
    await Future<void>.delayed(Duration.zero);
    await registry.cancel(id);
    await failure;
    expect(events.map((e) => e.bytesTransferred), contains(12));
    expect(events.first.status, SecureTransportStatus.connecting);
    expect(events.last.status, SecureTransportStatus.cancelled);
    expect(
      events.where((e) => e.status == SecureTransportStatus.accepted),
      isEmpty,
    );
    expect(backend.cancellations, [id]);
    backend.sent.complete();
  });
}

void _registryCapacity() {
  test(
    'more than 256 completed LAN dispatches release active capacity',
    () async {
      final endpoint = ControlledLanEndpoint()..immediate = true;
      final registry = SecureTransportRegistry([
        SecureLanTransportAdapter(endpoint: endpoint, peerCode: 'peer'),
      ]);
      final ids = <String>{};
      for (var i = 0; i < 270; i++) {
        final receipt = await registry.sendExact(
          capsule: _capsule,
          selection: _selection,
          totalTimeout: const Duration(seconds: 2),
          idleTimeout: const Duration(seconds: 1),
        );
        ids.add(receipt.operationId);
        expect(receipt.status, SecureTransportReceiptStatus.transportAccepted);
      }
      expect(ids, hasLength(270));
      await registry.cancel(ids.first);
      expect(endpoint.cancellations, 0);
    },
  );
}
