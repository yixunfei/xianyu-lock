import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_loopback.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerCancellationTests();
  test('queue preserves FIFO and releases capacity after draining', () async {
    final adapter = SecureLoopbackTransportAdapter(admitForTesting: true);
    for (var i = 0; i < 256; i++) {
      await _send(adapter, OpaqueDeliveryCapsule(Uint8List.fromList([i])));
    }
    final extra = OpaqueDeliveryCapsule(Uint8List.fromList([42]));
    await expectLater(_send(adapter, extra), throwsStateError);
    for (var i = 0; i < 256; i++) {
      expect(adapter.takeReceived()?.bytes, [i]);
    }
    expect(adapter.takeReceived(), isNull);
    expect((await _send(adapter, extra)).accepted, isTrue);
    expect(adapter.takeReceived()?.bytes, [42]);
  });
}

void _registerCancellationTests() {
  for (final cancel in [true, false]) {
    test(
      'last frame ${cancel ? 'cancellation' : 'timeout'} cannot enqueue late',
      () async {
        final entered = Completer<void>();
        final release = Completer<void>();
        var calls = 0;
        final adapter = SecureLoopbackTransportAdapter(
          admitForTesting: true,
          frameSink: (_) async {
            if (calls++ == 0) {
              entered.complete();
              await release.future;
            }
          },
        );
        final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3]));
        final id = adapter.operationIdFor(capsule);
        final failure = expectLater(
          _send(adapter, capsule, idle: const Duration(milliseconds: 100)),
          throwsA(
            cancel
                ? isA<SecureTransportCancelledException>()
                : isA<TimeoutException>(),
          ),
        );
        await entered.future;
        await expectLater(_send(adapter, capsule), throwsStateError);
        if (cancel) await adapter.cancel(id);
        await failure;
        final next = await _send(adapter, capsule);
        expect(next.operationId, isNot(id));
        release.complete();
        await Future<void>.delayed(Duration.zero);
        expect(adapter.takeReceived()?.bytes, capsule.bytes);
        expect(adapter.takeReceived(), isNull);
      },
    );
  }
}

Future<TransportDispatchReceipt> _send(
  SecureLoopbackTransportAdapter adapter,
  OpaqueDeliveryCapsule capsule, {
  Duration idle = const Duration(seconds: 1),
}) => adapter.sendExact(
  capsule: capsule,
  selection: const SecureTransportSelection(
    kind: SecureTransportKind.direct,
    explicitUserChoice: true,
  ),
  totalTimeout: const Duration(seconds: 2),
  idleTimeout: idle,
);
