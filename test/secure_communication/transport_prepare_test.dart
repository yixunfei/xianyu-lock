import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_file_transport.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

import 'channel_session_support.dart';

void main() {
  _preparationTests();
  _synchronousFailureTest();
}

void _preparationTests() {
  for (final failure in ['write', 'cancel', 'timeout']) {
    test(
      '$failure during preparation releases reservation without delivering',
      () async {
        final target = _Target();
        final registry = SecureTransportRegistry([
          SecureFileTransportAdapter(target: target),
        ]);
        final gate = Completer<void>();
        final reserved = Completer<String>();
        final result = registry.sendExact(
          capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1])),
          selection: channelFileSelection,
          totalTimeout: const Duration(milliseconds: 100),
          idleTimeout: const Duration(milliseconds: 100),
          beforeOperationStarted: (id) async {
            reserved.complete(id);
            await gate.future;
            if (failure == 'write') throw StateError('Storage rejected');
          },
        );
        final rejected = expectLater(
          result,
          throwsA(switch (failure) {
            'write' => isA<StateError>(),
            'cancel' => isA<SecureTransportCancelledException>(),
            _ => isA<TimeoutException>(),
          }),
        );
        final id = await reserved.future;
        if (failure == 'cancel') await registry.cancel(id);
        if (failure != 'timeout') gate.complete();
        await rejected;
        expect(target.writes, 0);
        if (!gate.isCompleted) gate.complete();
        await Future<void>.delayed(Duration.zero);
        expect(target.writes, 0);
        final receipt = await registry.sendExact(
          capsule: OpaqueDeliveryCapsule(Uint8List.fromList([2])),
          selection: channelFileSelection,
          totalTimeout: const Duration(seconds: 1),
          idleTimeout: const Duration(seconds: 1),
        );
        expect(receipt.operationId, isNot(id));
        expect(target.writes, 1);
      },
      timeout: const Timeout(Duration(seconds: 5)),
    );
  }
}

void _synchronousFailureTest() {
  test(
    'synchronous adapter failure still marks the operation as started',
    () async {
      final adapter = _SynchronousFailure();
      final registry = SecureTransportRegistry([adapter]);
      var started = false;
      await expectLater(
        registry.sendExact(
          capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1])),
          selection: channelFileSelection,
          totalTimeout: const Duration(seconds: 1),
          idleTimeout: const Duration(seconds: 1),
          onOperationStarted: (_) => started = true,
        ),
        throwsStateError,
      );
      expect(adapter.invoked, isTrue);
      expect(started, isTrue);
    },
  );
}

final class _Target implements SecureFileDeliveryTarget {
  int writes = 0;
  @override
  Future<void> writeExact(
    Uint8List bytes,
    String id, {
    required void Function(int) onProgress,
  }) async {
    writes++;
    onProgress(bytes.length);
  }

  @override
  Future<void> cancelWrite(String id) async {}
}

final class _SynchronousFailure
    implements SecureTransportAdapter, SecureTransportOperationIdProvider {
  bool invoked = false;
  @override
  SecureTransportKind get kind => SecureTransportKind.airGap;
  @override
  Future<SecureTransportCapability> capability() async =>
      const SecureTransportCapability(
        kind: SecureTransportKind.airGap,
        state: SecureCapabilityState.supported,
        reasonCode: 'file_target_selected',
        maxBytes: 100,
      );
  @override
  String operationIdFor(OpaqueDeliveryCapsule capsule) => 'sync-operation';
  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) {
    invoked = true;
    throw StateError('Synchronous delivery outcome lost');
  }

  @override
  Future<void> cancel(String operationId) async {}
  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream.empty();
}
