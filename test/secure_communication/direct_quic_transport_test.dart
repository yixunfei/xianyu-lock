import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_direct_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_direct_quic_transport.dart';

void main() {
  _verificationAndReceipt();
  _cancellationAndExpiry();
  _closeCancelsActiveOperation();
  _concurrentCloseWaitsForNativeCleanup();
  _capabilityCannotResurrectAfterClose();
}

void _verificationAndReceipt() {
  test(
    'direct route cannot be assembled from an unverified peer offer',
    () async {
      final endpoint = _Endpoint()..reject = true;
      await expectLater(
        SecureDirectQuicTransportAdapter.verified(
          endpoint: endpoint,
          peerCode: 'untrusted',
        ),
        throwsStateError,
      );
      expect(endpoint.sent, isNull);
      expect(endpoint.verified, 'untrusted');
    },
  );

  test(
    'direct receipt binds exact bytes and closes its owned endpoint',
    () async {
      final endpoint = _Endpoint();
      final adapter = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: 'signed-peer',
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3, 4]));
      final receipt = await adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      );
      expect(endpoint.sent, orderedEquals(capsule.bytes));
      expect(receipt.transport, SecureTransportKind.direct);
      expect(receipt.capsuleDigest, orderedEquals(capsule.sha256Digest));
      expect(receipt.capsuleLength, capsule.byteLength);
      await adapter.close();
      expect(endpoint.closed, isTrue);
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unavailable,
      );
    },
  );
}

void _cancellationAndExpiry() {
  test(
    'cancel reaches the exact in-flight native operation before reuse',
    () async {
      final endpoint = _Endpoint()..hold = Completer<void>();
      final adapter = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: 'signed-peer',
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([5, 6, 7]));
      final id = adapter.operationIdFor(capsule);
      final pending = expectLater(
        adapter.sendExact(
          capsule: capsule,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.direct,
            explicitUserChoice: true,
          ),
          totalTimeout: const Duration(seconds: 2),
          idleTimeout: const Duration(seconds: 1),
        ),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await Future<void>.delayed(Duration.zero);
      await adapter.cancel(id);
      await pending;
      expect(endpoint.cancelled, id);
    },
  );

  test(
    'an expired endpoint is unavailable and a different route is rejected',
    () async {
      final endpoint = _Endpoint()..remaining = Duration.zero;
      final adapter = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: 'signed-peer',
      );
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unavailable,
      );
      await expectLater(
        adapter.sendExact(
          capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1])),
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.relay,
            explicitUserChoice: true,
          ),
          totalTimeout: const Duration(seconds: 2),
          idleTimeout: const Duration(seconds: 1),
        ),
        throwsStateError,
      );
      expect(endpoint.sent, isNull);
    },
  );
}

void _closeCancelsActiveOperation() {
  test(
    'closing the adapter cancels the active native operation first',
    () async {
      final endpoint = _Endpoint()..hold = Completer<void>();
      final adapter = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: 'signed-peer',
      );
      final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([8, 9, 10]));
      final pending = expectLater(
        adapter.sendExact(
          capsule: capsule,
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.direct,
            explicitUserChoice: true,
          ),
          totalTimeout: const Duration(seconds: 2),
          idleTimeout: const Duration(seconds: 1),
        ),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await Future<void>.delayed(Duration.zero);
      await adapter.close();
      await pending;
      expect(endpoint.cancelled, isNotNull);
      expect(endpoint.closed, isTrue);
      expect(
        (await adapter.capability()).state,
        SecureCapabilityState.unavailable,
      );
    },
  );
}

void _capabilityCannotResurrectAfterClose() {
  test('a late status result cannot resurrect a closed adapter', () async {
    final endpoint = _Endpoint()
      ..statusBarrier = Completer<CommunicationDirectStatus>();
    final adapter = await SecureDirectQuicTransportAdapter.verified(
      endpoint: endpoint,
      peerCode: 'signed-peer',
    );
    final capability = adapter.capability();
    await Future<void>.delayed(Duration.zero);
    await adapter.close();
    endpoint.statusBarrier!.complete(
      const CommunicationDirectStatus(
        queued: 0,
        remaining: Duration(minutes: 1),
      ),
    );
    expect((await capability).state, SecureCapabilityState.unavailable);
  });
}

void _concurrentCloseWaitsForNativeCleanup() {
  test('concurrent close calls share the native cleanup future', () async {
    final endpoint = _Endpoint()
      ..hold = Completer<void>()
      ..cancelBarrier = Completer<void>();
    final adapter = await SecureDirectQuicTransportAdapter.verified(
      endpoint: endpoint,
      peerCode: 'signed-peer',
    );
    final capsule = OpaqueDeliveryCapsule(Uint8List.fromList([11, 12]));
    final pending = expectLater(
      adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.direct,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      ),
      throwsA(isA<SecureTransportCancelledException>()),
    );
    await Future<void>.delayed(Duration.zero);
    final firstClose = adapter.close();
    var firstClosed = false;
    unawaited(firstClose.then((_) => firstClosed = true));
    await Future<void>.delayed(Duration.zero);
    final secondClose = adapter.close();
    var secondClosed = false;
    unawaited(secondClose.then((_) => secondClosed = true));
    await Future<void>.delayed(Duration.zero);
    expect(firstClose, same(secondClose));
    expect(firstClosed, isFalse);
    expect(secondClosed, isFalse);
    expect(endpoint.closed, isFalse);
    endpoint.cancelBarrier!.complete();
    await Future.wait([firstClose, secondClose]);
    await pending;
    expect(firstClosed, isTrue);
    expect(secondClosed, isTrue);
    expect(endpoint.closed, isTrue);
    await adapter.close();
    expect(endpoint.closeCalls, 1);
    expect(() => adapter.operationIdFor(capsule), throwsStateError);
  });
}

class _Endpoint implements CommunicationDirectEndpoint {
  bool reject = false;
  bool closed = false;
  int closeCalls = 0;
  String? verified;
  String? cancelled;
  Uint8List? sent;
  Completer<void>? hold;
  Completer<void>? cancelBarrier;
  Completer<CommunicationDirectStatus>? statusBarrier;
  Duration remaining = const Duration(seconds: 60);
  @override
  String get connectionCode => 'signed-local';
  @override
  Future<Uint8List> rendezvousBinding() async =>
      Uint8List.fromList(List<int>.generate(32, (index) => index + 1));
  @override
  Future<CommunicationDirectStatus> status() async {
    final barrier = statusBarrier;
    return barrier == null
        ? CommunicationDirectStatus(queued: 0, remaining: remaining)
        : await barrier.future;
  }

  @override
  Future<void> verifyPeer(String peerCode) async {
    verified = peerCode;
    if (reject) throw StateError('Wrong signature/session.');
  }

  @override
  Future<void> probePeer(String peerCode) async {}
  @override
  Future<void> sendExactWithProgress(
    Uint8List bytes,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) async {
    if (peerCode != verified) throw StateError('Unverified route.');
    sent = Uint8List.fromList(bytes);
    if (hold case final pending?) await pending.future;
    onProgress(bytes.length);
  }

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async {
    cancelled = operationId;
    await cancelBarrier?.future;
    if (hold case final pending? when !pending.isCompleted) pending.complete();
  }

  @override
  Future<Uint8List?> take() async => null;
  @override
  void close() {
    closeCalls++;
    closed = true;
  }
}
