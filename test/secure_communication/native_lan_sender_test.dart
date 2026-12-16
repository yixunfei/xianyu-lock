import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/native/secure_communication_lan_sender.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_composition.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';

void main() {
  _progressAndReceipt();
  _requestedBudget();
  _cancellation();
  _delayedCancellation();
  _failureClassification();
  _invalidSnapshots();
  _sharedEndpointOwnership();
}

void _delayedCancellation() {
  test('delayed poll cleanup keeps cancellation indeterminate', () async {
    await runZoned(
      () async {
        final port = _Port()..ignoreCancellation = true;
        final sender = NativeCommunicationLanSender(port);
        final pending = expectLater(
          _send(sender),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await expectLater(
          sender.cancel('peer', operationId: 'operation-1'),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await pending;
        await expectLater(
          _send(sender),
          throwsA(isA<CommunicationLanException>()),
        );
        expect(port.started, 1);
        expect(port.released, isEmpty);
      },
      zoneSpecification: ZoneSpecification(
        createTimer: (self, parent, zone, duration, callback) =>
            parent.createTimer(
              zone,
              duration == const Duration(milliseconds: 25)
                  ? const Duration(milliseconds: 350)
                  : duration,
              callback,
            ),
      ),
    );
  });
}

final _bytes = Uint8List.fromList(List.filled(100, 42));

Future<void> _send(
  NativeCommunicationLanSender sender, [
  void Function(int)? progress,
]) => sender.send(
  _bytes,
  'peer',
  operationId: 'operation-1',
  idleTimeout: const Duration(seconds: 1),
  onProgress: progress ?? (_) {},
);

Future<void> _until(bool Function() condition) async {
  final clock = Stopwatch()..start();
  while (!condition()) {
    if (clock.elapsed > const Duration(seconds: 2)) {
      throw TimeoutException('Expected native send state was not observed.');
    }
    await Future<void>.delayed(const Duration(milliseconds: 5));
  }
}

void _progressAndReceipt() {
  test(
    'payload progress does not claim success before the peer receipt',
    () async {
      final port = _Port();
      final sender = NativeCommunicationLanSender(port);
      final progress = <int>[];
      var complete = false;
      final pending = _send(sender, progress.add).then((_) => complete = true);
      port.update(transferred: 25, phase: 2);
      await _until(() => progress.contains(25));
      expect(complete, isFalse);
      port.update(transferred: 100, phase: 3);
      await _until(() => progress.contains(100));
      expect(complete, isFalse);
      port.update(transferred: 100, phase: 4, status: 2);
      await pending;
      expect(port.released, [1]);
      expect(port.cancelled, isEmpty);
      expect(port.payloads.single, orderedEquals(_bytes));
    },
  );

  test(
    'busy endpoint rejects a second send before starting native work',
    () async {
      final port = _Port();
      final sender = NativeCommunicationLanSender(port);
      final first = expectLater(
        _send(sender),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await expectLater(
        _send(sender),
        throwsA(isA<CommunicationLanException>()),
      );
      expect(port.started, 1);
      await sender.cancel('peer', operationId: 'operation-1');
      await first;
    },
  );
}

void _cancellation() {
  test(
    'unresponsive native cancellation is bounded and stops polling',
    () async {
      final port = _Port()..ignoreCancellation = true;
      final sender = NativeCommunicationLanSender(port);
      final pending = expectLater(
        _send(sender),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      final clock = Stopwatch()..start();
      await expectLater(
        sender.cancel('peer', operationId: 'operation-1'),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await pending;
      expect(clock.elapsed, lessThan(const Duration(seconds: 1)));
      final polls = port.polls;
      await Future<void>.delayed(const Duration(milliseconds: 60));
      expect(port.polls, polls);
      await expectLater(
        _send(sender),
        throwsA(isA<CommunicationLanException>()),
      );
    },
  );
  test(
    'cancel acknowledges release and the next operation owns a fresh id',
    () async {
      final port = _Port();
      final sender = NativeCommunicationLanSender(port);
      final first = expectLater(
        _send(sender),
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await sender.cancel('other-peer', operationId: 'operation-1');
      expect(port.cancelled, isEmpty);
      final cancel = sender.cancel('peer', operationId: 'operation-1');
      await cancel;
      await first;
      expect(port.cancelled, [1]);
      expect(port.released, [1]);
      final next = _send(sender);
      port.update(transferred: 100, phase: 4, status: 2);
      await next;
      expect(port.released, [1, 2]);
      expect(port.cancelled, [1]);
    },
  );

  test(
    'release failure makes cancellation indeterminate and isolates the sender',
    () async {
      final port = _Port()..failRelease = true;
      final sender = NativeCommunicationLanSender(port);
      final first = expectLater(_send(sender), throwsStateError);
      await expectLater(
        sender.cancel('peer', operationId: 'operation-1'),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await first;
      await expectLater(
        _send(sender),
        throwsA(isA<CommunicationLanException>()),
      );
      expect(port.started, 1);
    },
  );

  test('throwing progress observer still cancels and releases the native operation', () async {
    final port = _Port();
    final sender = NativeCommunicationLanSender(port);
    final pending = expectLater(
      _send(sender, (_) => throw StateError('observer')),
      throwsStateError,
    );
    port.update(transferred: 25, phase: 2);
    await pending;
    expect(port.cancelled, [1]);
    expect(port.released, [1]);
  });
}

void _failureClassification() {
  for (final entry in {
    6: 'total_timeout',
    10: 'connect_timeout',
    11: 'idle_timeout',
  }.entries) {
    test(
      'native ${entry.value} remains distinct from receipt success',
      () async {
        final port = _Port();
        final pending = expectLater(
          _send(NativeCommunicationLanSender(port)),
          throwsA(
            isA<TimeoutException>().having(
              (error) => error.message,
              'reason',
              entry.value,
            ),
          ),
        );
        port.update(phase: 4, status: 3, error: entry.key);
        await pending;
        expect(port.released, [1]);
        expect(port.cancelled, isEmpty);
      },
    );
  }
  test('peer rejection remains a transport error', () async {
    final port = _Port();
    final pending = expectLater(
      _send(NativeCommunicationLanSender(port)),
      throwsA(
        isA<CommunicationLanSendException>().having(
          (e) => e.reason,
          'reason',
          'peer_rejected',
        ),
      ),
    );
    port.update(phase: 4, status: 3, error: 5);
    await pending;
  });
}

void _invalidSnapshots() {
  for (final invalid in [
    (id: 2, transferred: 10, phase: 2, status: 1, error: 0),
    (id: 1, transferred: 101, phase: 2, status: 1, error: 0),
    (id: 1, transferred: 25, phase: 4, status: 2, error: 0),
    (id: 1, transferred: 25, phase: 3, status: 1, error: 0),
    (id: 1, transferred: 0, phase: 4, status: 3, error: 0),
  ]) {
    test(
      'invalid native snapshot $invalid is rejected and cleaned up',
      () async {
        final port = _Port();
        final pending = expectLater(
          _send(NativeCommunicationLanSender(port)),
          throwsA(isA<CommunicationLanException>()),
        );
        port.snapshot = NativeLanSendSnapshot(
          id: invalid.id,
          status: invalid.status,
          phase: invalid.phase,
          transferred: invalid.transferred,
          error: invalid.error,
        );
        await pending;
        expect(port.cancelled, [1]);
        expect(port.released, [1]);
      },
    );
  }
}

void _sharedEndpointOwnership() {
  test(
    'failed second adapter cannot abort another send to the same peer',
    () async {
      final port = _Port();
      final endpoint = _SharedEndpoint(NativeCommunicationLanSender(port));
      final first = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final second = SecureLanTransportAdapter(
        endpoint: endpoint,
        peerCode: 'peer',
      );
      final capsule = OpaqueDeliveryCapsule(_bytes);
      Future<TransportDispatchReceipt> dispatch(
        SecureLanTransportAdapter adapter,
      ) => adapter.sendExact(
        capsule: capsule,
        selection: const SecureTransportSelection(
          kind: SecureTransportKind.lan,
          explicitUserChoice: true,
        ),
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
      );
      final original = dispatch(first);
      await expectLater(
        dispatch(second),
        throwsA(isA<CommunicationLanException>()),
      );
      expect(port.cancelled, isEmpty);
      expect(port.started, 1);
      port.update(transferred: 100, phase: 4, status: 2);
      expect((await original).accepted, isTrue);
      expect(port.released, [1]);
    },
  );
}

final class _SharedEndpoint
    implements
        CommunicationLanEndpoint,
        CommunicationLanEndpointLifecycleProvider {
  _SharedEndpoint(this.sender);
  final NativeCommunicationLanSender sender;
  @override
  String get connectionCode => 'local';
  @override
  CommunicationLanStatus status({String? peerCode}) =>
      const CommunicationLanStatus(
        queued: 0,
        remaining: Duration(seconds: 120),
        discovering: false,
        matchingPeers: 0,
      );
  @override
  Future<void> sendExactWithProgress(
    Uint8List bytes,
    String peerCode, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) => sender.send(
    bytes,
    peerCode,
    operationId: operationId,
    idleTimeout: idleTimeout,
    onProgress: onProgress,
  );
  @override
  Future<void> cancelSend(String peerCode, {required String operationId}) =>
      sender.cancel(peerCode, operationId: operationId);
  @override
  Future<void> sendExact(Uint8List bytes, String peerCode) =>
      throw UnimplementedError();
  @override
  Future<void> discover() async {}
  @override
  Uint8List? take() => null;
  @override
  void close() {}
}

final class _Port implements NativeLanSendPort {
  int started = 0;
  Duration? requestedTotal;
  final cancelled = <int>[];
  final released = <int>[];
  final payloads = <Uint8List>[];
  bool failRelease = false;
  bool ignoreCancellation = false;
  int polls = 0;
  late NativeLanSendSnapshot snapshot;

  void update({
    int transferred = 0,
    int phase = 1,
    int status = 1,
    int error = 0,
  }) {
    snapshot = NativeLanSendSnapshot(
      id: started,
      status: status,
      phase: phase,
      transferred: transferred,
      error: error,
    );
  }

  @override
  int startSend(
    Uint8List bytes,
    String peer,
    Duration idleTimeout, [
    Duration totalTimeout = const Duration(minutes: 30),
  ]) {
    requestedTotal = totalTimeout;
    started++;
    payloads.add(Uint8List.fromList(bytes));
    update();
    return started;
  }

  @override
  NativeLanSendSnapshot pollSend(int id) {
    polls++;
    return snapshot;
  }

  @override
  void requestSendCancellation(int id) {
    cancelled.add(id);
    if (!ignoreCancellation) {
      update(
        transferred: snapshot.transferred.clamp(0, 100),
        phase: 4,
        status: 4,
        error: 9,
      );
    }
  }

  @override
  void releaseSend(int id) {
    if (failRelease) throw StateError('release failed');
    released.add(id);
  }
}

void _requestedBudget() {
  test('native polling follows requested total beyond 31 seconds', () async {
    final clock = _ManualStopwatch();
    final port = _Port();
    final sender = NativeCommunicationLanSender(
      port,
      clockFactory: () => clock,
    );
    final progress = <int>[];
    final pending = sender.send(
      _bytes,
      'peer',
      operationId: 'long-send',
      totalTimeout: const Duration(minutes: 2),
      idleTimeout: const Duration(seconds: 15),
      onProgress: progress.add,
    );
    expect(port.requestedTotal, const Duration(minutes: 2));
    clock.value = const Duration(seconds: 32);
    port.update(transferred: 50, phase: 2);
    await _until(() => progress.contains(50));
    expect(port.cancelled, isEmpty);
    port.update(transferred: 100, phase: 4, status: 2);
    await pending;
    expect(port.released, [1]);
  }, timeout: const Timeout(Duration(seconds: 5)));

  test('requested native total timeout still cancels and releases', () async {
    final clock = _ManualStopwatch();
    final port = _Port();
    final sender = NativeCommunicationLanSender(
      port,
      clockFactory: () => clock,
    );
    final pending = expectLater(
      sender.send(
        _bytes,
        'peer',
        operationId: 'bounded-send',
        totalTimeout: const Duration(seconds: 2),
        idleTimeout: const Duration(seconds: 1),
        onProgress: (_) {},
      ),
      throwsA(isA<TimeoutException>()),
    );
    clock.value = const Duration(seconds: 3);
    await pending;
    expect(port.cancelled, [1]);
    expect(port.released, [1]);
  }, timeout: const Timeout(Duration(seconds: 5)));
}

final class _ManualStopwatch extends Stopwatch {
  Duration value = Duration.zero;
  @override
  Duration get elapsed => value;
}
