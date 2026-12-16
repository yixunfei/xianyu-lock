@Timeout(Duration(seconds: 5))
library;

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';

void main() {
  group('send probe privacy', () {
    _selectionTests();
    _failureTests();
    _cancellationTests();
    _timeoutTests();
  });
}

void _selectionTests() {
  test('explicit LAN never probes configured remote services', () async {
    final probes = <SecureTransportKind>[];
    final mailbox = _Adapter(SecureTransportKind.mailbox, probes);
    final lan = _Adapter(SecureTransportKind.lan, probes);
    final receipt = await _send(
      SecureTransportRegistry([mailbox, lan]),
      kind: SecureTransportKind.lan,
    );
    expect(probes, [SecureTransportKind.lan]);
    expect(receipt.transport, SecureTransportKind.lan);
    expect(mailbox.sends, 0);
  });

  test('automatic probes in priority order and stops when admitted', () async {
    final probes = <SecureTransportKind>[];
    final mailbox = _Adapter(SecureTransportKind.mailbox, probes);
    final direct = _Adapter(SecureTransportKind.direct, probes);
    final lan = _Adapter(SecureTransportKind.lan, probes)
      ..state = SecureCapabilityState.unavailable;
    final receipt = await _send(
      SecureTransportRegistry([mailbox, direct, lan]),
    );
    expect(probes, [SecureTransportKind.lan, SecureTransportKind.direct]);
    expect(receipt.transport, SecureTransportKind.direct);
    expect(mailbox.sends, 0);
  });

  test('automatic never probes public carriers or files', () async {
    final probes = <SecureTransportKind>[];
    final registry = SecureTransportRegistry([
      _Adapter(SecureTransportKind.publicCarrier, probes),
      _Adapter(SecureTransportKind.airGap, probes),
    ]);
    await expectLater(
      _send(registry),
      throwsA(CommunicationOperationIssue.transportUnavailable),
    );
    expect(probes, isEmpty);
  });

  test(
    'degraded local channel still precedes supported remote channel',
    () async {
      final probes = <SecureTransportKind>[];
      final lan = _Adapter(SecureTransportKind.lan, probes)
        ..state = SecureCapabilityState.degraded;
      final receipt = await _send(
        SecureTransportRegistry([
          _Adapter(SecureTransportKind.relay, probes),
          lan,
        ]),
      );
      expect(receipt.transport, SecureTransportKind.lan);
      expect(probes, [SecureTransportKind.lan]);
    },
  );

  test('unverified route is skipped without dispatch', () async {
    final probes = <SecureTransportKind>[];
    final lan = _Adapter(SecureTransportKind.lan, probes)
      ..state = SecureCapabilityState.unverified;
    final receipt = await _send(
      SecureTransportRegistry([
        lan,
        _Adapter(SecureTransportKind.direct, probes),
      ]),
    );
    expect(receipt.transport, SecureTransportKind.direct);
    expect(lan.sends, 0);
  });
}

void _failureTests() {
  test('explicit unavailable route never probes a fallback', () async {
    final probes = <SecureTransportKind>[];
    final lan = _Adapter(SecureTransportKind.lan, probes)
      ..state = SecureCapabilityState.unavailable;
    final registry = SecureTransportRegistry([
      lan,
      _Adapter(SecureTransportKind.mailbox, probes),
    ]);
    await expectLater(
      _send(registry, kind: SecureTransportKind.lan),
      throwsA(CommunicationOperationIssue.transportUnavailable),
    );
    expect(probes, [SecureTransportKind.lan]);
    expect(lan.sends, 0);
  });

  test('send failure does not probe or send on a second route', () async {
    final probes = <SecureTransportKind>[];
    final lan = _Adapter(SecureTransportKind.lan, probes)..failSend = true;
    final relay = _Adapter(SecureTransportKind.relay, probes);
    await expectLater(
      _send(SecureTransportRegistry([lan, relay])),
      throwsStateError,
    );
    expect(probes, [SecureTransportKind.lan]);
    expect(lan.sends, 1);
    expect(relay.sends, 0);
  });

  test('capacity rejection does not expand the route exposure', () async {
    final probes = <SecureTransportKind>[];
    final lan = _Adapter(SecureTransportKind.lan, probes)..maxBytes = 1;
    final mailbox = _Adapter(SecureTransportKind.mailbox, probes);
    await expectLater(
      _send(SecureTransportRegistry([lan, mailbox])),
      throwsStateError,
    );
    expect(probes, [SecureTransportKind.lan]);
    expect(lan.sends, 0);
    expect(mailbox.sends, 0);
  });
}

void _cancellationTests() {
  test('already cancelled operation never begins a probe', () async {
    final probes = <SecureTransportKind>[];
    final registry = SecureTransportRegistry([
      _Adapter(SecureTransportKind.lan, probes),
    ]);
    await expectLater(
      _send(registry, isCurrent: () => false),
      throwsA(isA<SecureTransportCancelledException>()),
    );
    expect(probes, isEmpty);
  });

  test('cancel during probe prevents dispatch and subsequent probes', () async {
    final probes = <SecureTransportKind>[];
    final gate = Completer<SecureTransportCapability>();
    final lan = _Adapter(SecureTransportKind.lan, probes)..probe = gate.future;
    var current = true;
    final registry = SecureTransportRegistry([
      lan,
      _Adapter(SecureTransportKind.mailbox, probes),
    ]);
    final rejected = expectLater(
      _send(registry, isCurrent: () => current),
      throwsA(isA<SecureTransportCancelledException>()),
    );
    await lan.probeStarted.future;
    current = false;
    gate.complete(lan.value);
    await rejected;
    expect(probes, [SecureTransportKind.lan]);
    expect(lan.sends, 0);
  });
}

void _timeoutTests() {
  test('per-probe timeout permits the next eligible route', () async {
    final probes = <SecureTransportKind>[];
    final gate = Completer<SecureTransportCapability>();
    final lan = _Adapter(SecureTransportKind.lan, probes)..probe = gate.future;
    final registry = SecureTransportRegistry([
      lan,
      _Adapter(SecureTransportKind.direct, probes),
    ], capabilityProbeTimeout: const Duration(milliseconds: 20));
    try {
      final receipt = await _send(registry);
      expect(receipt.transport, SecureTransportKind.direct);
      expect(probes, [SecureTransportKind.lan, SecureTransportKind.direct]);
      expect(lan.sends, 0);
    } finally {
      gate.complete(lan.value);
    }
  });

  test(
    'total timeout prevents late probes and releases send ownership',
    () async {
      final probes = <SecureTransportKind>[];
      final gate = Completer<SecureTransportCapability>();
      final lan = _Adapter(SecureTransportKind.lan, probes)
        ..probe = gate.future
        ..state = SecureCapabilityState.unavailable;
      final direct = _Adapter(SecureTransportKind.direct, probes);
      final registry = SecureTransportRegistry([lan, direct]);
      await expectLater(
        _send(registry, totalTimeout: const Duration(milliseconds: 30)),
        throwsA(isA<TimeoutException>()),
      );
      gate.complete(lan.value);
      await Future<void>.delayed(Duration.zero);
      expect(probes, [SecureTransportKind.lan]);
      expect(direct.sends, 0);
      lan.probe = null;
      final receipt = await _send(registry);
      expect(receipt.transport, SecureTransportKind.direct);
    },
  );
}

Future<TransportDispatchReceipt> _send(
  SecureTransportRegistry registry, {
  SecureTransportKind kind = SecureTransportKind.automatic,
  Duration totalTimeout = const Duration(seconds: 2),
  bool Function()? isCurrent,
}) => registry.sendExact(
  capsule: OpaqueDeliveryCapsule(Uint8List.fromList([1, 2, 3])),
  selection: SecureTransportSelection(
    kind: kind,
    explicitUserChoice: kind != SecureTransportKind.automatic,
  ),
  totalTimeout: totalTimeout,
  idleTimeout: totalTimeout,
  isCurrent: isCurrent,
);

final class _Adapter implements SecureTransportAdapter {
  _Adapter(this.kind, this.probes);

  @override
  final SecureTransportKind kind;
  final List<SecureTransportKind> probes;
  final probeStarted = Completer<void>();
  SecureCapabilityState state = SecureCapabilityState.supported;
  int maxBytes = 1024;
  int sends = 0;
  bool failSend = false;
  Future<SecureTransportCapability>? probe;

  SecureTransportCapability get value => SecureTransportCapability(
    kind: kind,
    state: state,
    reasonCode: 'test_probe',
    maxBytes: maxBytes,
  );

  @override
  Future<SecureTransportCapability> capability() async {
    probes.add(kind);
    if (!probeStarted.isCompleted) probeStarted.complete();
    return probe == null ? value : await probe!;
  }

  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async {
    sends++;
    if (failSend) throw StateError('Send outcome unavailable');
    return TransportDispatchReceipt(
      operationId: 'test-${kind.name}-$sends',
      transport: kind,
      accepted: true,
      capsuleDigest: capsule.sha256Digest,
      capsuleLength: capsule.byteLength,
    );
  }

  @override
  Future<void> cancel(String operationId) async {}

  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream.empty();
}
