import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_registry.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:flutter_test/flutter_test.dart';

import 'channel_session_support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  _registerForegroundRebinding();
  _registerReplacementTests();
  _registerRevocationTests();
  _registerReentrantFailureTest();
}

void _registerReentrantFailureTest() {
  test('revoked binding blocks listener reentry before cleanup', () async {
    final session = SecureCommunicationChannelSession(
      revalidate: () async => throw StateError('revoked'),
      receive: (_) async {},
      isCurrent: () => true,
    );
    addTearDown(session.dispose);
    final old = _Adapter(SecureTransportKind.direct);
    final offered = _Adapter(SecureTransportKind.direct);
    session.direct = old;
    bool? blockedAtNotification;
    session.addListener(() {
      if (!session.busy &&
          session.phase == SecureCommunicationChannelPhase.failed) {
        blockedAtNotification ??= session.requiresReopen;
      }
    });
    await expectLater(
      session.bindAdmittedTransports(
        directAdapter: offered,
        relayAdapter: null,
      ),
      throwsStateError,
    );
    expect(blockedAtNotification, isTrue);
    expect(old.closes, 1);
    expect(offered.closes, 1);
  });
}

void _registerReplacementTests() {
  test('rebinding owns the channel until both old routes close', () async {
    final session = channelSession();
    addTearDown(session.dispose);
    final closing = Completer<void>();
    final old = _Adapter(SecureTransportKind.direct, closing: closing.future);
    session.direct = old;
    final next = _Adapter(SecureTransportKind.direct);
    final pending = session.bindAdmittedTransports(
      directAdapter: next,
      relayAdapter: null,
    );
    await old.closeStarted.future;
    expect(session.busy, isTrue);
    expect(session.direct, isNull);
    expect(session.capabilities.any((value) => value.usable), isFalse);
    await expectLater(session.refreshChannels(), throwsStateError);
    final rejected = _Adapter(SecureTransportKind.relay);
    await expectLater(
      session.bindAdmittedTransports(
        directAdapter: null,
        relayAdapter: rejected,
      ),
      throwsStateError,
    );
    expect(rejected.closes, 1);
    closing.complete();
    await pending;
    expect(session.direct, same(next));
    expect(session.phase, SecureCommunicationChannelPhase.idle);
  });

  test(
    'close failure cleans all replaced routes and refuses new routes',
    () async {
      final session = channelSession();
      addTearDown(session.dispose);
      final oldDirect = _Adapter(SecureTransportKind.direct, failClose: true);
      final oldRelay = _Adapter(SecureTransportKind.relay);
      session.direct = oldDirect;
      session.relay = oldRelay;
      final next = _Adapter(SecureTransportKind.direct);
      await expectLater(
        session.bindAdmittedTransports(directAdapter: next, relayAdapter: null),
        throwsStateError,
      );
      expect(oldDirect.closes, 1);
      expect(oldRelay.closes, 1);
      expect(next.closes, 1);
      expect(session.direct, isNull);
      expect(session.relay, isNull);
      expect(session.requiresReopen, isTrue);
      await expectLater(session.bindDirectTransport(null), throwsStateError);
    },
  );
}

void _registerRevocationTests() {
  test(
    'disposal while replacing routes cannot install a late adapter',
    () async {
      final session = channelSession();
      final closing = Completer<void>();
      final old = _Adapter(SecureTransportKind.direct, closing: closing.future);
      session.direct = old;
      final next = _Adapter(SecureTransportKind.direct);
      final pending = session.bindAdmittedTransports(
        directAdapter: next,
        relayAdapter: null,
      );
      final failure = expectLater(
        pending,
        throwsA(isA<SecureTransportCancelledException>()),
      );
      await old.closeStarted.future;
      session.dispose();
      closing.complete();
      await failure;
      expect(next.closes, 1);
      expect(session.direct, isNull);
    },
  );

  test(
    'revoked admission releases offered adapters without probing them',
    () async {
      final session = SecureCommunicationChannelSession(
        revalidate: () async => throw StateError('revoked'),
        receive: (_) async {},
        isCurrent: () => true,
      );
      addTearDown(session.dispose);
      final previous = _Adapter(SecureTransportKind.direct);
      session.direct = previous;
      final next = _Adapter(SecureTransportKind.direct);
      await expectLater(
        session.bindAdmittedTransports(directAdapter: next, relayAdapter: null),
        throwsStateError,
      );
      expect(next.closes, 1);
      expect(next.probes, 0);
      expect(previous.closes, 1);
      expect(session.direct, isNull);
    },
  );
}

void _registerForegroundRebinding() {
  test(
    'clearing a direct route waits for suspension and is idempotent',
    () async {
      final session = channelSession();
      addTearDown(session.dispose);
      final closing = Completer<void>();
      final old = _Adapter(SecureTransportKind.direct, closing: closing.future);
      await session.bindDirectTransport(old);
      final suspension = session.suspend();
      await old.closeStarted.future;
      var cleared = false;
      final cleanup = session
          .bindDirectTransport(null)
          .then((_) => cleared = true);
      await Future<void>.delayed(Duration.zero);
      expect(cleared, isFalse);
      closing.complete();
      await suspension;
      await cleanup;
      await session.bindDirectTransport(null);
      expect(old.closes, 1);
      expect(session.requiresReopen, isFalse);
      expect(session.direct, isNull);
    },
  );

  test('foreground rebinding creates a fresh route after suspension', () async {
    final session = channelSession();
    addTearDown(session.dispose);
    final old = _Adapter(SecureTransportKind.direct);
    await session.bindAdmittedTransports(
      directAdapter: old,
      relayAdapter: null,
    );
    await session.suspend();
    expect(old.closes, 1);
    expect(session.direct, isNull);
    final next = _Adapter(SecureTransportKind.direct);
    await session.bindAdmittedTransports(
      directAdapter: next,
      relayAdapter: null,
    );
    expect(session.direct, same(next));
    expect(
      session.capabilities.any(
        (value) => value.kind == SecureTransportKind.direct && value.usable,
      ),
      isTrue,
    );
  });
}

final class _Adapter
    implements SecureTransportAdapter, SecureTransportClosable {
  _Adapter(this.kind, {this.closing, this.failClose = false});
  @override
  final SecureTransportKind kind;
  final Future<void>? closing;
  final bool failClose;
  final closeStarted = Completer<void>();
  int closes = 0;
  int probes = 0;

  @override
  Future<void> close() async {
    closes++;
    if (!closeStarted.isCompleted) closeStarted.complete();
    await closing;
    if (failClose) throw StateError('close failed');
  }

  @override
  Future<SecureTransportCapability> capability() async {
    probes++;
    return SecureTransportCapability(
      kind: kind,
      state: SecureCapabilityState.supported,
      reasonCode: 'test_ready',
      maxBytes: 786432,
    );
  }

  @override
  Future<void> cancel(String operationId) async {}
  @override
  Stream<SecureTransportProgress> watchProgress(String operationId) =>
      const Stream.empty();
  @override
  Future<TransportDispatchReceipt> sendExact({
    required OpaqueDeliveryCapsule capsule,
    required SecureTransportSelection selection,
    required Duration totalTimeout,
    required Duration idleTimeout,
  }) async => throw StateError('Unexpected send');
}
