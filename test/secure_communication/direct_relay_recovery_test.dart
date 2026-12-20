import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_direct_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_lan_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_direct_quic_transport.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'authorized_relay_support.dart';
import 'channel_session_support.dart';
import 'send_record_support.dart';

const _direct = SecureTransportSelection(
  kind: SecureTransportKind.direct,
  explicitUserChoice: true,
);
const _relay = SecureTransportSelection(
  kind: SecureTransportKind.relay,
  explicitUserChoice: true,
);

void main() {
  _automaticRouteTests();
  _unconfirmedRecordTest();
  _safeRetryTests();
  _uncertainSendTests();
}

void _automaticRouteTests() {
  for (final delta in [0, 1]) {
    for (final failure in ['none', 'before', 'after']) {
      test(
        'automatic route stays bound after claim (relay +$delta, failure $failure)',
        () async {
          final endpoint = _Endpoint();
          final artifact = channelArtifact();
          final relay = RelayClientFixture(
            objectBytes: artifact.encode().length + delta,
          );
          addTearDown(relay.client.close);
          final store = _RouteChangeStore(endpoint, failure);
          final session = channelSession(sendRecordStore: store);
          addTearDown(session.dispose);
          await session.bindAdmittedTransports(
            directAdapter: await SecureDirectQuicTransportAdapter.verified(
              endpoint: endpoint,
              peerCode: 'signed-peer',
            ),
            relayAdapter: await relay.connect(),
          );
          const automatic = SecureTransportSelection(
            kind: SecureTransportKind.automatic,
            explicitUserChoice: false,
          );
          await expectLater(
            session.send(artifact: artifact, selection: automatic),
            throwsA(CommunicationOperationIssue.transportUnavailable),
          );
          expect(session.requiresReopen, isFalse);
          expect(endpoint.sends, 0);
          expect(relay.requests.map((r) => r.method), ['HEAD']);
          final failed = (await store.list()).single;
          expect(failed.transportOperationId, isNull);
          expect(failed.selection.kind, SecureTransportKind.direct);
          expect(failed.selection.explicitUserChoice, isFalse);
          expect(failed.canRetry, isTrue);
          final retry = session.resumeSend(
            failed.logicalOperationId,
            selection: automatic,
          );
          if (delta != 0) {
            await expectLater(
              retry,
              throwsA(isA<SecureTransportLengthMismatch>()),
            );
            expect((await store.list()).single.attemptId, failed.attemptId);
            expect(relay.requests.map((r) => r.method), ['HEAD']);
          } else {
            expect((await retry).transport, SecureTransportKind.relay);
            expect(relay.stored, failed.capsule);
            expect((await store.list()).single.attemptNumber, 2);
          }
        },
      );
    }
  }
}

void _unconfirmedRecordTest() {
  test(
    'a persistent settlement failure never authorizes an automatic retry',
    () async {
      final endpoint = _Endpoint();
      final store = _RouteChangeStore(endpoint, 'persistent');
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      await session.bindAdmittedTransports(
        directAdapter: await SecureDirectQuicTransportAdapter.verified(
          endpoint: endpoint,
          peerCode: 'signed-peer',
        ),
        relayAdapter: null,
      );
      await expectLater(
        session.send(
          artifact: channelArtifact(),
          selection: const SecureTransportSelection(
            kind: SecureTransportKind.automatic,
            explicitUserChoice: false,
          ),
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(endpoint.sends, 0);
      expect(session.requiresReopen, isTrue);
      expect((await store.list()).single.canRetry, isFalse);
    },
  );
}

final class _RouteChangeStore implements SecureCommunicationSendRecordStore {
  _RouteChangeStore(this.endpoint, this.failure);
  final _Endpoint endpoint;
  final String failure;
  final inner = InMemorySecureCommunicationSendRecordStore();
  int writes = 0;
  @override
  Future<List<SecureCommunicationSendRecord>> list() => inner.list();
  @override
  Future<SecureCommunicationSendRecord?> read(String id) => inner.read(id);
  @override
  Future<void> write(SecureCommunicationSendRecord record) async {
    writes++;
    if ((writes == 2 && failure == 'before') ||
        (writes >= 2 && failure == 'persistent')) {
      throw const FileSystemException();
    }
    await inner.write(record);
    if (writes == 1) endpoint.available = false;
    if (writes == 2 && failure == 'after') throw const FileSystemException();
  }
}

void _safeRetryTests() {
  test(
    'unavailable direct does not automatically send through ready relay',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final artifact = channelArtifact();
      final fixture = RelayClientFixture(objectBytes: artifact.encode().length);
      addTearDown(fixture.client.close);
      final relay = await fixture.connect();
      final endpoint = _Endpoint()..available = false;
      final direct = await SecureDirectQuicTransportAdapter.verified(
        endpoint: endpoint,
        peerCode: 'signed-peer',
      );
      await session.bindAdmittedTransports(
        directAdapter: direct,
        relayAdapter: relay,
      );
      await expectLater(
        session.send(artifact: artifact, selection: _direct),
        throwsA(CommunicationOperationIssue.transportUnavailable),
      );
      final failed = (await store.list()).single;
      expect(failed.status, SecureCommunicationSendRecordStatus.failed);
      expect(failed.canRetry, isTrue);
      expect(endpoint.sends, 0);
      expect(fixture.requests.map((r) => r.method), ['HEAD']);

      final receipt = await session.resumeSend(
        failed.logicalOperationId,
        selection: _relay,
      );
      expect(receipt.transport, SecureTransportKind.relay);
      expect(fixture.stored, failed.capsule);
      final accepted = (await store.list()).single;
      expect(accepted.status, SecureCommunicationSendRecordStatus.accepted);
      expect(accepted.attempts.map((a) => a.selection.kind), [
        SecureTransportKind.direct,
        SecureTransportKind.relay,
      ]);
      expect(accepted.attempts.map((a) => a.status), [
        SecureCommunicationSendRecordStatus.failed,
        SecureCommunicationSendRecordStatus.accepted,
      ]);
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );

  test('explicit relay retry preserves the original encoded ciphertext after reopen', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final bytes = Uint8List.fromList(
      utf8.encode(' ${utf8.decode(channelArtifact().encode())}\n'),
    );
    final pending = recordFixture(
      capsule: OpaqueDeliveryCapsule(bytes),
      selection: _direct,
    );
    await store.write(pending);
    final failed = pending.settle(SecureCommunicationSendRecordStatus.failed);
    await store.write(failed);
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    final mismatch = RelayClientFixture(objectBytes: bytes.length + 1);
    addTearDown(mismatch.client.close);
    await session.bindAdmittedTransports(
      directAdapter: null,
      relayAdapter: await mismatch.connect(),
    );
    await expectLater(
      session.resumeSend(failed.logicalOperationId, selection: _relay),
      throwsA(isA<SecureTransportLengthMismatch>()),
    );
    final unchanged = (await store.list()).single;
    expect(unchanged.attemptId, failed.attemptId);
    expect(unchanged.canRetry, isTrue);
    expect(mismatch.requests.map((r) => r.method), ['HEAD']);
    final fixture = RelayClientFixture(objectBytes: bytes.length);
    addTearDown(fixture.client.close);
    await session.bindAdmittedTransports(
      directAdapter: null,
      relayAdapter: await fixture.connect(),
    );
    await session.resumeSend(failed.logicalOperationId, selection: _relay);
    expect(fixture.stored, orderedEquals(bytes));
    expect((await store.list()).single.attemptNumber, 2);
  }, timeout: const Timeout(Duration(seconds: 15)));
}

void _uncertainSendTests() {
  for (final cancel in [false, true]) {
    test(
      'direct ${cancel ? 'cancel' : 'timeout'} after dispatch blocks relay after reopen',
      () async {
        final store = InMemorySecureCommunicationSendRecordStore();
        final session = channelSession(sendRecordStore: store);
        addTearDown(session.dispose);
        final endpoint = _Endpoint()..holdSend = cancel;
        final direct = await SecureDirectQuicTransportAdapter.verified(
          endpoint: endpoint,
          peerCode: 'signed-peer',
        );
        await session.bindAdmittedTransports(
          directAdapter: direct,
          relayAdapter: null,
        );
        final failure = expectLater(
          session.send(artifact: channelArtifact(), selection: _direct),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        await endpoint.started.future.timeout(const Duration(seconds: 2));
        if (cancel) await session.cancel();
        await failure;
        final record = (await store.list()).single;
        expect(
          record.status,
          SecureCommunicationSendRecordStatus.indeterminate,
        );
        expect(record.canRetry, isFalse);
        expect(session.requiresReopen, isTrue);

        final reopened = channelSession(sendRecordStore: store);
        addTearDown(reopened.dispose);
        final fixture = RelayClientFixture(objectBytes: record.capsuleLength);
        addTearDown(fixture.client.close);
        await reopened.bindAdmittedTransports(
          directAdapter: null,
          relayAdapter: await fixture.connect(),
        );
        await expectLater(
          reopened.resumeSend(record.logicalOperationId, selection: _relay),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        final newSend = channelSession(sendRecordStore: store);
        addTearDown(newSend.dispose);
        final newFixture = RelayClientFixture(
          objectBytes: record.capsuleLength,
        );
        addTearDown(newFixture.client.close);
        await newSend.bindAdmittedTransports(
          directAdapter: null,
          relayAdapter: await newFixture.connect(),
        );
        await expectLater(
          newSend.send(artifact: channelArtifact(), selection: _relay),
          throwsA(isA<SecureCommunicationDuplicateSendException>()),
        );
        expect(fixture.requests.map((r) => r.method), ['HEAD']);
        expect(newFixture.requests.map((r) => r.method), ['HEAD']);
        expect((await store.list()).single.attemptNumber, 1);
      },
      timeout: const Timeout(Duration(seconds: 15)),
    );
  }
}

class _Endpoint implements CommunicationDirectEndpoint {
  bool available = true;
  bool holdSend = false;
  int sends = 0;
  final started = Completer<void>();
  final cancelled = Completer<void>();

  @override
  String get connectionCode => 'signed-local';
  @override
  Future<Uint8List> rendezvousBinding() async => Uint8List(32);
  @override
  Future<CommunicationDirectStatus> status() async => CommunicationDirectStatus(
    queued: 0,
    remaining: available ? const Duration(seconds: 120) : Duration.zero,
  );
  @override
  Future<void> verifyPeer(String peerCode) async {}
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
    sends++;
    started.complete();
    if (holdSend) await cancelled.future;
    throw TimeoutException('The remote receipt was not observed.');
  }

  @override
  Future<void> cancelSend(
    String peerCode, {
    required String operationId,
  }) async {
    if (!cancelled.isCompleted) cancelled.complete();
  }

  @override
  Future<Uint8List?> take() async => null;
  @override
  void close() {
    available = false;
  }
}
