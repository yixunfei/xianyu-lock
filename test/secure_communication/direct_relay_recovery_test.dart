import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:convert';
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
  _safeRetryTests();
  _uncertainSendTests();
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
