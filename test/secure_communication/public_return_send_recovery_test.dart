import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/secure_communication_limits.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_card_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/online_return_transport.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_return_send.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_send_record_store.dart';

import 'channel_session_support.dart';
import 'public_return_send_support.dart';

void main() {
  _initialFailure();
  _successfulRecovery();
  _blockedRecovery();
  _staleRecovery();
  _lateBoundaries();
  _cancelDuringRevalidation();
}

void _initialFailure() {
  test(
    'initial return send records its card binding before channel failure',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final logicalId =
          SecureCommunicationPublicReturnSend.newLogicalOperationId(
            returnCard(),
          );
      await expectLater(
        session.send(
          artifact: returnArtifact(),
          logicalOperationId: logicalId,
          selection: channelMailboxSelection,
        ),
        throwsA(CommunicationOperationIssue.transportUnavailable),
      );
      final failed = (await store.list()).single;
      expect(failed.logicalOperationId, logicalId);
      expect(failed.canRetry, isTrue);
      expect(
        SecureCommunicationPublicReturnSend(session).state(
          record: failed,
          signedCard: returnCard(),
          entry: returnEntry(),
          currentSlot: 12,
        ),
        PublicReturnSendRecoveryState.retryable,
      );
    },
  );
}

void _successfulRecovery() {
  test('reopened sender preserves exact noncanonical bytes, ID and attempt history', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final raw = Uint8List.fromList(
      utf8.encode(' ${utf8.decode(returnArtifact().encode())}\n'),
    );
    final selected = await seedReturnRecord(store, raw: raw);
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    var puts = 0;
    final recovery = SecureCommunicationPublicReturnSend(
      session,
      createTransport: (service, expires, route, capsule, gate) {
        expect(capsule.bytes, raw);
        return OnlineReturnTransport(
          OnlineCardClient.withClient(
            service,
            MockClient((request) async {
              puts++;
              expect(request.method, 'PUT');
              expect(request.headers['authorization'], isNull);
              expect(request.bodyBytes, raw);
              final persisted = (await store.list()).single;
              expect(
                persisted.status,
                SecureCommunicationSendRecordStatus.pending,
              );
              expect(persisted.transportOperationId, isNotNull);
              return http.Response('', 201);
            }),
            expiresAtSlot: expires,
          ),
          route,
          capsule,
          beforeSend: gate,
        );
      },
    );
    expect(
      (await recovery.find(returnEntry()))!.logicalOperationId,
      selected.logicalOperationId,
    );
    await recovery.retry(
      selected: selected,
      signedCard: returnCard(),
      service: returnService(),
      entry: returnEntry(),
      currentSlot: () => 12,
      revalidate: () async {},
    );
    final accepted = (await store.list()).single;
    expect(puts, 1);
    expect(accepted.status, SecureCommunicationSendRecordStatus.accepted);
    expect(accepted.logicalOperationId, selected.logicalOperationId);
    expect(accepted.capsule, raw);
    expect(accepted.attemptNumber, 2);
    expect(
      accepted.attempts.first.status,
      SecureCommunicationSendRecordStatus.failed,
    );
    expect(accepted.attemptId, isNot(selected.attemptId));
    expect(
      SecureCommunicationLimits.isSafeOperationId(accepted.logicalOperationId),
      isTrue,
    );
    await expectLater(
      recovery.retry(
        selected: selected,
        signedCard: returnCard(),
        service: returnService(),
        entry: returnEntry(),
        currentSlot: () => 12,
        revalidate: () async {},
      ),
      throwsStateError,
    );
    expect(puts, 1);
  });
}

void _blockedRecovery() {
  for (final status in [
    SecureCommunicationSendRecordStatus.pending,
    SecureCommunicationSendRecordStatus.indeterminate,
    SecureCommunicationSendRecordStatus.accepted,
  ]) {
    test('$status cannot construct a transport or resend', () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final record = await seedReturnRecord(store, status: status);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final recovery = SecureCommunicationPublicReturnSend(
        session,
        createTransport: (_, _, _, _, _) =>
            throw StateError('must not configure'),
      );
      final state = recovery.state(
        record: record,
        signedCard: returnCard(),
        entry: returnEntry(),
        currentSlot: 12,
      );
      expect(
        state,
        status == SecureCommunicationSendRecordStatus.accepted
            ? PublicReturnSendRecoveryState.accepted
            : PublicReturnSendRecoveryState.uncertain,
      );
      await expectLater(
        recovery.retry(
          selected: record,
          signedCard: returnCard(),
          service: returnService(),
          entry: returnEntry(),
          currentSlot: () => 12,
          revalidate: () async {},
        ),
        throwsStateError,
      );
      expect((await store.list()).single.attemptNumber, 1);
      expect(session.onlineReturn, isNull);
    });
  }
  for (final kind in [
    'different-card',
    'old-unbound-record',
    'expired',
    'wrong-envelope',
  ]) {
    test('$kind cannot open an online retry', () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final record = await seedReturnRecord(
        store,
        logicalId: kind == 'old-unbound-record' ? 'old-logical-id' : null,
        raw: kind == 'wrong-envelope'
            ? channelArtifact(kind: 'invitation').encode()
            : null,
      );
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      var configured = false;
      final recovery = SecureCommunicationPublicReturnSend(
        session,
        createTransport: (_, _, _, _, _) {
          configured = true;
          throw StateError('must not configure');
        },
      );
      await expectLater(
        recovery.retry(
          selected: record,
          signedCard: returnCard(kind == 'different-card' ? 2 : 1),
          service: returnService(),
          entry: returnEntry(),
          currentSlot: () => kind == 'expired' ? 20 : 12,
          revalidate: () async {},
        ),
        throwsStateError,
      );
      expect(configured, isFalse);
    });
  }
}

void _staleRecovery() {
  test('a changed failed attempt requires a fresh user decision', () async {
    final store = InMemorySecureCommunicationSendRecordStore();
    final selected = await seedReturnRecord(store);
    final next = selected.beginRetry(
      attemptId: 'another-attempt',
      selection: channelMailboxSelection,
      updatedAt: DateTime.now().toUtc(),
    );
    await store.write(next);
    await store.write(next.settle(SecureCommunicationSendRecordStatus.failed));
    final session = channelSession(sendRecordStore: store);
    addTearDown(session.dispose);
    final recovery = SecureCommunicationPublicReturnSend(session);
    await expectLater(
      recovery.retry(
        selected: selected,
        signedCard: returnCard(),
        service: returnService(),
        entry: returnEntry(),
        currentSlot: () => 12,
        revalidate: () async {},
      ),
      throwsStateError,
    );
    expect(session.onlineReturn, isNull);
    await expectLater(
      session.resumeSend(
        selected.logicalOperationId,
        expectedAttemptId: selected.attemptId,
        selection: channelMailboxSelection,
      ),
      throwsStateError,
    );
    expect((await store.list()).single.attemptNumber, 2);
  });
}

void _lateBoundaries() {
  for (final change in ['expired', 'withdrawn', 'network-failure']) {
    test('late $change preserves the send barrier', () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final selected = await seedReturnRecord(store);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      var now = 12;
      var admitted = true;
      var puts = 0;
      final recovery = SecureCommunicationPublicReturnSend(
        session,
        createTransport: (service, expires, route, capsule, gate) =>
            OnlineReturnTransport(
              OnlineCardClient.withClient(
                service,
                MockClient((_) async {
                  puts++;
                  throw http.ClientException('lost reply');
                }),
                expiresAtSlot: expires,
              ),
              route,
              capsule,
              beforeSend: () async {
                if (change == 'expired') now = 20;
                if (change == 'withdrawn') admitted = false;
                await gate();
              },
            ),
      );
      await expectLater(
        recovery.retry(
          selected: selected,
          signedCard: returnCard(),
          service: returnService(),
          entry: returnEntry(),
          currentSlot: () => now,
          revalidate: () async {
            if (!admitted) throw StateError('Pairing changed');
          },
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      expect(puts, change == 'network-failure' ? 1 : 0);
      final blocked = (await store.list()).single;
      expect(blocked.uncertain, isTrue);
      expect(blocked.capsule, selected.capsule);
      final reopened = channelSession(sendRecordStore: store);
      addTearDown(reopened.dispose);
      await expectLater(
        SecureCommunicationPublicReturnSend(reopened).retry(
          selected: blocked,
          signedCard: returnCard(),
          service: returnService(),
          entry: returnEntry(),
          currentSlot: () => 12,
          revalidate: () async {},
        ),
        throwsStateError,
      );
    });
  }
}

void _cancelDuringRevalidation() {
  test(
    'cancel during final pairing check prevents a late HTTP request',
    () async {
      final store = InMemorySecureCommunicationSendRecordStore();
      final selected = await seedReturnRecord(store);
      final session = channelSession(sendRecordStore: store);
      addTearDown(session.dispose);
      final reached = Completer<void>();
      final release = Completer<void>();
      var puts = 0;
      final recovery = SecureCommunicationPublicReturnSend(
        session,
        createTransport: (service, expires, route, capsule, gate) =>
            OnlineReturnTransport(
              OnlineCardClient.withClient(
                service,
                MockClient((_) async {
                  puts++;
                  return http.Response('', 201);
                }),
                expiresAtSlot: expires,
              ),
              route,
              capsule,
              beforeSend: () async {
                reached.complete();
                await release.future;
                await gate();
              },
            ),
      );
      final assertion = expectLater(
        recovery.retry(
          selected: selected,
          signedCard: returnCard(),
          service: returnService(),
          entry: returnEntry(),
          currentSlot: () => 12,
          revalidate: () async {},
        ),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await reached.future.timeout(const Duration(seconds: 2));
      await session.cancel();
      release.complete();
      await assertion.timeout(const Duration(seconds: 2));
      await Future<void>.delayed(Duration.zero);
      expect(puts, 0);
      expect((await store.list()).single.uncertain, isTrue);
    },
    timeout: const Timeout(Duration(seconds: 5)),
  );
}
