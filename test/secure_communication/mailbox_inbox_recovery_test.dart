import 'dart:async';
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/communication_artifact.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_task.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_durable_reception.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  _reopenCases();
  _barrierCases();
  _lifecycleCases();
  _discardCases();
  _publicationTimeoutCases();
}

void _publicationTimeoutCases() {
  for (final boundary in [1, 2]) {
    testWidgets(
      'late publication $boundary cannot invoke protocol after timeout',
      (tester) async {
        final catalog = InboxCatalogFixture();
        final held = Completer<void>();
        catalog.beforeWrite = (number) async {
          if (number == boundary) await held.future;
        };
        final store = inboxStore(catalog);
        var calls = 0;
        final reception = SecureCommunicationDurableReception(
          store: store,
          receive: (_) async => calls++,
          commands: InboxCommandsFixture(onReceive: (_) async => calls++),
          prepare: null,
          isCurrent: () => true,
          onVerifying: () {},
        );
        final task = SecureCommunicationChannelTask();
        Object? error;
        if (boundary == 2) {
          await reception.retain(channelArtifact().encode(), task);
        }
        final operation = boundary == 1
            ? reception.retain(channelArtifact().encode(), task)
            : reception.verify(task);
        operation.catchError((Object value) {
          error = value;
        });
        await tester.pump();
        expect(catalog.writes, boundary);
        await tester.pump(const Duration(seconds: 6));
        expect(error, isA<SecureTransportIndeterminateException>());
        held.complete();
        await tester.pump();
        expect(calls, 0);
        expect(
          (await store.list()).single.status,
          boundary == 1
              ? SecureCommunicationInboxStatus.pending
              : SecureCommunicationInboxStatus.processing,
        );
      },
    );
  }
}

void _discardCases() {
  test('stale page cannot discard a different newly received object', () async {
    final store = inboxStore();
    final first = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(first);
    final page = channelSession(inbox: store);
    addTearDown(page.dispose);
    await page.restorePendingMailbox();
    await store.write(first.settle(SecureCommunicationInboxStatus.discarded));
    final original = channelArtifact();
    final second = SecureCommunicationInboxRecord.pending(
      SecureCommunicationArtifact(
        kind: original.kind,
        generation: original.generation,
        senderRole: original.senderRole,
        slot: original.slot + 1,
        bytes: original.bytes,
      ).encode(),
    );
    await store.write(second);
    await expectLater(page.discardPending(), throwsStateError);
    expect((await store.list()).where((r) => r.active).single.id, second.id);
  });
  for (final persisted in [false, true]) {
    test(
      'discard result failure persisted=$persisted never resets the original barrier',
      () async {
        final catalog = InboxCatalogFixture();
        final store = inboxStore(catalog);
        final record = SecureCommunicationInboxRecord.pending(
          channelArtifact().encode(),
        );
        await store.write(record);
        final page = channelSession(inbox: store);
        addTearDown(page.dispose);
        await page.restorePendingMailbox();
        if (persisted) {
          catalog.afterWrite = (_) => throw StateError('Reply lost');
        } else {
          catalog.beforeWrite = (_) async => throw StateError('Write failed');
        }
        await expectLater(
          page.discardPending(),
          throwsA(isA<SecureTransportIndeterminateException>()),
        );
        final restored = (await store.list()).single;
        expect(
          restored.status,
          persisted
              ? SecureCommunicationInboxStatus.discarded
              : SecureCommunicationInboxStatus.pending,
        );
        expect(restored.id, record.id);
        expect(page.requiresReopen, isTrue);
      },
    );
  }
}

void _reopenCases() {
  test('persist before preflight and reopen exact bytes without network or automatic processing', () async {
    final catalog = InboxCatalogFixture();
    final store = inboxStore(catalog);
    final raw = utf8.encode(' ${utf8.decode(channelArtifact().encode())}\n');
    final client = ChannelMailboxClient()..stored = raw;
    final first = channelSession(
      client: client,
      inbox: store,
      prepareDurableReceive: (_) async {
        expect((await store.list()).single.capsule, raw);
        throw CommunicationOperationIssue.sessionMismatch;
      },
    );
    await first.configureMailbox(channelSettings(objectBytes: raw.length));
    await expectLater(
      first.receiveMailbox(),
      throwsA(CommunicationOperationIssue.sessionMismatch),
    );
    first.dispose();
    final retained = (await store.list()).single;
    expect(retained.canContinue, isTrue);
    var calls = 0;
    final reopened = channelSession(
      inbox: inboxStore(catalog),
      receive: (_) async => calls++,
    );
    addTearDown(reopened.dispose);
    await reopened.restorePendingMailbox();
    expect(calls, 0);
    expect(reopened.pendingMailboxRecord!.capsule, retained.capsule);
    expect(reopened.mailboxConfigured, isFalse);
    await reopened.receiveMailbox();
    expect(calls, 1);
    expect(client.gets, 1);
    expect(client.deletes, 0);
    expect(
      (await store.list()).single.status,
      SecureCommunicationInboxStatus.completed,
    );
  });
  test('protocol error retains processing across pages and explicit discard cannot reset fingerprint', () async {
    final store = inboxStore();
    final client = ChannelMailboxClient()..stored = channelArtifact().encode();
    var calls = 0;
    final first = channelSession(
      client: client,
      inbox: store,
      receive: (_) async {
        calls++;
        throw StateError('Result unknown');
      },
    );
    await first.configureMailbox(channelSettings());
    await expectLater(
      first.receiveMailbox(),
      throwsA(CommunicationOperationIssue.recoveryRequired),
    );
    first.dispose();
    final reopened = channelSession(
      client: client,
      inbox: store,
      receive: (_) async => calls++,
    );
    addTearDown(reopened.dispose);
    await reopened.restorePendingMailbox();
    expect(reopened.pendingMailboxUncertain, isTrue);
    await expectLater(
      reopened.receiveMailbox(),
      throwsA(CommunicationOperationIssue.recoveryRequired),
    );
    expect(calls, 1);
    await reopened.discardPending();
    expect(reopened.pending, isFalse);
    expect((await store.list()).single.capsule, isNull);
    await reopened.configureMailbox(channelSettings());
    await expectLater(
      reopened.receiveMailbox(),
      throwsA(CommunicationOperationIssue.inboxAlreadyProcessed),
    );
    expect(reopened.requiresReopen, isFalse);
    expect(calls, 1);
    final original = channelArtifact();
    client.stored = SecureCommunicationArtifact(
      kind: original.kind,
      generation: original.generation,
      senderRole: original.senderRole,
      slot: original.slot + 1,
      bytes: original.bytes,
    ).encode();
    await reopened.receiveMailbox();
    expect(calls, 2);
    expect(client.deletes, 0);
  });
}

void _barrierCases() {
  for (final boundary in [1, 2, 3]) {
    for (final committed in [false, true]) {
      test(
        'publication $boundary failure committed=$committed never crosses an unconfirmed barrier',
        () async {
          final catalog = InboxCatalogFixture();
          if (committed) {
            catalog.afterWrite = (number) {
              if (number == boundary) throw StateError('Reply lost');
            };
          } else {
            catalog.beforeWrite = (number) async {
              if (number == boundary) throw StateError('Write failed');
            };
          }
          final store = inboxStore(catalog);
          var calls = 0;
          final client = ChannelMailboxClient()
            ..stored = channelArtifact().encode();
          final session = channelSession(
            client: client,
            inbox: store,
            receive: (_) async => calls++,
          );
          addTearDown(session.dispose);
          await session.configureMailbox(channelSettings());
          await expectLater(
            session.receiveMailbox(),
            throwsA(isA<SecureTransportIndeterminateException>()),
          );
          expect(calls, boundary == 3 ? 1 : 0);
          final records = await store.list();
          if (boundary == 1 && !committed) {
            expect(records, isEmpty);
          } else {
            final expected = boundary == 3 && committed
                ? SecureCommunicationInboxStatus.completed
                : (boundary == 2 && committed || boundary == 3)
                ? SecureCommunicationInboxStatus.processing
                : SecureCommunicationInboxStatus.pending;
            expect(records.single.status, expected);
          }
        },
      );
    }
  }
  test('missing authenticated store rejects mailbox setup before network handshake', () async {
    final reception = SecureCommunicationDurableReception(
      store: null,
      receive: (_) async {},
      prepare: null,
      isCurrent: () => true,
      onVerifying: () {},
    );
    await expectLater(
      reception.restore(SecureCommunicationChannelTask()),
      throwsStateError,
    );
  });
}

void _lifecycleCases() {
  test('suspension after pending publication preserves retryable object without native invocation', () async {
    final catalog = InboxCatalogFixture();
    final entered = Completer<void>();
    final release = Completer<void>();
    catalog.afterWrite = (_) => entered.complete();
    var calls = 0;
    final store = inboxStore(catalog);
    final session = channelSession(
      inbox: store,
      client: ChannelMailboxClient()..stored = channelArtifact().encode(),
      prepareDurableReceive: (_) => release.future,
      receive: (_) async => calls++,
    );
    addTearDown(session.dispose);
    await session.configureMailbox(channelSettings());
    final operation = session.receiveMailbox();
    final failure = expectLater(
      operation,
      throwsA(isA<SecureTransportCancelledException>()),
    );
    await entered.future;
    await session.suspend();
    release.complete();
    await failure;
    expect(calls, 0);
    expect((await store.list()).single.canContinue, isTrue);
  });
  test('dispose after processing starts retains uncertainty even when callback later succeeds', () async {
    final store = inboxStore();
    final entered = Completer<void>();
    final release = Completer<void>();
    final session = channelSession(
      inbox: store,
      client: ChannelMailboxClient()..stored = channelArtifact().encode(),
      receive: (_) async {
        entered.complete();
        await release.future;
      },
    );
    await session.configureMailbox(channelSettings());
    final failure = expectLater(session.receiveMailbox(), throwsA(anything));
    await entered.future;
    session.dispose();
    release.complete();
    await failure;
    expect(
      (await store.list()).single.status,
      SecureCommunicationInboxStatus.processing,
    );
  });
  testWidgets(
    'processing deadline retains barrier and late success cannot settle it',
    (tester) async {
      final store = inboxStore();
      final late = Completer<void>();
      var abandoned = false;
      final reception = SecureCommunicationDurableReception(
        store: store,
        receive: (_) => late.future,
        commands: InboxCommandsFixture(onReceive: (_) => late.future),
        prepare: null,
        isCurrent: () => true,
        onVerifying: () {},
        onProcessingAbandoned: () => abandoned = true,
      );
      final task = SecureCommunicationChannelTask();
      await reception.retain(channelArtifact().encode(), task);
      Object? error;
      reception.verify(task).catchError((Object e) {
        error = e;
      });
      await tester.pump();
      await tester.pump(SecureCommunicationDurableReception.processingBudget);
      expect(error, isA<SecureTransportIndeterminateException>());
      expect(abandoned, isTrue);
      late.complete();
      await tester.pump();
      expect(reception.uncertain, isTrue);
      final records = await store.list();
      expect(records.single.status, SecureCommunicationInboxStatus.processing);
    },
  );
}
