import 'dart:async';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_durable_reception.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_native_inbox_store.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  _restoreCases();
  _commandCases();
  _barrierCases();
  _concurrencyCases();
  _lifecycleCases();
  _timeoutCases();
}

void _restoreCases() {
  test(
    'public product store resolves an independent support directory',
    () async {
      final catalog = InboxCatalogFixture();
      final store =
          NativeSecureCommunicationInboxStore.publicReceptionInSupportDirectory(
            () async => Directory.systemTemp,
            catalog: catalog,
          );
      await store.list();
      expect(catalog.directory, endsWith('public-reception-records'));
    },
  );

  test(
    'page disposal preserves pending ciphertext; reopening needs no download',
    () async {
      final store = inboxStore();
      final artifact = channelArtifact();
      await store.write(
        SecureCommunicationInboxRecord.pending(artifact.encode()),
      );
      final first = channelSession(publicInbox: store);
      await first.restorePublicReception();
      expect(first.pendingPublicRecord!.capsule, artifact.encode());
      first.dispose();
      final commands = InboxCommandsFixture();
      final reopened = channelSession(
        publicInbox: store,
        inboxCommands: commands,
      );
      addTearDown(reopened.dispose);
      await reopened.restorePublicReception();
      expect(commands.received, 0);
      expect(reopened.phase, SecureCommunicationChannelPhase.idle);
      await reopened.continuePublicReception();
      expect(commands.received, 1);
      expect(reopened.pendingPublic, isFalse);
      expect(
        (await store.list()).single.status,
        SecureCommunicationInboxStatus.completed,
      );
      await expectLater(
        store.write(SecureCommunicationInboxRecord.pending(artifact.encode())),
        throwsStateError,
      );
    },
  );
}

void _commandCases() {
  test(
    'uncertain receive restores only its original command, never reexecutes',
    () async {
      final store = inboxStore();
      await store.write(
        SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
      );
      final commands = InboxCommandsFixture(
        onReceive: (artifact) async {
          final saved = (await store.list()).single;
          expect(saved.status, SecureCommunicationInboxStatus.processing);
          expect(saved.command!.matches(artifact), isTrue);
          throw StateError('Result delivery lost');
        },
      );
      final first = channelSession(publicInbox: store, inboxCommands: commands);
      await first.restorePublicReception();
      await expectLater(
        first.continuePublicReception(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      final saved = (await store.list()).single;
      first.dispose();
      final recovery = InboxCommandsFixture(
        onRecover: (artifact, command) async {
          expect(artifact.encode(), saved.capsule);
          expect(command.toJson(), saved.command!.toJson());
        },
      );
      final reopened = channelSession(
        publicInbox: store,
        inboxCommands: recovery,
      );
      addTearDown(reopened.dispose);
      await reopened.restorePublicReception();
      expect(reopened.pendingPublicUncertain, isTrue);
      await expectLater(
        reopened.continuePublicReception(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      expect(recovery.received, 0);
      await reopened.recoverPublicReception();
      expect(recovery.recovered, 1);
      expect(recovery.received, 0);
      expect(reopened.pendingPublic, isFalse);
    },
  );

  test(
    'invitation uncertainty keeps a barrier without fabricating a command',
    () async {
      final store = inboxStore();
      await store.write(
        SecureCommunicationInboxRecord.pending(
          channelArtifact(kind: 'invitation').encode(),
        ),
      );
      final commands = InboxCommandsFixture();
      final page = channelSession(
        publicInbox: store,
        inboxCommands: commands,
        receive: (_) async => throw StateError('Unknown invitation result'),
      );
      addTearDown(page.dispose);
      await page.restorePublicReception();
      await expectLater(
        page.continuePublicReception(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      await expectLater(
        page.recoverPublicReception(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      expect(page.pendingPublicRecord!.command, isNull);
      expect(page.pendingPublicUncertain, isTrue);
      expect(commands.received + commands.recovered, 0);
      await page.discardPublicReception();
      expect(
        (await store.list()).single.status,
        SecureCommunicationInboxStatus.discarded,
      );
    },
  );
}

void _barrierCases() {
  test('failed processing publication never invokes the protocol', () async {
    final catalog = InboxCatalogFixture();
    final store = inboxStore(catalog);
    await store.write(
      SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
    );
    catalog.beforeWrite = (_) async => throw StateError('Disk full');
    final commands = InboxCommandsFixture();
    final page = channelSession(publicInbox: store, inboxCommands: commands);
    addTearDown(page.dispose);
    await page.restorePublicReception();
    await expectLater(
      page.continuePublicReception(),
      throwsA(isA<Exception>()),
    );
    expect(commands.received, 0);
    expect(page.pendingPublicUncertain, isTrue);
    expect(
      (await store.list()).single.status,
      SecureCommunicationInboxStatus.pending,
    );
  });

  test(
    'terminal write failure leaves an exact processing record for recovery',
    () async {
      final catalog = InboxCatalogFixture();
      final store = inboxStore(catalog);
      await store.write(
        SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
      );
      catalog.beforeWrite = (number) async {
        if (number == 3) throw StateError('Disk full');
      };
      final commands = InboxCommandsFixture();
      final page = channelSession(publicInbox: store, inboxCommands: commands);
      addTearDown(page.dispose);
      await page.restorePublicReception();
      await expectLater(
        page.continuePublicReception(),
        throwsA(isA<Exception>()),
      );
      expect(commands.received, 1);
      final saved = (await store.list()).single;
      expect(saved.status, SecureCommunicationInboxStatus.processing);
      expect(saved.command!.toJson(), commands.lastCommand!.toJson());
    },
  );
}

void _concurrencyCases() {
  test(
    'two pages cannot both invoke protocol for the same public object',
    () async {
      final store = inboxStore();
      await store.write(
        SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
      );
      final entered = Completer<void>();
      final release = Completer<void>();
      final commands = InboxCommandsFixture(
        onReceive: (_) async {
          entered.complete();
          await release.future;
        },
      );
      final first = channelSession(publicInbox: store, inboxCommands: commands);
      final second = channelSession(
        publicInbox: store,
        inboxCommands: commands,
      );
      addTearDown(first.dispose);
      addTearDown(second.dispose);
      await first.restorePublicReception();
      await second.restorePublicReception();
      final result = first.continuePublicReception();
      await entered.future;
      await expectLater(second.continuePublicReception(), throwsStateError);
      expect(commands.received, 1);
      release.complete();
      await result;
    },
  );

  test('stale page cannot discard a newer selection', () async {
    final store = inboxStore();
    final old = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(old);
    final page = channelSession(publicInbox: store);
    addTearDown(page.dispose);
    await page.restorePublicReception();
    await store.write(old.settle(SecureCommunicationInboxStatus.discarded));
    final next = SecureCommunicationInboxRecord.pending(
      channelArtifact(kind: 'invitation').encode(),
    );
    await store.write(next);
    await expectLater(page.discardPublicReception(), throwsStateError);
    expect(page.pendingPublicRecord!.id, next.id);
    expect(
      (await store.list()).last.status,
      SecureCommunicationInboxStatus.pending,
    );
  });
}

void _lifecycleCases() {
  test(
    'late protocol completion after disposal never clears processing',
    () async {
      final store = inboxStore();
      await store.write(
        SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
      );
      final entered = Completer<void>();
      final release = Completer<void>();
      final page = channelSession(
        publicInbox: store,
        receive: (_) async {
          entered.complete();
          await release.future;
        },
      );
      await page.restorePublicReception();
      final result = expectLater(
        page.continuePublicReception(),
        throwsA(isA<SecureTransportIndeterminateException>()),
      );
      await entered.future;
      page.dispose();
      release.complete();
      await result;
      expect(
        (await store.list()).single.status,
        SecureCommunicationInboxStatus.processing,
      );
    },
  );
}

void _timeoutCases() {
  testWidgets('processing timeout retains barrier after a late callback', (
    tester,
  ) async {
    final store = inboxStore();
    await store.write(
      SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
    );
    final release = Completer<void>();
    var calls = 0;
    final page = channelSession(
      publicInbox: store,
      receive: (_) async {
        calls++;
        await release.future;
      },
    );
    addTearDown(page.dispose);
    await page.restorePublicReception();
    final result = expectLater(
      page.continuePublicReception(),
      throwsA(isA<Exception>()),
    );
    await tester.pump();
    expect(calls, 1);
    await tester.pump(SecureCommunicationDurableReception.processingBudget);
    await result;
    expect(page.requiresReopen, isTrue);
    release.complete();
    await tester.pump();
    expect(
      (await store.list()).single.status,
      SecureCommunicationInboxStatus.processing,
    );
  });

  testWidgets('write timeout keeps the queue until actual publication ends', (
    tester,
  ) async {
    final catalog = InboxCatalogFixture();
    final store = inboxStore(catalog);
    await store.write(
      SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
    );
    final release = Completer<void>();
    catalog.beforeWrite = (_) => release.future;
    final commands = InboxCommandsFixture();
    final page = channelSession(publicInbox: store, inboxCommands: commands);
    addTearDown(page.dispose);
    await page.restorePublicReception();
    final result = expectLater(
      page.continuePublicReception(),
      throwsA(isA<Exception>()),
    );
    await tester.pump();
    await tester.pump(const Duration(seconds: 6));
    await result;
    var listed = false;
    final queued = store.list().then((records) {
      listed = true;
      return records;
    });
    await tester.pump();
    expect(listed, isFalse);
    release.complete();
    await tester.pump();
    expect(
      (await queued).single.status,
      SecureCommunicationInboxStatus.processing,
    );
    expect(commands.received, 0);
  });
}
