import 'dart:async';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/communication_operation_result.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  _exactRecoveryCases();
  _recoveryLifecycleCases();
}

void _exactRecoveryCases() {
  test('original command is durable before protocol and reopened recovery never reexecutes', () async {
    final store = inboxStore();
    final commands = InboxCommandsFixture(
      onReceive: (artifact) async {
        final record = (await store.list()).single;
        expect(record.status, SecureCommunicationInboxStatus.processing);
        expect(record.command!.matches(artifact), isTrue);
        throw StateError('result lost');
      },
    );
    final first = channelSession(inbox: store, inboxCommands: commands);
    await store.write(
      SecureCommunicationInboxRecord.pending(channelArtifact().encode()),
    );
    await expectLater(
      first.receiveMailbox(),
      throwsA(CommunicationOperationIssue.recoveryRequired),
    );
    final original = (await store.list()).single;
    expect(commands.lastCommand!.toJson(), original.command!.toJson());
    first.dispose();
    final recovery = InboxCommandsFixture(
      onRecover: (artifact, command) async {
        expect(command.toJson(), original.command!.toJson());
        expect(artifact.encode(), original.capsule);
      },
    );
    final reopened = channelSession(inbox: store, inboxCommands: recovery);
    addTearDown(reopened.dispose);
    await reopened.restorePendingMailbox();
    expect(recovery.recovered, 0);
    await reopened.recoverPendingMailbox();
    expect(recovery.recovered, 1);
    expect(recovery.received, 0);
    expect(reopened.pending, isFalse);
    expect(
      (await store.list()).single.status,
      SecureCommunicationInboxStatus.completed,
    );
  });
  test('crash before protocol or mismatched native result preserves the exact processing record', () async {
    final store = inboxStore();
    final pending = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(pending);
    final original = pending.settle(
      SecureCommunicationInboxStatus.processing,
      command: inboxCommand(channelArtifact()),
    );
    await store.write(original);
    final commands = InboxCommandsFixture();
    final page = channelSession(inbox: store, inboxCommands: commands);
    addTearDown(page.dispose);
    await page.restorePendingMailbox();
    await expectLater(
      page.recoverPendingMailbox(),
      throwsA(CommunicationOperationIssue.recoveryRequired),
    );
    expect((await store.list()).single.toJson(), original.toJson());
    expect(commands.received, 0);
    expect(commands.recovered, 1);
  });
}

void _recoveryLifecycleCases() {
  test(
    'invitation uncertainty never acquires or recovers a session command',
    () async {
      final store = inboxStore();
      final commands = InboxCommandsFixture();
      final page = channelSession(
        inbox: store,
        inboxCommands: commands,
        receive: (_) async => throw StateError('invitation result unknown'),
      );
      addTearDown(page.dispose);
      await store.write(
        SecureCommunicationInboxRecord.pending(
          channelArtifact(kind: 'invitation').encode(),
        ),
      );
      await expectLater(
        page.receiveMailbox(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      expect((await store.list()).single.command, isNull);
      await expectLater(
        page.recoverPendingMailbox(),
        throwsA(CommunicationOperationIssue.recoveryRequired),
      );
      expect(commands.received, 0);
      expect(commands.recovered, 0);
    },
  );
  test(
    'recovery result cannot settle a record after its page is disposed',
    () async {
      final store = inboxStore();
      final pending = SecureCommunicationInboxRecord.pending(
        channelArtifact().encode(),
      );
      await store.write(pending);
      await store.write(
        pending.settle(
          SecureCommunicationInboxStatus.processing,
          command: inboxCommand(channelArtifact()),
        ),
      );
      final entered = Completer<void>();
      final release = Completer<void>();
      final page = channelSession(
        inbox: store,
        inboxCommands: InboxCommandsFixture(
          onRecover: (_, command) async {
            entered.complete();
            await release.future;
          },
        ),
      );
      await page.restorePendingMailbox();
      final failure = expectLater(
        page.recoverPendingMailbox(),
        throwsA(anything),
      );
      await entered.future;
      page.dispose();
      release.complete();
      await failure;
      expect(
        (await store.list()).single.status,
        SecureCommunicationInboxStatus.processing,
      );
    },
  );
}
