import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_channel_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_session_controls.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_shell.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';
import 'navigation_test_support.dart';

void main() {
  testWidgets('pending inbox stays visible and navigation never processes it', (
    tester,
  ) async {
    final store = inboxStore();
    final record = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(record);
    var receives = 0;
    final commands = InboxCommandsFixture(
      onReceive: (_) async => receives++,
      onRecover: (_, command) async {},
    );
    final session = channelSession(inbox: store, inboxCommands: commands);
    addTearDown(session.dispose);
    await session.restorePendingMailbox();
    await tester.pumpWidget(
      _surface(
        SecureCommunicationChannelPanel(
          session: session,
          enabled: true,
          outgoing: null,
          selectedTransport: channelMailboxSelection.kind,
          run: (action) => action(),
          send: () async {},
          save: () async {},
          importFile: () async {},
          cancel: session.cancel,
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('Local ciphertext awaits verification'), findsOneWidget);
    expect(
      find.byKey(const ValueKey('communication_mailbox_receive')),
      findsNothing,
    );
    await tester.tap(
      find.byKey(const ValueKey('communication_pending_shortcut')),
    );
    await tester.pumpAndSettle();
    expect(receives, 0);
    expect(session.pendingMailboxRecord!.capsule, record.capsule);
    final receive = find.byKey(const ValueKey('communication_mailbox_receive'));
    await tester.ensureVisible(receive);
    await tester.tap(receive);
    await tester.pumpAndSettle();
    expect(receives, 1);
    expect(session.pending, isFalse);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 30)));

  _registerSessionActionGates();
}

void _registerSessionActionGates() {
  testWidgets('active session and recovery destinations retain action gates', (
    tester,
  ) async {
    final actions = <SecureCommunicationSessionAction>[];
    await tester.pumpWidget(
      _surface(
        SecureCommunicationSessionControls(
          enabled: true,
          recoveryRequired: false,
          canRecover: true,
          role: 1,
          phase: 3,
          epoch: 2,
          coordinatesEpoch: false,
          onAction: actions.add,
        ),
      ),
    );
    final send = find.byKey(const ValueKey('secure_durable_send'));
    expect(tester.widget<ButtonStyleButton>(send).onPressed, isNotNull);
    expect(
      tester
          .widget<ButtonStyleButton>(
            find.byKey(const ValueKey('secure_durable_commit')),
          )
          .onPressed,
      isNull,
    );
    await tester.tap(send);
    expect(actions, [SecureCommunicationSessionAction.send]);
    await navigateCommunication(tester, SecureCommunicationDestination.history);
    expect(send, findsNothing);
    await tester.tap(find.text('More conversation actions'));
    await tester.pumpAndSettle();
    expect(actions, [SecureCommunicationSessionAction.send]);
    await tester.tap(find.byKey(const ValueKey('secure_durable_recover')));
    expect(actions.last, SecureCommunicationSessionAction.recover);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 30)));
}

Widget _surface(Widget child) {
  var selected = SecureCommunicationDestination.conversation;
  return MaterialApp(
    home: StatefulBuilder(
      builder: (context, setState) {
        void select(SecureCommunicationDestination value) =>
            setState(() => selected = value);
        return SecureCommunicationNavigation(
          selected: selected,
          onSelected: select,
          child: SecureCommunicationShell(
            title: 'Secure communication',
            selected: selected,
            onSelected: select,
            child: child,
          ),
        );
      },
    ),
  );
}
