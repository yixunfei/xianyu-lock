import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/inbox_record.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_carrier_panel.dart';

import 'channel_session_support.dart';
import 'inbox_support.dart';

void main() {
  for (final width in [360.0, 1100.0]) {
    _pendingTest(width);
    _processingTest(width);
  }
  _invitationTest();
}

void _pendingTest(double width) {
  testWidgets('restore and continue pending public reception at $width', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(Size(width, 1100));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final store = inboxStore();
    final pending = SecureCommunicationInboxRecord.pending(
      channelArtifact().encode(),
    );
    await store.write(pending);
    final commands = InboxCommandsFixture();
    final page = channelSession(publicInbox: store, inboxCommands: commands);
    addTearDown(page.dispose);
    var exports = 0;
    await _mount(
      tester,
      page,
      export: () async {
        expect(page.pendingPublicRecord!.capsule, pending.capsule);
        exports++;
      },
    );
    await _tap(tester, 'communication_public_restore');
    expect(page.pendingPublic, isTrue);
    expect(commands.received, 0);
    expect(
      tester.widget<TextFormField>(_key('communication_public_url')).enabled,
      isFalse,
    );
    await _tap(tester, 'communication_public_export_pending');
    expect(exports, 1);
    expect(page.pendingPublic, isTrue);
    await _tap(tester, 'communication_public_receive');
    expect(commands.received, 1);
    expect(page.pendingPublic, isFalse);
    expect(tester.takeException(), isNull);
  });
}

void _processingTest(double width) {
  testWidgets('uncertain public reception offers exact recovery at $width', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(Size(width, 1100));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final store = inboxStore();
    final artifact = channelArtifact();
    final pending = SecureCommunicationInboxRecord.pending(artifact.encode());
    await store.write(pending);
    await store.write(
      pending.settle(
        SecureCommunicationInboxStatus.processing,
        command: inboxCommand(artifact),
      ),
    );
    final commands = InboxCommandsFixture(onRecover: (_, _) async {});
    final page = channelSession(publicInbox: store, inboxCommands: commands);
    addTearDown(page.dispose);
    await _mount(tester, page);
    await _tap(tester, 'communication_public_restore');
    expect(
      tester
          .widget<OutlinedButton>(_key('communication_public_receive'))
          .onPressed,
      isNull,
    );
    expect(page.pendingPublicUncertain, isTrue);
    await _tap(tester, 'communication_public_recover_command');
    expect(commands.recovered, 1);
    expect(commands.received, 0);
    expect(page.pendingPublic, isFalse);
    expect(tester.takeException(), isNull);
  });
}

void _invitationTest() {
  testWidgets(
    'uncertain invitation has no command recovery and awaits discard',
    (tester) async {
      final store = inboxStore();
      final pending = SecureCommunicationInboxRecord.pending(
        channelArtifact(kind: 'invitation').encode(),
      );
      await store.write(pending);
      await store.write(
        pending.settle(SecureCommunicationInboxStatus.processing),
      );
      final page = channelSession(publicInbox: store);
      addTearDown(page.dispose);
      await _mount(tester, page);
      await _tap(tester, 'communication_public_restore');
      expect(_key('communication_public_recover_command'), findsNothing);
      expect(
        tester
            .widget<OutlinedButton>(_key('communication_public_receive'))
            .onPressed,
        isNull,
      );
      await _tap(tester, 'communication_public_discard');
      await tester.tap(find.text('Discard permanently'));
      await tester.pumpAndSettle();
      expect(page.pendingPublic, isFalse);
      expect(
        (await store.list()).single.status,
        SecureCommunicationInboxStatus.discarded,
      );
      expect(tester.takeException(), isNull);
    },
  );
}

Finder _key(String name) => find.byKey(ValueKey(name));

Future<void> _tap(WidgetTester tester, String name) async {
  await tester.ensureVisible(_key(name));
  await tester.tap(_key(name));
  await tester.pumpAndSettle();
}

Future<void> _mount(
  WidgetTester tester,
  SecureCommunicationChannelSession page, {
  Future<void> Function()? export,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: SecureCommunicationPublicCarrierPanel(
            session: page,
            enabled: true,
            outgoing: null,
            run: (action) => action(),
            publish: (_) async => fail('Publication must remain disabled'),
            receive: (_, _) async => fail('Restoration must not download'),
            exportPending: export ?? () async {},
          ),
        ),
      ),
    ),
  );
}
