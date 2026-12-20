import 'package:cipher_vault_toolbox/src/services/secure_communication_channel_session.dart';

import 'dart:convert';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/transport_ports.dart';

import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/transport_capability_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_mailbox_settings.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_channel_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_mailbox_dialog.dart';

import 'channel_session_support.dart';
import 'loopback_tls.dart';

void main() {
  _settingsTests();
  _widgetTests();
}

void _settingsTests() {
  test(
    'mailbox settings require canonical route, exact size and HTTPS trust',
    () {
      final pem = File('$loopbackTlsRoot/localhost_certificate.pem')
          .readAsStringSync();
      final route = base64Url.encode(List.filled(16, 7)).replaceAll('=', '');
      SecureCommunicationMailboxSettings parse({
        String? endpoint,
        String? tag,
        String? size,
      }) => SecureCommunicationMailboxSettings.parse(
        endpoint: endpoint ?? 'https://mailbox.example/v1/objects',
        routeTag: tag ?? route,
        objectBytes: size ?? '500',
        certificatePem: pem,
      );
      expect(parse().capability.bucketBytes, 500);
      expect(
        () => parse(endpoint: 'http://mailbox.example/v1/objects'),
        throwsFormatException,
      );
      expect(
        () => parse(endpoint: 'https://mailbox.example:8443/v1/objects'),
        throwsFormatException,
      );
      expect(() => parse(tag: 'bad'), throwsFormatException);
      expect(
        () => parse(tag: base64Url.encode(List.filled(16, 0))),
        throwsFormatException,
      );
      expect(() => parse(size: '0'), throwsFormatException);
      expect(() => parse(size: '786433'), throwsFormatException);
    },
  );
}

void _widgetTests() {
  testWidgets('air gap has one local file action and no second send', (
    tester,
  ) async {
    final session = channelSession();
    addTearDown(session.dispose);
    var calls = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: SecureCommunicationChannelPanel(
              session: session,
              enabled: true,
              outgoing: channelArtifact(),
              selectedTransport: SecureTransportKind.airGap,
              run: (action) => action(),
              send: () async => calls++,
              save: () async => fail('duplicate save'),
              importFile: () async {},
              cancel: session.cancel,
            ),
          ),
        ),
      ),
    );
    expect(
      find.byKey(const ValueKey('communication_channel_file')),
      findsNothing,
    );
    final send = find.byKey(const ValueKey('communication_channel_send'));
    await tester.ensureVisible(send);
    await tester.tap(send);
    await tester.pump();
    expect(calls, 1);
  });

  _mailboxPhaseTests();
  _mailboxLengthTests();
  _layoutAndConfigurationTests();
}

void _mailboxPhaseTests() {
  testWidgets(
    'mailbox controls preserve idle versus delivery completion phases',
    (tester) async {
      final client = ChannelMailboxClient();
      final session = channelSession(client: client);
      addTearDown(session.dispose);
      await tester.runAsync(() => session.configureMailbox(channelSettings()));
      expect(session.phase, SecureCommunicationChannelPhase.idle);
      Future<void>? pendingAction;
      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: SingleChildScrollView(
              child: SecureCommunicationChannelPanel(
                session: session,
                enabled: true,
                outgoing: channelArtifact(),
                selectedTransport: SecureTransportKind.mailbox,
                run: (action) => pendingAction = action(),
                send: () => session.send(
                  artifact: channelArtifact(),
                  selection: channelMailboxSelection,
                ),
                save: () async {},
                importFile: () async {},
                cancel: session.cancel,
              ),
            ),
          ),
        ),
      );
      Future<void> tap(String key) async {
        final button = find.byKey(ValueKey(key));
        await tester.ensureVisible(button);
        await tester.runAsync(() async {
          await tester.tap(button);
          await pendingAction;
        });
        await tester.pumpAndSettle();
      }

      await tap('communication_mailbox_restore');
      expect(session.phase, SecureCommunicationChannelPhase.idle);
      await tap('communication_channel_send');
      expect(session.phase, SecureCommunicationChannelPhase.accepted);
      await tap('communication_mailbox_receive');
      expect(session.phase, SecureCommunicationChannelPhase.accepted);
      await session.disconnectMailbox();
      expect(session.phase, SecureCommunicationChannelPhase.idle);
      expect(session.mailboxConfigured, isFalse);
    },
  );
}

void _layoutAndConfigurationTests() {
  testWidgets('channel controls fit narrow layout and invoke file action', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(320, 900));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    final session = channelSession();
    addTearDown(session.dispose);
    var saves = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: SecureCommunicationChannelPanel(
              session: session,
              enabled: true,
              outgoing: channelArtifact(),
              selectedTransport: SecureTransportKind.mailbox,
              run: (action) => action(),
              send: () async {},
              save: () async => saves++,
              importFile: () async {},
              cancel: session.cancel,
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.byKey(const ValueKey('communication_channel_file')));
    expect(saves, 1);
    expect(tester.takeException(), isNull);
  });

  testWidgets('mailbox dialog validates and returns configured object', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(360, 780));
    addTearDown(() => tester.binding.setSurfaceSize(null));
    SecureCommunicationMailboxSettings? returned;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Builder(
            builder: (context) => TextButton(
              onPressed: () async =>
                  returned = await showCommunicationMailboxDialog(
                    context,
                    objectBytes: 500,
                  ),
              child: const Text('Open'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('mailbox_configure_confirm')));
    await tester.pump();
    expect(
      find.text('Invalid endpoint, route tag, object length or certificate'),
      findsOneWidget,
    );
    await tester.enterText(
      find.byKey(const ValueKey('mailbox_endpoint')),
      'https://mailbox.example/v1/objects',
    );
    await tester.enterText(
      find.byKey(const ValueKey('mailbox_route')),
      base64Url.encode(List.filled(16, 9)),
    );
    await tester.enterText(
      find.byKey(const ValueKey('mailbox_certificate')),
      File('$loopbackTlsRoot/localhost_certificate.pem').readAsStringSync(),
    );
    await tester.ensureVisible(
      find.byKey(const ValueKey('mailbox_configure_confirm')),
    );
    await tester.tap(find.byKey(const ValueKey('mailbox_configure_confirm')));
    await tester.pumpAndSettle();
    expect(returned?.capability.bucketBytes, 500);
    expect(tester.takeException(), isNull);
  });
}

void _mailboxLengthTests() {
  testWidgets('incoming length remains editable while outgoing is retained', (
    tester,
  ) async {
    final session = channelSession();
    addTearDown(session.dispose);
    final artifact = channelArtifact();
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: SingleChildScrollView(
            child: SecureCommunicationChannelPanel(
              session: session,
              enabled: true,
              outgoing: artifact,
              selectedTransport: SecureTransportKind.mailbox,
              run: (action) async {
                try {
                  await action();
                } on SecureTransportCancelledException {
                  return;
                }
              },
              send: () async {},
              save: () async {},
              importFile: () async {},
              cancel: session.cancel,
            ),
          ),
        ),
      ),
    );
    for (final sending in [true, false]) {
      final button = find.byKey(
        ValueKey(
          sending
              ? 'communication_mailbox_configure_send'
              : 'communication_mailbox_configure',
        ),
      );
      await tester.ensureVisible(button);
      await tester.tap(button);
      await tester.pumpAndSettle();
      final field = find.byKey(const ValueKey('mailbox_object_bytes'));
      final length = tester.widget<TextField>(field);
      expect(length.readOnly, sending);
      if (sending) {
        expect(length.controller!.text, artifact.encode().length.toString());
      } else {
        expect(length.controller!.text, isEmpty);
        await tester.enterText(field, '123');
        expect(length.controller!.text, '123');
      }
      Navigator.pop(tester.element(field));
      await tester.pumpAndSettle();
    }
  });
}
