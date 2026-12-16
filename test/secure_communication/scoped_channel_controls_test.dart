import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_relay_settings.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_mailbox_dialog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_card_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_relay_dialog.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'authorized_relay_support.dart';
import 'product_flow_support.dart';
import 'loopback_tls.dart';

void main() {
  for (final width in [360.0, 1100.0]) {
    _publicCardControls(width);
    _relayDialog(width);
    _boundRouteDialog(width);
  }
}

void _publicCardControls(double width) {
  testWidgets('public entry actions stay reachable at $width', (tester) async {
    await _size(tester, width);
    final entry = DurablePublicContactCardEntry(
      binding: PublicContactCardIngressEntry(
        entryId: flowBytes(16, 1),
        routeTag: flowBytes(16, 2),
        keyPackageReference: flowBytes(32, 3),
        createdAtSlot: 1,
        expiresAtSlot: 10,
      ),
      reason: null,
    );
    final card = DurablePublicContactCard(
      cardId: flowBytes(16, 4),
      signedBytes: flowBytes(32, 5),
      createdAtSlot: 1,
      expiresAtSlot: 10,
      generation: 1,
      checkpointGeneration: 1,
      entries: [entry],
    );
    var received = 0;
    Widget app(bool enabled) => MaterialApp(
      home: Scaffold(
        body: SingleChildScrollView(
          child: SecureCommunicationPublicCardPanel(
            enabled: enabled,
            canStartPairing: true,
            local: card,
            imported: null,
            onRead: () {},
            onPublish: () {},
            onRotate: () {},
            onExport: () {},
            onImport: () {},
            onSelectLocal: (_) {},
            onSelectPeer: (_) {},
            onReceiveLocal: (value) {
              expect(value, same(entry));
              received++;
            },
          ),
        ),
      ),
    );
    await tester.pumpWidget(app(true));
    await tester.tap(find.text('Public contact cards'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('My one-time entries'));
    await tester.tap(find.text('My one-time entries'));
    await tester.pumpAndSettle();
    final fetch = find.byKey(const ValueKey('public_card_fetch_0'));
    await tester.ensureVisible(fetch);
    await tester.tap(fetch);
    expect(received, 1);
    expect(tester.takeException(), isNull);
    await tester.pumpWidget(app(false));
    expect(tester.widget<TextButton>(fetch).onPressed, isNull);
  });
}

void _relayDialog(double width) {
  testWidgets(
    'relay form rejects mismatched scope and accepts own grant at $width',
    (tester) async {
      await _size(tester, width);
      SecureCommunicationRelaySettings? result;
      await _open(tester, (context) async {
        result = await showCommunicationRelayDialog(
          context,
          admission: FlowAdmission(),
          generation: flowBytes(16, 9),
        );
      });
      await tester.enterText(
        find.byKey(const ValueKey('relay_endpoint')),
        'https://localhost/relay/v1/objects',
      );
      await tester.enterText(
        find.byKey(const ValueKey('relay_certificate')),
        _certificate(),
      );
      await tester.enterText(
        find.byKey(const ValueKey('relay_authorization')),
        relayCredentials(binding: 8),
      );
      final confirm = find.byKey(const ValueKey('relay_configure_confirm'));
      await tester.tap(confirm);
      await tester.pumpAndSettle();
      expect(result, isNull);
      expect(find.textContaining('Invalid grant'), findsOneWidget);
      await tester.enterText(
        find.byKey(const ValueKey('relay_authorization')),
        relayCredentials(),
      );
      await tester.tap(confirm);
      await tester.pumpAndSettle();
      expect(result!.authorization.canSend, isTrue);
      expect(find.byType(AlertDialog), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _boundRouteDialog(double width) {
  testWidgets('public route remains bound in mailbox form at $width', (
    tester,
  ) async {
    await _size(tester, width);
    await _open(tester, (context) async {
      final result = await showCommunicationMailboxDialog(
        context,
        objectBytes: 4,
        boundPublicRoute: relayEncoding(16, 2),
      );
      expect(result!.capability.routeTag, flowBytes(16, 2));
    });
    final route = tester.widget<TextField>(
      find.byKey(const ValueKey('mailbox_route')),
    );
    expect(route.readOnly, isTrue);
    expect(route.controller!.text, relayEncoding(16, 2));
    await tester.enterText(
      find.byKey(const ValueKey('mailbox_endpoint')),
      'https://localhost/v1/objects',
    );
    await tester.enterText(
      find.byKey(const ValueKey('mailbox_certificate')),
      _certificate(),
    );
    await tester.tap(find.byKey(const ValueKey('mailbox_configure_confirm')));
    await tester.pumpAndSettle();
    expect(find.byType(AlertDialog), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

String _certificate() =>
    File('$loopbackTlsRoot/localhost_certificate.pem').readAsStringSync();

Future<void> _size(WidgetTester tester, double width) async {
  tester.view.devicePixelRatio = 1;
  tester.view.physicalSize = Size(width, 900);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(tester.view.resetPhysicalSize);
}

Future<void> _open(
  WidgetTester tester,
  Future<void> Function(BuildContext) action,
) async {
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: Builder(
          builder: (context) => TextButton(
            onPressed: () => action(context),
            child: const Text('Open'),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('Open'));
  await tester.pumpAndSettle();
}
