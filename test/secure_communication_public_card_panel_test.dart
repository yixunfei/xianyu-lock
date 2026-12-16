import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_card_panel.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

Uint8List _bytes(int length, int value) =>
    Uint8List.fromList(List.filled(length, value));

DurablePublicContactCard _card() => DurablePublicContactCard(
  cardId: _bytes(16, 1),
  signedBytes: _bytes(32, 2),
  createdAtSlot: 1,
  expiresAtSlot: 10,
  generation: 1,
  checkpointGeneration: 2,
  entries: [
    for (var i = 0; i < 2; i++)
      DurablePublicContactCardEntry(
        binding: PublicContactCardIngressEntry(
          entryId: _bytes(16, i + 3),
          routeTag: _bytes(16, i + 5),
          keyPackageReference: _bytes(32, i + 7),
          createdAtSlot: 1,
          expiresAtSlot: 10,
        ),
        reason: i == 0 ? null : PublicContactCardBurnReason.reserved,
      ),
  ],
);

Widget _panel({
  ValueChanged<DurablePublicContactCardEntry>? select,
  ValueChanged<DurablePublicContactCardEntry>? receive,
  Uint8List? pendingEntry,
  bool canStart = true,
  bool enabled = true,
}) => MaterialApp(
  locale: const Locale('en'),
  home: Scaffold(
    body: SingleChildScrollView(
      child: SecureCommunicationPublicCardPanel(
        enabled: enabled,
        canStartPairing: canStart,
        pendingLocalEntryId: pendingEntry,
        onReceiveLocal: receive,
        local: _card(),
        imported: null,
        onRead: () {},
        onPublish: () {},
        onRotate: () {},
        onExport: () {},
        onImport: () {},
        onSelectLocal: select ?? (_) {},
        onSelectPeer: (_) {},
      ),
    ),
  ),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);
  for (final (entry, enabled, allowed) in [
    (4, true, true),
    (3, true, false),
    (4, false, false),
  ]) {
    testWidgets('resume control binds original reservation $entry/$enabled', (
      tester,
    ) async {
      var calls = 0;
      await tester.pumpWidget(
        _panel(
          receive: (_) => calls++,
          pendingEntry: _bytes(16, entry),
          canStart: false,
          enabled: enabled,
        ),
      );
      await tester.tap(find.text('Public contact cards'));
      await tester.pumpAndSettle();
      await tester.ensureVisible(find.text('My one-time entries'));
      await tester.tap(find.text('My one-time entries'));
      await tester.pumpAndSettle();
      final button = find.byKey(const ValueKey('public_card_fetch_1'));
      expect(tester.widget<TextButton>(button).onPressed != null, allowed);
      expect(
        tester
            .widget<TextButton>(
              find.byKey(const ValueKey('public_card_fetch_0')),
            )
            .onPressed,
        isNull,
      );
      if (allowed) {
        await tester.ensureVisible(button);
        await tester.tap(button);
        expect(calls, 1);
        expect(find.text('Continue return invitation'), findsOneWidget);
      }
      for (final candidate in tester.widgetList<TextButton>(
        find.widgetWithText(TextButton, 'Use as recipient'),
      )) {
        expect(candidate.onPressed, isNull);
      }
    });
  }

  testWidgets(
    'card controls stay collapsed and guide describes explicit confirmation',
    (tester) async {
      await tester.pumpWidget(_panel());
      expect(find.text('Read local card'), findsNothing);
      await tester.tap(find.text('Public contact cards'));
      await tester.pumpAndSettle();
      expect(find.text('Read local card'), findsOneWidget);
      await tester.tap(find.byTooltip('Public contact card guide'));
      await tester.pumpAndSettle();
      expect(
        find.textContaining('Both parties compare the safety codes'),
        findsOneWidget,
      );
      expect(
        find.textContaining('entries cannot be reused for another pairing'),
        findsOneWidget,
      );
    },
  );

  testWidgets('reserved entries cannot begin a second pairing', (tester) async {
    var calls = 0;
    await tester.pumpWidget(_panel(select: (_) => calls++));
    await tester.tap(find.text('Public contact cards'));
    await tester.pumpAndSettle();
    await tester.ensureVisible(find.text('My one-time entries'));
    await tester.tap(
      find.byKey(
        const PageStorageKey('secure-communication-public-card-local-entries'),
      ),
    );
    await tester.pumpAndSettle();
    final buttons = find.widgetWithText(TextButton, 'Use as recipient');
    expect(buttons, findsNWidgets(2));
    expect(tester.widget<TextButton>(buttons.at(1)).onPressed, isNull);
    await tester.ensureVisible(buttons.first);
    await tester.tap(buttons.first);
    expect(calls, 1);
  });
}
