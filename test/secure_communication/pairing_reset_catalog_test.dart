import 'dart:typed_data';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_catalog.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/public_contact_card_ingress.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/domain/pending_pairing_setup.dart';

import 'product_flow_support.dart';

void main() {
  _dialogTests();
  for (final scenario in [
    'missing gateway',
    'missing card',
    'rotated',
    'unreadable',
    'reserved',
    'rejected',
  ]) {
    testWidgets('pairing reset: $scenario', (tester) async {
      final fixture = ProductFlowFixture()
        ..setup = SecureCommunicationPendingPairingSetup(
          revision: 1,
          generation: flowBytes(16, 9),
          role: 2,
          publicCardRecipient: true,
        );
      final key = GlobalKey<ProductFlowState>();
      await tester.pumpWidget(
        MaterialApp(home: ProductFlowHarness(fixture, key: key)),
      );
      final state = key.currentState!;
      final catalog = _Catalog(scenario);
      if (scenario != 'missing gateway') state.resetCatalog = catalog;
      if (scenario == 'rejected') {
        await expectLater(
          state.resetPairing(),
          throwsA(CommunicationOperationIssue.publicEntryRetirementFailed),
        );
        expect(fixture.setup, isNotNull);
      } else {
        await state.resetPairing();
        expect(fixture.setup, isNull);
      }
      expect(
        catalog.rejects,
        scenario == 'reserved' || scenario == 'rejected' ? 1 : 0,
      );
      if (catalog.rejects > 0) {
        expect(catalog.reason, PublicContactCardBurnReason.consumptionRejected);
      }
    });
  }
}

void _dialogTests() {
  for (final mode in ['ordinary', 'public', 'view']) {
    testWidgets('reset confirmation explains $mode and focuses cancellation', (
      tester,
    ) async {
      final fixture = ProductFlowFixture();
      if (mode != 'view') {
        fixture.setup = SecureCommunicationPendingPairingSetup(
          revision: 1,
          generation: flowBytes(16, 9),
          role: mode == 'public' ? 2 : 1,
          publicCardRecipient: mode == 'public',
        );
      }
      final key = GlobalKey<ProductFlowState>();
      await tester.pumpWidget(
        MaterialApp(home: ProductFlowHarness(fixture, key: key)),
      );
      final state = key.currentState!..showResetDialog = true;
      state.generation = flowBytes(16, 9);
      final reset = expectLater(
        state.resetPairing(),
        throwsA(CommunicationOperationIssue.cancelled),
      );
      await tester.pumpAndSettle();
      final cancel = tester.widget<TextButton>(
        find.widgetWithText(TextButton, 'Cancel'),
      );
      expect(cancel.autofocus, isTrue);
      if (mode == 'public') {
        expect(
          find.textContaining('reserved public-card entry'),
          findsOneWidget,
        );
        expect(
          find.textContaining('only local setup is cleared'),
          findsOneWidget,
        );
        expect(find.textContaining('lasts until expiry'), findsOneWidget);
        expect(find.text('End pairing setup'), findsOneWidget);
      } else {
        expect(find.textContaining('reserved public-card entry'), findsNothing);
        expect(
          find.textContaining(
            mode == 'view'
                ? 'conversation list'
                : 'pending invitation exchange',
          ),
          findsOneWidget,
        );
      }
      await tester.tap(find.widgetWithText(TextButton, 'Cancel'));
      await tester.pumpAndSettle();
      await reset;
    });
  }
}

class _Catalog implements PublicContactCardCatalogGateway {
  _Catalog(this.scenario);
  final String scenario;
  int rejects = 0;
  PublicContactCardBurnReason? reason;

  DurablePublicContactCard get card => DurablePublicContactCard(
    cardId: flowBytes(16, 1),
    signedBytes: flowBytes(1, 1),
    createdAtSlot: 1,
    expiresAtSlot: 100,
    generation: 1,
    checkpointGeneration: 1,
    entries: [
      DurablePublicContactCardEntry(
        binding: PublicContactCardIngressEntry(
          entryId: flowBytes(16, scenario == 'rotated' ? 8 : 9),
          routeTag: flowBytes(16, 2),
          keyPackageReference: flowBytes(32, 3),
          createdAtSlot: 1,
          expiresAtSlot: 100,
        ),
        reason: PublicContactCardBurnReason.reserved,
      ),
    ],
  );

  @override
  Future<DurablePublicContactCard?> read() async {
    if (scenario == 'unreadable') throw StateError('catalog unavailable');
    return scenario == 'missing card' ? null : card;
  }

  @override
  Future<DurablePublicContactCard> reject({
    required Uint8List cardId,
    required Uint8List entryId,
    required PublicContactCardBurnReason reason,
  }) async {
    rejects++;
    this.reason = reason;
    if (scenario == 'rejected') throw StateError('write failed');
    return card;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}
