import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_routes.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_codec.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/application/identity_recovery_ports.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_public_identity_panel.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_page.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/communication_exchange_return.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'product_flow_support.dart';

final _identity = SecureCommunicationPublicIdentity(
  rootPublicKey: flowBytes(32, 5),
  mlsLeafSignaturePublicKey: flowBytes(32, 7),
);
final _payloads = [
  SecureCommunicationExchangePayload.publicIdentity(_identity),
  SecureCommunicationExchangePayload.contactCard(
    Uint8List.fromList([...utf8.encode('CVTONC01'), 1, 2, 3]),
  ),
  SecureCommunicationExchangePayload.identityRecovery(
    IdentityRecoveryFileCodec.encode(
      IdentityRecoveryArtifact(flowBytes(10, 8)),
    ),
  ),
  SecureCommunicationExchangePayload.artifact(
    SecureCommunicationArtifact(
      kind: 'invitation',
      generation: flowBytes(16, 3),
      senderRole: 1,
      slot: 12,
      bytes: flowBytes(3, 8),
    ),
  ),
];

void main() {
  _registerExplicitReturns();
  _registerNavigationAndComparison();
}

void _registerExplicitReturns() {
  for (final payload in _payloads) {
    testWidgets(
      '${payload.kind.name} return is explicit, disabled while busy and sent once',
      (tester) async {
        final returned = <SecureCommunicationExchangePayload>[];
        Widget body(bool enabled) => CommunicationExchangeReturn(
          text: payload.encodeText(),
          enabled: enabled,
          onReturn: returned.add,
        );
        await tester.pumpWidget(_app(body(false)));
        expect(
          tester.widget<OutlinedButton>(find.byType(OutlinedButton)).onPressed,
          isNull,
        );
        await tester.pumpWidget(_app(body(true)));
        final button = tester.widget<OutlinedButton>(
          find.byType(OutlinedButton),
        );
        button.onPressed!();
        button.onPressed!();
        await tester.pump();
        expect(returned, hasLength(1));
        expect(returned.single.encode(), payload.encode());
        expect(
          tester.widget<OutlinedButton>(find.byType(OutlinedButton)).onPressed,
          isNull,
        );
      },
    );
  }
}

void _registerNavigationAndComparison() {
  testWidgets('ordinary and incomplete media results have no return action', (
    tester,
  ) async {
    for (final text in ['ordinary text', '{}', 'CVK1.AA', 'CVX1.AA']) {
      await tester.pumpWidget(
        _app(
          CommunicationExchangeReturn(
            text: text,
            enabled: true,
            onReturn: (_) => fail('invalid return'),
          ),
        ),
      );
      expect(find.byType(OutlinedButton), findsNothing);
    }
    await tester.pumpWidget(
      _app(
        CommunicationExchangeReturn.bytes(
          bytes: Uint8List.fromList([255, 254]),
          enabled: true,
          onReturn: (_) => fail('invalid return'),
        ),
      ),
    );
    expect(find.byType(OutlinedButton), findsNothing);
  });

  testWidgets(
    'standalone result carries a pending payload into communication',
    (tester) async {
      final payload = _payloads.first;
      await tester.pumpWidget(
        _app(
          CommunicationExchangeReturn(
            text: payload.encodeText(),
            enabled: true,
          ),
        ),
      );
      tester.widget<OutlinedButton>(find.byType(OutlinedButton)).onPressed!();
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 350));
      final page = tester.widget<SecureCommunicationPage>(
        find.byType(SecureCommunicationPage),
      );
      expect(page.initialExchangePayload?.encode(), payload.encode());
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.pump(const Duration(seconds: 6));
      await tester.pumpAndSettle();
      expect(tester.takeException(), isNull);
    },
    timeout: const Timeout(Duration(seconds: 15)),
  );

  testWidgets('public identity compares both keys against the selected peer', (
    tester,
  ) async {
    for (final peer in [null, flowPairingFacts(1)]) {
      await tester.pumpWidget(
        _app(
          SecureCommunicationPublicIdentityPanel(
            identity: _identity,
            peer: peer,
          ),
        ),
      );
      expect(
        find.text(
          peer == null
              ? 'No peer invitation or conversation to compare yet.'
              : 'Matches the current peer public keys.',
        ),
        findsOneWidget,
      );
    }
    await tester.pumpWidget(
      _app(
        SecureCommunicationPublicIdentityPanel(
          identity: SecureCommunicationPublicIdentity(
            rootPublicKey: _identity.rootPublicKey,
            mlsLeafSignaturePublicKey: flowBytes(32, 8),
          ),
          peer: flowPairingFacts(1),
        ),
      ),
    );
    expect(
      find.text(
        'Does not match the current peer public keys; verify the source.',
      ),
      findsOneWidget,
    );
  });
}

Widget _app(Widget body) => MaterialApp(
  onGenerateRoute: generateCipherVaultRoute,
  home: Scaffold(body: body),
);
