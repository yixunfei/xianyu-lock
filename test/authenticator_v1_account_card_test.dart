import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_repository.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_account_card.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  testWidgets(
    'account card exposes an explicit native identity reveal action',
    (tester) async {
      var revealCalls = 0;
      final account = AuthenticatorV1Account(
        id: Uint8List.fromList(List<int>.generate(16, (index) => index + 1)),
        revision: 1,
        type: AuthenticatorV1Type.totp,
        hasIssuer: true,
        hasAccountName: true,
        algorithm: CryptoNativeHmacAlgorithm.sha1,
        digits: 6,
        periodSeconds: 30,
        counter: null,
        createdAt: DateTime.utc(2026, 7, 31),
        updatedAt: DateTime.utc(2026, 7, 31),
      );

      await tester.pumpWidget(
        MaterialApp(
          home: Scaffold(
            body: AuthenticatorV1AccountCard(
              account: account,
              busy: false,
              readOnly: false,
              onRevealIdentity: () => revealCalls += 1,
              onReveal: () {},
              onCopy: () {},
              onEdit: () {},
              onDelete: () {},
            ),
          ),
        ),
      );

      final action = find.byKey(
        const ValueKey<String>('authenticator_v1_reveal_identity'),
      );
      expect(action, findsOneWidget);
      await tester.tap(action);
      expect(revealCalls, 1);
    },
  );
}
