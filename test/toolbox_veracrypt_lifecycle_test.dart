import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  testWidgets('create-risk dialog consumes only credential length metadata', (
    tester,
  ) async {
    bool? decision;
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => FilledButton(
            onPressed: () async {
              decision = await showVeraCryptCreateRiskConfirmationForTesting(
                context,
                credentialUnicodeScalars: 4,
                pim: 1,
              );
            },
            child: const Text('Open'),
          ),
        ),
      ),
    );

    await tester.tap(find.text('Open'));
    await tester.pumpAndSettle();

    expect(find.text('Confirm creation risks'), findsOneWidget);
    expect(find.text('Weak passphrase (4 characters).'), findsOneWidget);
    expect(find.text('Low PIM (16000 iterations).'), findsOneWidget);
    await tester.tap(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_create_risk_continue_button'),
      ),
    );
    await tester.pumpAndSettle();
    expect(decision, isTrue);
  });
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.veracrypt.create.risk_title': 'Confirm creation risks',
      'toolbox.crypto.veracrypt.create.risk_intro':
          'Review these settings before continuing.',
      'toolbox.crypto.veracrypt.create.risk_passphrase':
          'Weak passphrase ({length} characters).',
      'toolbox.crypto.veracrypt.create.risk_low_pim':
          'Low PIM ({iterations} iterations).',
      'toolbox.crypto.veracrypt.create.risk_high_pim':
          'High PIM ({iterations} iterations).',
      'toolbox.crypto.veracrypt.create.risk_edit': 'Edit',
      'toolbox.crypto.veracrypt.create.risk_continue': 'Continue',
    },
  });
}
