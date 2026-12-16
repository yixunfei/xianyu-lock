import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hub.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  testWidgets('hub nests high-capacity encoding inside text steganography', (
    tester,
  ) async {
    final settings = CipherVaultSettingsController();
    addTearDown(settings.dispose);
    await tester.pumpWidget(
      CipherVaultSettingsScope(
        controller: settings,
        child: const MaterialApp(
          locale: Locale('en'),
          home: CryptoSecurityHubPage(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    expect(find.text('High-capacity text encoding'), findsNothing);
    final parent = find.text('Text steganography (experimental)');
    await tester.ensureVisible(parent);
    await tester.pumpAndSettle();
    await tester.tap(parent);
    await tester.pumpAndSettle();
    final entry = find.byKey(const ValueKey('text_steganography_dense_entry'));
    expect(entry, findsOneWidget);
    await tester.ensureVisible(entry);
    await tester.pumpAndSettle();
    await tester.tap(entry);
    await tester.pumpAndSettle();
    expect(find.byKey(const ValueKey('dense_text_run')), findsOneWidget);
    expect(find.text('Invisible Unicode'), findsOneWidget);
    expect(find.text('Visible Base64url'), findsOneWidget);
    expect(find.textContaining('up to 1 MiB of payload'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}
