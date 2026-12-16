import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hub.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUpAll(AppI18nCatalog.loadFromAssets);

  testWidgets('hub opens text steganography without prompting for a key', (
    tester,
  ) async {
    const secureSecretChannel = MethodChannel(toolboxSecureSecretChannelName);
    var nativePromptCalls = 0;
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(secureSecretChannel, (call) async {
          nativePromptCalls += 1;
          return null;
        });
    addTearDown(
      () => TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
          .setMockMethodCallHandler(secureSecretChannel, null),
    );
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

    final entry = find.text('Text steganography (experimental)');
    expect(entry, findsOneWidget);
    await tester.ensureVisible(entry);
    await tester.pumpAndSettle();
    await tester.tap(entry);
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey<String>('text_steganography_run')),
      findsOneWidget,
    );
    expect(find.text('Chinese long-form'), findsOneWidget);
    expect(
      find.text('Functional experiment; S/G/H not evaluated'),
      findsOneWidget,
    );
    expect(find.textContaining('CVTXR101'), findsOneWidget);
    expect(nativePromptCalls, 0);
    expect(tester.takeException(), isNull);
  }, timeout: const Timeout(Duration(seconds: 10)));
}
