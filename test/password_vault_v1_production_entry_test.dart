import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_page.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_password_vault.dart';
import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);

  setUp(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(toolboxSecureSecretChannelName),
          (call) async {
            if (call.method == 'getCapabilities') {
              return <String, Object?>{
                'protocolVersion': toolboxSecureSecretProtocolVersion,
                'available': false,
                'maxUtf8Bytes': 64 * 1024,
              };
            }
            throw MissingPluginException();
          },
        );
  });

  tearDown(() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(
          const MethodChannel(toolboxSecureSecretChannelName),
          null,
        );
  });

  testWidgets(
    'production entry uses v1 and fails closed without native input',
    (tester) async {
      await tester.pumpWidget(MaterialApp(home: buildPasswordVaultPage()));
      await tester.pumpAndSettle(const Duration(milliseconds: 100));

      expect(find.byType(PasswordVaultV1Page), findsOneWidget);
      expect(
        find.byKey(const ValueKey<String>('password_vault_v1_native_required')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('password_vault_v1_create')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
  );
}
