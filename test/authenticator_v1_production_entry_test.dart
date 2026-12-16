import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/secure_secret/secure_secret_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_page.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_authenticator.dart';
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
          (call) async => <String, Object?>{
            'protocolVersion': toolboxSecureSecretProtocolVersion,
            'available': false,
            'maxUtf8Bytes': 64 * 1024,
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
    'production Authenticator entry uses v1 and fails closed without native input',
    (tester) async {
      await tester.pumpWidget(
        MaterialApp(home: Scaffold(body: buildAuthenticatorRepositoryPanel())),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 100));

      expect(find.byType(AuthenticatorV1Page), findsOneWidget);
      expect(
        find.byKey(const ValueKey<String>('authenticator_v1_native_required')),
        findsOneWidget,
      );
      expect(
        find.byKey(const ValueKey<String>('authenticator_v1_create')),
        findsNothing,
      );
      expect(tester.takeException(), isNull);
    },
  );
}
