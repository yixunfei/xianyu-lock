import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/derivation_biometry.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_native_prompt_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/fingerprint_mapping/fingerprint_mapping_page.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_hub.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

import '../test/support/fingerprint_mapping_vectors.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('mapping route and native key-file vectors', (tester) async {
    await AppI18nCatalog.loadFromAssets();
    final prompts = ToolboxNativePromptInteractionCoordinator();
    addTearDown(prompts.dispose);
    final binding = PlatformPasswordDerivationBiometrics(prompts);
    final capability = await binding.capabilities();
    if (Platform.isAndroid) {
      expect(capability.method, DerivationBiometry.androidStrong);
      // This test package has no stored mapping. Even with a supported
      // sensor it must not offer device credentials or create a new factor.
      await expectLater(
        binding.unlock('A' * 43, 'Check test mapping'),
        throwsA(
          isA<DerivationBiometricException>().having(
            (error) => error.issue,
            'issue',
            capability.available
                ? BiometryIssue.needsRecovery
                : anyOf(capability.issue, BiometryIssue.needsRecovery),
          ),
        ),
      );
    } else if (Platform.isIOS && capability.available) {
      expect(
        capability.method,
        anyOf(DerivationBiometry.faceID, DerivationBiometry.touchID),
      );
    }
    final settings = CipherVaultSettingsController();
    addTearDown(settings.dispose);
    await tester.pumpWidget(
      CipherVaultSettingsScope(
        controller: settings,
        child: const MaterialApp(home: CryptoSecurityHubPage()),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byKey(const ValueKey('hub_search_tools')));
    await tester.pumpAndSettle();
    await tester.enterText(
      find.byKey(const ValueKey('tool_search_field')),
      'Face ID',
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byIcon(Icons.fingerprint_rounded).last);
    await tester.pumpAndSettle();
    expect(find.byType(FingerprintMappingPage), findsOneWidget);
    final create = tester.widget<FilledButton>(
      find.byKey(const ValueKey('mapping_create')),
    );
    expect(create.onPressed != null, capability.available);
    if (!capability.available) {
      final retry = find.byKey(const ValueKey('biometry_retry'));
      expect(retry, findsOneWidget);
      await tester.ensureVisible(retry);
      await tester.tap(retry);
      await tester.pumpAndSettle();
      expect(
        tester
            .widget<FilledButton>(find.byKey(const ValueKey('mapping_create')))
            .onPressed,
        isNull,
      );
    }
    expect(find.byKey(const ValueKey('mapping_save')), findsNothing);
    await verifyFingerprintMappingVectors();
  }, timeout: const Timeout(Duration(minutes: 3)));
}
