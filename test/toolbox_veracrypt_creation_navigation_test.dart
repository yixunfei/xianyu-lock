@Tags(<String>['slow'])
library;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);
  _registerPrimaryCredentialInputTest();
  _registerHiddenCredentialInputTest();
}

void _registerPrimaryCredentialInputTest() {
  testWidgets('VeraCrypt renders actionable native credential inputs', (
    tester,
  ) async {
    await _pumpPage(tester);

    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_unlock_native_credential_notice',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_veracrypt_passphrase_field')),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_unlock_native_credential_notice_input_button',
        ),
      ),
      findsOneWidget,
    );

    await _openCreateTab(tester);
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_create_native_credential_notice',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_create_passphrase_confirm_field',
        ),
      ),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_create_native_credential_notice_input_button',
        ),
      ),
      findsOneWidget,
    );
  });
}

void _registerHiddenCredentialInputTest() {
  testWidgets('hidden volume uses an independent native credential notice', (
    tester,
  ) async {
    await _pumpPage(tester);
    await _openCreateTab(tester);

    final hiddenSwitch = tester.widget<SwitchListTile>(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_create_hidden_volume_switch'),
      ),
    );
    hiddenSwitch.onChanged!(true);
    await tester.pumpAndSettle();

    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_hidden_native_credential_notice',
        ),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_hidden_create_passphrase_field',
        ),
      ),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>(
          'crypto_veracrypt_hidden_native_credential_notice_input_button',
        ),
      ),
      findsOneWidget,
    );
    final quickFormat = tester.widget<SwitchListTile>(
      find.byKey(
        const ValueKey<String>('crypto_veracrypt_quick_format_switch'),
      ),
    );
    expect(quickFormat.value, isFalse);
    expect(quickFormat.onChanged, isNull);
  });
}

Future<void> _pumpPage(WidgetTester tester) async {
  tester.view.physicalSize = const Size(390, 844);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(home: buildVeraCryptToolPageForTesting(webDownload: false)),
  );
  await tester.pumpAndSettle();
}

Future<void> _openCreateTab(WidgetTester tester) async {
  final tabs = tester.widget<SegmentedButton<VeraCryptPageSection>>(
    find.byKey(const ValueKey<String>('crypto_veracrypt_section_tabs')),
  );
  tabs.onSelectionChanged!(const <VeraCryptPageSection>{
    VeraCryptPageSection.create,
  });
  await tester.pump();
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.veracrypt.title': 'VeraCrypt',
      'toolbox.crypto.veracrypt.tab.manage': 'Manage',
      'toolbox.crypto.veracrypt.tab.create': 'Create',
      'toolbox.crypto.veracrypt.create.hidden_volume': 'Hidden volume',
      'toolbox.crypto.veracrypt.create.hidden_volume_helper': 'Hidden helper',
      'toolbox.crypto.veracrypt.create.hidden_full_format_note':
          'Full format is required.',
    },
  });
}
