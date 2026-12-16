import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_transfer_actions.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUpAll(AppI18nCatalog.loadFromAssets);
  tearDownAll(AppI18nCatalog.resetForTesting);

  testWidgets('transfer buttons expose explicit import, export, and share', (
    tester,
  ) async {
    var imports = 0;
    var exports = 0;
    var shares = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Column(
            children: <Widget>[
              PasswordVaultV1ImportButton(
                busy: false,
                onPressed: () => imports += 1,
              ),
              PasswordVaultV1ExportButton(
                busy: false,
                onPressed: () => exports += 1,
              ),
              PasswordVaultV1ShareButton(
                busy: false,
                onPressed: () => shares += 1,
              ),
            ],
          ),
        ),
      ),
    );

    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_import')),
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_export')),
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_share')),
    );
    expect(imports, 1);
    expect(exports, 1);
    expect(shares, 1);
  });

  testWidgets('busy transfer buttons are disabled', (tester) async {
    var invocations = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: Scaffold(
          body: Column(
            children: <Widget>[
              PasswordVaultV1ImportButton(
                busy: true,
                onPressed: () => invocations += 1,
              ),
              PasswordVaultV1ExportButton(
                busy: true,
                onPressed: () => invocations += 1,
              ),
              PasswordVaultV1ShareButton(
                busy: true,
                onPressed: () => invocations += 1,
              ),
            ],
          ),
        ),
      ),
    );

    final importButton = tester.widget<OutlinedButton>(
      find.byKey(const ValueKey<String>('password_vault_v1_import')),
    );
    final exportButton = tester.widget<OutlinedButton>(
      find.byKey(const ValueKey<String>('password_vault_v1_export')),
    );
    final shareButton = tester.widget<OutlinedButton>(
      find.byKey(const ValueKey<String>('password_vault_v1_share')),
    );
    expect(importButton.onPressed, isNull);
    expect(exportButton.onPressed, isNull);
    expect(shareButton.onPressed, isNull);
    expect(invocations, 0);
  });
}
