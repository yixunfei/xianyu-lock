@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/app/cipher_vault_settings_controller.dart';
import 'package:cipher_vault_toolbox/src/services/cipher_vault_settings_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_models.dart';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_create_dialog.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_dialog_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_recipient_key_dialog.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/managed_asymmetric_key_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';

void main() {
  setUpAll(() {
    AppI18nCatalog.loadFromAssets();
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });
  tearDownAll(() {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: false);
    AppI18nCatalog.resetForTesting();
  });

  testWidgets('new vault uses the configured derivation preset', (
    tester,
  ) async {
    final directory = await tester.runAsync(
      () => Directory.systemTemp.createTemp('vault-default-'),
    );
    addTearDown(() => directory!.delete(recursive: true));
    final settings = CipherVaultSettingsController(
      settingsStore: CipherVaultSettingsStore(
        directoryProvider: () async => directory!,
      ),
    );
    addTearDown(settings.dispose);
    expect(
      await tester.runAsync(
        () => settings.setDefaultPasswordVaultStrength(
          ToolboxPasswordVaultStrength.extreme,
        ),
      ),
      isTrue,
    );
    final result = await _openCreateDialog(
      tester,
      biometricAvailable: false,
      settings: settings,
    );
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_name')),
      'Preset',
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_create_continue')),
    );
    await tester.pumpAndSettle();
    expect(
      (await result)!.kdf.memoryKib,
      PasswordVaultV1KdfPreset.extreme.parameters!.memoryKib,
    );
  });
  _registerCryptoSuiteCreationTests();
  _registerInitialRecipientTest();
  _registerRecipientImportDialogTest();
}

void _registerCryptoSuiteCreationTests() {
  testWidgets('predefined cascade and unavailable biometrics are preserved', (
    tester,
  ) async {
    final result = await _openCreateDialog(tester, biometricAvailable: false);
    final biometricTile = tester.widget<CheckboxListTile>(
      find.byKey(const ValueKey<String>('password_vault_v1_create_biometric')),
    );
    expect(biometricTile.onChanged, isNull);

    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_name')),
      'Predefined suite',
    );
    await _selectAlgorithm(tester, ToolboxCryptoAlgorithm.aesTwofishGcm);
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_create_continue')),
    );
    await tester.pumpAndSettle();

    final draft = await result;
    expect(draft?.cryptoSuite.stages, const <CryptoNativeAeadAlgorithm>[
      CryptoNativeAeadAlgorithm.aes256Gcm,
      CryptoNativeAeadAlgorithm.twofish256Gcm,
    ]);
    expect(draft?.enableBiometricUnlock, isFalse);
  });

  testWidgets('custom cascade order and biometric opt-in are preserved', (
    tester,
  ) async {
    final result = await _openCreateDialog(tester, biometricAvailable: true);
    await tester.enterText(
      find.byKey(const ValueKey<String>('password_vault_v1_name')),
      'Custom suite',
    );
    await _selectAlgorithm(tester, ToolboxCryptoAlgorithm.customCascade);

    final aesStage = find.byKey(
      const ValueKey<String>('password_vault_v1_stage_aes'),
    );
    await tester.tap(
      find.descendant(
        of: aesStage,
        matching: find.byIcon(Icons.arrow_downward_rounded),
      ),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_create_biometric')),
    );
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey<String>('password_vault_v1_create_continue')),
    );
    await tester.pumpAndSettle();

    final draft = await result;
    expect(draft?.cryptoSuite.stages, const <CryptoNativeAeadAlgorithm>[
      CryptoNativeAeadAlgorithm.twofish256Gcm,
      CryptoNativeAeadAlgorithm.aes256Gcm,
      CryptoNativeAeadAlgorithm.serpent256Gcm,
    ]);
    expect(draft?.enableBiometricUnlock, isTrue);
  });
}

void _registerInitialRecipientTest() {
  testWidgets('creation exposes an optional managed recipient public key', (
    tester,
  ) async {
    final fixture = (await tester.runAsync(() async {
      final directory = await Directory.systemTemp.createTemp(
        'password-vault-v1-create-recipient-',
      );
      final repository = ToolboxAsymmetricKeyRepository(
        directoryProvider: () async => directory,
      );
      final pair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      try {
        await repository.importPublicKey(
          displayName: 'Initial share recipient',
          publicKeyPem: pair.publicKeyText,
        );
      } finally {
        pair.dispose();
      }
      return (directory: directory, repository: repository);
    }))!;
    addTearDown(() async {
      if (await fixture.directory.exists()) {
        await fixture.directory.delete(recursive: true);
      }
    });
    var manageCalls = 0;
    final result = await _openCreateDialog(
      tester,
      biometricAvailable: false,
      managedKeyRepository: fixture.repository,
      onManageKeys: () => manageCalls += 1,
    );
    final toggle = find.byKey(
      const ValueKey<String>('password_vault_v1_create_initial_share'),
    );
    await tester.ensureVisible(toggle);
    await tester.tap(toggle);
    await tester.pumpAndSettle();

    final selector = tester.widget<ToolboxManagedAsymmetricKeySelector>(
      find.byType(ToolboxManagedAsymmetricKeySelector),
    );
    expect(selector.purpose, ToolboxManagedKeyPurpose.recipientPublic);
    expect(selector.repository, same(fixture.repository));
    expect(selector.showAlgorithmFilter, isTrue);
    expect(selector.compactAlgorithmFilter, isTrue);
    selector.onManageKeys?.call();
    expect(manageCalls, 1);

    Navigator.of(
      tester.element(
        find.byKey(const ValueKey<String>('password_vault_v1_create_dialog')),
      ),
    ).pop();
    await tester.pumpAndSettle();
    expect(await result, isNull);
  });
}

void _registerRecipientImportDialogTest() {
  testWidgets('recipient import dialog lists only managed private keys', (
    tester,
  ) async {
    final fixture = await _createRecipientImportFixture(tester);
    addTearDown(() async {
      if (await fixture.directory.exists()) {
        await fixture.directory.delete(recursive: true);
      }
    });

    final result = Completer<ToolboxManagedAsymmetricKeySelection?>();
    await tester.pumpWidget(
      MaterialApp(
        home: Builder(
          builder: (context) => Scaffold(
            body: FilledButton(
              onPressed: () async {
                result.complete(
                  await showPasswordVaultV1RecipientKeyDialog(
                    context,
                    purpose: ToolboxManagedKeyPurpose.recipientPrivate,
                    titleKey: 'toolbox.crypto.password_vault.v1_recipient_import_title',
                    bodyKey: 'toolbox.crypto.password_vault.v1_recipient_import_body',
                    actionKey: 'toolbox.crypto.password_vault.v1_recipient_import_action',
                    repository: fixture.repository,
                  ),
                );
              },
              child: const Text('Open private selector'),
            ),
          ),
        ),
      ),
    );
    await tester.tap(find.text('Open private selector'));
    await tester.pumpAndSettle();

    final selector = tester.widget<ToolboxManagedAsymmetricKeySelector>(
      find.byType(ToolboxManagedAsymmetricKeySelector),
    );
    expect(selector.purpose, ToolboxManagedKeyPurpose.recipientPrivate);
    expect(selector.compactAlgorithmFilter, isTrue);

    await _waitForManagedKeyDropdownValue(
      tester,
      fixture.privateRecord.fingerprint,
    );
    final keyDropdown = tester.widget<DropdownButton<String?>>(
      find.byType(DropdownButton<String?>),
    );
    expect(
      keyDropdown.items!.map((item) => item.value).whereType<String>(),
      <String>[fixture.privateRecord.fingerprint],
    );
    keyDropdown.onChanged!.call(fixture.privateRecord.fingerprint);
    await _waitForRecipientConfirmEnabled(tester);

    final confirm = tester.widget<FilledButton>(
      find.byKey(
        const ValueKey<String>('password_vault_v1_recipient_key_confirm'),
      ),
    );
    expect(confirm.onPressed, isNotNull);
    await tester.tap(
      find.byKey(
        const ValueKey<String>('password_vault_v1_recipient_key_confirm'),
      ),
    );
    await tester.pumpAndSettle();

    final selected = await result.future;
    expect(selected?.record.fingerprint, fixture.privateRecord.fingerprint);
    expect(selected?.publicKeyPem, isNull);
  });
}

Future<
  ({
    Directory directory,
    ToolboxAsymmetricKeyRepository repository,
    ToolboxAsymmetricKeyRecord privateRecord,
  })
>
_createRecipientImportFixture(WidgetTester tester) async {
  return (await tester.runAsync(() async {
    final directory = await Directory.systemTemp.createTemp(
      'password-vault-v1-import-recipient-',
    );
    final repository = ToolboxAsymmetricKeyRepository(
      directoryProvider: () async => directory,
    );
    final repositoryCredential = createNativeTestCredential(
      'repository passphrase',
    );
    try {
      final privatePair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      final privateRecord = await repository.importPrivateKeyHandle(
        displayName: 'Transfer private key',
        privateKey: privatePair.key,
        repositoryPassphrase: repositoryCredential,
      );
      privatePair.dispose();
      final publicOnlyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      try {
        await repository.importPublicKey(
          displayName: 'Public only recipient',
          publicKeyPem: publicOnlyPair.publicKeyText,
        );
      } finally {
        publicOnlyPair.dispose();
      }
      return (
        directory: directory,
        repository: repository,
        privateRecord: privateRecord,
      );
    } finally {
      repositoryCredential.dispose();
    }
  }))!;
}

Future<Future<PasswordVaultV1CreateDraft?>> _openCreateDialog(
  WidgetTester tester, {
  required bool biometricAvailable,
  CipherVaultSettingsController? settings,
  ToolboxAsymmetricKeyRepository? managedKeyRepository,
  VoidCallback? onManageKeys,
}) async {
  await tester.binding.setSurfaceSize(const Size(800, 1200));
  addTearDown(() => tester.binding.setSurfaceSize(null));
  final result = Completer<PasswordVaultV1CreateDraft?>();
  await tester.pumpWidget(
    MaterialApp(
      builder: (context, child) => settings == null
          ? child!
          : CipherVaultSettingsScope(controller: settings, child: child!),
      home: Builder(
        builder: (context) => Scaffold(
          body: FilledButton(
            onPressed: () async {
              result.complete(
                await showPasswordVaultV1CreateDialog(
                  context,
                  biometricAvailable: biometricAvailable,
                  managedKeyRepository: managedKeyRepository,
                  onManageKeys: onManageKeys,
                ),
              );
            },
            child: const Text('Open'),
          ),
        ),
      ),
    ),
  );
  await tester.tap(find.text('Open'));
  await tester.pumpAndSettle();
  expect(
    find.byKey(const ValueKey<String>('password_vault_v1_create_dialog')),
    findsOneWidget,
  );
  return result.future;
}

Future<void> _selectAlgorithm(
  WidgetTester tester,
  ToolboxCryptoAlgorithm algorithm,
) async {
  await tester.tap(
    find.byKey(const ValueKey<String>('password_vault_v1_crypto_suite')),
  );
  await tester.pumpAndSettle();
  final item = find.byWidgetPredicate(
    (widget) =>
        widget is DropdownMenuItem<ToolboxCryptoAlgorithm> &&
        widget.value == algorithm,
  );
  expect(item, findsWidgets);
  await tester.ensureVisible(item.last);
  await tester.pumpAndSettle();
  await tester.tap(item.last, warnIfMissed: false);
  await tester.pumpAndSettle();
}

Future<void> _waitForManagedKeyDropdownValue(
  WidgetTester tester,
  String value,
) async {
  for (var attempt = 0; attempt < 100; attempt += 1) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump();
    final dropdowns = tester.widgetList<DropdownButton<String?>>(
      find.byType(DropdownButton<String?>),
    );
    if (dropdowns.any(
      (dropdown) => dropdown.items?.any((item) => item.value == value) ?? false,
    )) {
      return;
    }
  }
  fail('Timed out waiting for managed private key $value.');
}

Future<void> _waitForRecipientConfirmEnabled(WidgetTester tester) async {
  final finder = find.byKey(
    const ValueKey<String>('password_vault_v1_recipient_key_confirm'),
  );
  for (var attempt = 0; attempt < 100; attempt += 1) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump();
    if (tester.widget<FilledButton>(finder).onPressed != null) {
      return;
    }
  }
  fail('Timed out waiting for the recipient confirmation action.');
}
