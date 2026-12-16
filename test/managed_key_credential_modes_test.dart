@Tags(<String>['slow'])
library;

import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/ui/features/content_media/content_media_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_content_media.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_file_crypto.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security/toolbox_crypto_security_steganography.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_tool_widgets.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/managed_asymmetric_key_selector.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';

void main() {
  _registerFileManagedKeyCredentialModeTest();
  _registerContentMediaManagedKeyCredentialModeTest();
  _registerSteganographyManagedKeyCredentialModeTest();
  _registerManagedKeyCredentialLifecycleTest();
  _registerProductionPrivateSelectorFailClosedTest();
}

void _registerProductionPrivateSelectorFailClosedTest() {
  testWidgets('production managed selector returns private record capability', (
    tester,
  ) async {
    final fixture = (await tester.runAsync(_RepositoryFixture.create))!;
    final credential = createNativeTestCredential('repository passphrase');
    late ToolboxAsymmetricKeyRecord privateRecord;
    try {
      await tester.runAsync(() async {
        final generated = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        try {
          privateRecord = await fixture.repository.importPrivateKeyHandle(
            displayName: 'Private recipient',
            privateKey: generated.key,
            repositoryPassphrase: credential,
          );
        } finally {
          generated.dispose();
        }
      });
      final changes = <ToolboxManagedAsymmetricKeySelection?>[];
      await _pumpPage(
        tester,
        Scaffold(
          body: ToolboxManagedAsymmetricKeySelector(
            purpose: ToolboxManagedKeyPurpose.recipientPrivate,
            repository: fixture.repository,
            onChanged: changes.add,
          ),
        ),
      );
      await _waitForDropdownValue(tester, privateRecord.fingerprint);

      final dropdown = tester.widget<DropdownButton<String?>>(
        find.byType(DropdownButton<String?>),
      );
      expect(dropdown.items, hasLength(2));
      dropdown.onChanged!(dropdown.items!.last.value);
      await tester.pumpAndSettle();
      expect(changes.last, isNotNull);
      expect(changes.last!.record.hasPrivateKey, isTrue);
      expect(changes.last!.publicKeyPem, isNull);
    } finally {
      credential.dispose();
      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(fixture.dispose);
    }
  });
}

void _registerFileManagedKeyCredentialModeTest() {
  testWidgets('file encryption exposes explicit public and private key modes', (
    tester,
  ) async {
    final fixture = (await tester.runAsync(_RepositoryFixture.create))!;
    var manageCalls = 0;
    await _pumpPage(
      tester,
      buildFileCryptoToolPageForTesting(
        managedKeyRepository: fixture.repository,
        onManageKeys: () => manageCalls += 1,
      ),
    );

    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    await _selectLastChoice(
      tester,
      find.byKey(const ValueKey<String>('file_crypto_credential_mode')),
    );

    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_native_credential_prompt'),
      ),
      findsNothing,
    );
    var recipient = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPublic,
    );
    expect(recipient.showAlgorithmFilter, isTrue);
    expect(recipient.onManageKeys, isNotNull);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPublic);

    await _openManager(tester, ToolboxManagedKeyPurpose.recipientPublic);
    expect(manageCalls, 1);

    await _selectLastChoice(
      tester,
      find.byType(CryptoToolSegmentedField<FileCryptoMode>),
    );
    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    await _selectLastChoice(
      tester,
      find.byKey(const ValueKey<String>('file_crypto_credential_mode')),
    );
    recipient = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPrivate,
    );
    expect(recipient.showAlgorithmFilter, isTrue);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPrivate);
    expect(
      find.byKey(
        const ValueKey<String>(
          'file_crypto_recipient_private_passphrase_field',
        ),
      ),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>('file_crypto_recipient_private_native_prompt'),
      ),
      findsOneWidget,
    );

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.runAsync(fixture.dispose);
  });
}

void _registerContentMediaManagedKeyCredentialModeTest() {
  testWidgets('content media resets and exposes recipient key algorithms', (
    tester,
  ) async {
    final fixture = (await tester.runAsync(_RepositoryFixture.create))!;
    var manageCalls = 0;
    await _pumpPage(
      tester,
      buildContentMediaToolPageForTesting(
        managedKeyRepository: fixture.repository,
        onManageKeys: () => manageCalls += 1,
      ),
    );

    expect(
      find.byKey(
        const ValueKey<String>('content_media_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    await _selectLastChoice(
      tester,
      find.byKey(const ValueKey<String>('content_media_credential_mode')),
    );
    final publicSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPublic,
    );
    expect(publicSelector.showAlgorithmFilter, isTrue);
    expect(publicSelector.onManageKeys, isNotNull);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPublic);
    await _openManager(tester, ToolboxManagedKeyPurpose.recipientPublic);
    expect(manageCalls, 1);

    await _selectLastChoice(
      tester,
      find.byType(CryptoToolSegmentedField<ContentMediaMode>),
    );
    expect(
      find.byKey(
        const ValueKey<String>('content_media_native_credential_prompt'),
      ),
      findsOneWidget,
    );
    await _selectLastChoice(
      tester,
      find.byKey(const ValueKey<String>('content_media_credential_mode')),
    );
    final privateSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPrivate,
    );
    expect(privateSelector.showAlgorithmFilter, isTrue);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPrivate);
    expect(
      find.byKey(
        const ValueKey<String>(
          'content_media_recipient_private_passphrase_field',
        ),
      ),
      findsNothing,
    );
    expect(
      find.byKey(
        const ValueKey<String>('content_media_recipient_private_native_prompt'),
      ),
      findsOneWidget,
    );

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.runAsync(fixture.dispose);
  });
}

void _registerSteganographyManagedKeyCredentialModeTest() {
  testWidgets('steganography links managed keys for embed and reveal modes', (
    tester,
  ) async {
    final fixture = (await tester.runAsync(_RepositoryFixture.create))!;
    var manageCalls = 0;
    await _pumpPage(
      tester,
      buildSteganographyToolPageForTesting(
        initialAdvancedExpanded: true,
        managedKeyRepository: fixture.repository,
        onManageKeys: () => manageCalls += 1,
      ),
    );

    final publicSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPublic,
    );
    final signingSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.signingPrivate,
    );
    expect(publicSelector.repository, same(fixture.repository));
    expect(signingSelector.repository, same(fixture.repository));
    expect(publicSelector.showAlgorithmFilter, isTrue);
    expect(signingSelector.showAlgorithmFilter, isTrue);
    expect(publicSelector.onManageKeys, isNotNull);
    expect(signingSelector.onManageKeys, isNotNull);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPublic);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.signingPrivate);

    await _openManager(tester, ToolboxManagedKeyPurpose.recipientPublic);
    expect(manageCalls, 1);

    final revealChip = tester.widget<ChoiceChip>(
      find.byKey(const ValueKey<String>('life_stego_mode_reveal')),
    );
    revealChip.onSelected!(true);
    await tester.pumpAndSettle();

    expect(
      _selectorFinder(ToolboxManagedKeyPurpose.recipientPublic),
      findsNothing,
    );
    expect(
      _selectorFinder(ToolboxManagedKeyPurpose.signingPrivate),
      findsNothing,
    );
    final privateSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.recipientPrivate,
    );
    final verificationSelector = _selectorForPurpose(
      tester,
      ToolboxManagedKeyPurpose.verificationPublic,
    );
    expect(privateSelector.repository, same(fixture.repository));
    expect(verificationSelector.repository, same(fixture.repository));
    expect(privateSelector.showAlgorithmFilter, isTrue);
    expect(verificationSelector.showAlgorithmFilter, isTrue);
    expect(privateSelector.onManageKeys, isNotNull);
    expect(verificationSelector.onManageKeys, isNotNull);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.recipientPrivate);
    _expectAlgorithmFilter(tester, ToolboxManagedKeyPurpose.verificationPublic);

    await _openManager(tester, ToolboxManagedKeyPurpose.verificationPublic);
    expect(manageCalls, 2);

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.runAsync(fixture.dispose);
  });
}

void _registerManagedKeyCredentialLifecycleTest() {
  testWidgets(
    'managed selector refreshes when another repository view writes',
    (tester) async {
      final fixture = (await tester.runAsync(_RepositoryFixture.create))!;
      final changes = <ToolboxManagedAsymmetricKeySelection?>[];
      await _pumpPage(
        tester,
        Scaffold(
          body: ToolboxManagedAsymmetricKeySelector(
            purpose: ToolboxManagedKeyPurpose.recipientPublic,
            repository: fixture.repository,
            onChanged: changes.add,
          ),
        ),
      );
      var dropdown = tester.widget<DropdownButton<String?>>(
        find.byType(DropdownButton<String?>),
      );
      expect(dropdown.items, hasLength(1));

      final record = (await tester.runAsync(() async {
        final generated = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        final writer = ToolboxAsymmetricKeyRepository(
          directoryProvider: () async => fixture.directory,
        );
        try {
          return await writer.importPublicKey(
            displayName: 'New recipient',
            publicKeyPem: generated.publicKeyText,
          );
        } finally {
          generated.dispose();
        }
      }))!;
      await _waitForDropdownValue(tester, record.fingerprint);

      dropdown = tester.widget<DropdownButton<String?>>(
        find.byType(DropdownButton<String?>),
      );
      expect(
        dropdown.items!.map((item) => item.value),
        contains(record.fingerprint),
      );
      expect(changes, isEmpty);

      await tester.pumpWidget(const SizedBox.shrink());
      await tester.runAsync(fixture.dispose);
    },
  );
}

void _expectAlgorithmFilter(
  WidgetTester tester,
  ToolboxManagedKeyPurpose purpose,
) {
  final finder = find.descendant(
    of: _selectorFinder(purpose),
    matching: find.byType(
      CryptoToolSegmentedField<ToolboxManagedKeyAlgorithmFilter>,
    ),
  );
  expect(finder, findsOneWidget);
  final field = tester
      .widget<CryptoToolSegmentedField<ToolboxManagedKeyAlgorithmFilter>>(
        finder,
      );
  expect(
    field.options.map((option) => option.value),
    <ToolboxManagedKeyAlgorithmFilter>[
      ToolboxManagedKeyAlgorithmFilter.all,
      if (purpose == ToolboxManagedKeyPurpose.signingPrivate ||
          purpose == ToolboxManagedKeyPurpose.verificationPublic)
        ToolboxManagedKeyAlgorithmFilter.mlDsa65,
      ToolboxManagedKeyAlgorithmFilter.ec,
      ToolboxManagedKeyAlgorithmFilter.sm2,
    ],
  );
}

Future<void> _openManager(
  WidgetTester tester,
  ToolboxManagedKeyPurpose purpose,
) async {
  final finder = find.descendant(
    of: _selectorFinder(purpose),
    matching: find.byKey(
      const ValueKey<String>('managed_key_open_manager_button'),
    ),
  );
  tester.widget<IconButton>(finder).onPressed!.call();
  await tester.pump();
}

Finder _selectorFinder(ToolboxManagedKeyPurpose purpose) {
  return find.byWidgetPredicate(
    (widget) =>
        widget is ToolboxManagedAsymmetricKeySelector &&
        widget.purpose == purpose,
  );
}

ToolboxManagedAsymmetricKeySelector _selectorForPurpose(
  WidgetTester tester,
  ToolboxManagedKeyPurpose purpose,
) {
  return tester.widget<ToolboxManagedAsymmetricKeySelector>(
    _selectorFinder(purpose),
  );
}

Future<void> _selectLastChoice(
  WidgetTester tester,
  Finder segmentedField,
) async {
  await tester.ensureVisible(segmentedField);
  final choices = find.descendant(
    of: segmentedField,
    matching: find.byType(ChoiceChip),
  );
  expect(choices, findsAtLeastNWidgets(2));
  await tester.ensureVisible(choices.last);
  await tester.pumpAndSettle();
  await tester.tap(choices.last);
  await tester.pumpAndSettle();
}

Future<void> _waitForDropdownValue(WidgetTester tester, String value) async {
  for (var attempt = 0; attempt < 100; attempt += 1) {
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 10)),
    );
    await tester.pump();
    final dropdowns = tester.widgetList<DropdownButton<String?>>(
      find.byType(DropdownButton<String?>),
    );
    final found = dropdowns.any(
      (dropdown) => dropdown.items?.any((item) => item.value == value) ?? false,
    );
    if (found) {
      return;
    }
  }
  fail('Timed out waiting for managed key $value.');
}

Future<void> _pumpPage(WidgetTester tester, Widget page) async {
  tester.view.physicalSize = const Size(1200, 1400);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(MaterialApp(locale: const Locale('en'), home: page));
  await tester.pumpAndSettle();
}

final class _RepositoryFixture {
  _RepositoryFixture(this.directory, this.repository);

  final Directory directory;
  final ToolboxAsymmetricKeyRepository repository;

  static Future<_RepositoryFixture> create() async {
    final directory = await Directory.systemTemp.createTemp(
      'cipher-vault-managed-key-mode-',
    );
    return _RepositoryFixture(
      directory,
      ToolboxAsymmetricKeyRepository(directoryProvider: () async => directory),
    );
  }

  Future<void> dispose() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}
