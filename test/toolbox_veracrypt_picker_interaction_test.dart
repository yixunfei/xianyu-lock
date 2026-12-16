@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerVeraCryptContainerPickerWaitsForResumeAndRefocusBeforeAdoption();

  _registerSecondVeraCryptPickerWinsOverAStaleProviderError();

  _registerHiddenBoundaryRejectsALateVeraCryptContainerResult();

  _registerVeraCryptRejectsHostileNamesBeforeFilesystemMetadataIO();

  _registerVeraCryptPickerTimeoutIsBoundedAndWipesALateResult();

  _registerVeraCryptKeyFileSelectionCanBeExplicitlyCleared();

  _registerVeraCryptCreateSourcePickerAdoptsMultiplePathDescriptors();

  _registerVeraCryptCreateCipherChainReachesTheWorkerRequest();

  _registerVeraCryptCreateSourceCountIsRejectedBeforePathAdoption();

  _registerVeraCryptCreateSourceRejectsRelativeAndChangedPaths();
}

void _registerVeraCryptContainerPickerWaitsForResumeAndRefocusBeforeAdoption() {
  testWidgets(
    'VeraCrypt container picker waits for resume and refocus before adoption',
    (tester) async {
      final source = _temporaryFile('resumed-container.hc', 1024);
      final picker = Completer<List<PlatformFile>?>();
      final residentBytes = Uint8List.fromList(const <int>[1, 2, 3]);
      await _pumpPage(tester, picker: _completerPicker(picker));

      _invokeButton(tester, 'crypto_veracrypt_pick_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();
      picker.complete(<PlatformFile>[
        _platformFile(source, bytes: residentBytes),
      ]);
      await tester.pump();

      expect(find.text('CONTAINER:resumed-container.hc'), findsNothing);
      expect(residentBytes.any((byte) => byte != 0), isTrue);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(find.text('CONTAINER:resumed-container.hc'), findsNothing);

      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.text('CONTAINER:resumed-container.hc').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(find.textContaining(source.parent.path), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerSecondVeraCryptPickerWinsOverAStaleProviderError() {
  testWidgets('second VeraCrypt picker wins over a stale provider error', (
    tester,
  ) async {
    final source = _temporaryFile('current-container.hc', 1024);
    final first = Completer<List<PlatformFile>?>();
    final second = Completer<List<PlatformFile>?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: ({required purpose, required allowMultiple}) {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );

    final pick = _invokeButton(tester, 'crypto_veracrypt_pick_button');
    pick();
    await tester.pump();
    pick();
    await tester.pump();

    final currentBytes = Uint8List.fromList(const <int>[4, 5, 6]);
    second.complete(<PlatformFile>[_platformFile(source, bytes: currentBytes)]);
    await _pumpUntil(
      tester,
      () => find.text('CONTAINER:current-container.hc').evaluate().isNotEmpty,
    );

    first.completeError(StateError(r'provider failed at L:\private\secret'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(currentBytes, everyElement(0));
    expect(find.text('CONTAINER:current-container.hc'), findsOneWidget);
    expect(find.textContaining('PICK_FAILED:'), findsNothing);
    expect(find.textContaining(r'L:\private'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerHiddenBoundaryRejectsALateVeraCryptContainerResult() {
  testWidgets('hidden boundary rejects a late VeraCrypt container result', (
    tester,
  ) async {
    final source = _temporaryFile('late-hidden.hc', 1024);
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = Uint8List.fromList(const <int>[7, 8, 9]);
    await _pumpPage(tester, picker: _completerPicker(picker));

    _invokeButton(tester, 'crypto_veracrypt_pick_button')();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    picker.complete(<PlatformFile>[_platformFile(source, bytes: lateBytes)]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-hidden.hc'), findsNothing);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptRejectsHostileNamesBeforeFilesystemMetadataIO() {
  testWidgets(
    'VeraCrypt rejects hostile names before filesystem metadata I/O',
    (tester) async {
      final residentBytes = Uint8List.fromList(const <int>[10, 11, 12]);
      await _pumpPage(
        tester,
        picker: ({required purpose, required allowMultiple}) async =>
            <PlatformFile>[
              PlatformFile(
                name: 'report\u202Etxt.hc',
                path: r'L:\private\report.bin',
                size: residentBytes.length,
                bytes: residentBytes,
              ),
            ],
      );

      _invokeButton(tester, 'crypto_veracrypt_pick_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(find.textContaining('report'), findsNothing);
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(find.text('NO_CONTAINER'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerVeraCryptPickerTimeoutIsBoundedAndWipesALateResult() {
  testWidgets('VeraCrypt picker timeout is bounded and wipes a late result', (
    tester,
  ) async {
    final source = _temporaryFile('late-timeout.hc', 1024);
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = Uint8List.fromList(const <int>[13, 14, 15]);
    await _pumpPage(
      tester,
      picker: _completerPicker(picker),
      pickerTimeout: const Duration(milliseconds: 10),
    );

    _invokeButton(tester, 'crypto_veracrypt_pick_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );
    picker.complete(<PlatformFile>[_platformFile(source, bytes: lateBytes)]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-timeout.hc'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptKeyFileSelectionCanBeExplicitlyCleared() {
  testWidgets('VeraCrypt key file selection can be explicitly cleared', (
    tester,
  ) async {
    final source = _temporaryFile('unlock-key.bin', 128);
    final residentBytes = Uint8List.fromList(const <int>[16, 17, 18]);
    await _pumpPage(
      tester,
      picker: ({required purpose, required allowMultiple}) async =>
          <PlatformFile>[_platformFile(source, bytes: residentBytes)],
    );

    final advanced = find.text('Advanced');
    await tester.ensureVisible(advanced);
    await tester.pump();
    await tester.tap(advanced);
    await tester.pumpAndSettle();
    await tester.ensureVisible(
      find.byKey(const ValueKey<String>('crypto_veracrypt_keyfile_button')),
    );
    await tester.pump();
    _invokeButton(tester, 'crypto_veracrypt_keyfile_button')();
    await _pumpUntil(
      tester,
      () => find.text('KEY:unlock-key.bin').evaluate().isNotEmpty,
    );

    expect(residentBytes, everyElement(0));
    final clearKey = find.text('Clear key');
    await tester.ensureVisible(clearKey);
    await tester.pump();
    await tester.tap(clearKey);
    await tester.pump();
    expect(find.text('NO_KEY'), findsOneWidget);
    expect(find.textContaining(source.parent.path), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptCreateSourcePickerAdoptsMultiplePathDescriptors() {
  testWidgets(
    'VeraCrypt create source picker adopts multiple path descriptors',
    (tester) async {
      final first = _temporaryFile('first.txt', 11);
      final second = _temporaryFile('second.txt', 13);
      final firstBytes = Uint8List.fromList(const <int>[19, 20]);
      final secondBytes = Uint8List.fromList(const <int>[21, 22]);
      await _pumpPage(
        tester,
        picker: ({required purpose, required allowMultiple}) async {
          expect(allowMultiple, isTrue);
          return <PlatformFile>[
            _platformFile(first, bytes: firstBytes),
            _platformFile(second, bytes: secondBytes),
          ];
        },
      );
      await _openCreateTab(tester);

      _invokeButton(tester, 'crypto_veracrypt_create_pick_file_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('SOURCES:2:').evaluate().isNotEmpty,
      );

      expect(firstBytes, everyElement(0));
      expect(secondBytes, everyElement(0));
      expect(first.lengthSync(), 11);
      expect(second.lengthSync(), 13);
      expect(find.textContaining(first.parent.path), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerVeraCryptCreateCipherChainReachesTheWorkerRequest() {
  testWidgets('VeraCrypt create cipher chain reaches the worker request', (
    tester,
  ) async {
    final source = _temporaryFile('chain-source.bin', 3);
    final destination = File('${source.parent.path}/chain-created.hc');
    ToolboxVeraCryptCipherChain? capturedChain;
    await _pumpPage(
      tester,
      picker: ({required purpose, required allowMultiple}) async =>
          <PlatformFile>[_platformFile(source)],
      createWorker: (chain) async {
        capturedChain = chain;
        throw StateError('stop after request capture');
      },
      savePathPicker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
          }) async {
            expect(fileName, 'chain-source.hc');
            expect(extension, 'hc');
            return destination.path;
          },
    );
    await _openCreateTab(tester);

    final fieldFinder = find.byKey(
      const ValueKey<String>('crypto_veracrypt_create_cipher_chain_field'),
    );
    final dropdown = tester.widget<DropdownButton<ToolboxVeraCryptCipherChain>>(
      find.descendant(
        of: fieldFinder,
        matching: find.byType(DropdownButton<ToolboxVeraCryptCipherChain>),
      ),
    );
    expect(
      dropdown.items!.map((item) => item.value),
      ToolboxVeraCryptService.candidateCipherChains,
    );
    const selected = ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia;
    dropdown.onChanged!(selected);
    await tester.pump();

    _invokeButton(tester, 'crypto_veracrypt_create_pick_file_button')();
    await _pumpUntil(
      tester,
      () => find.text('SOURCE:chain-source.bin').evaluate().isNotEmpty,
    );
    _invokeButton(tester, 'crypto_veracrypt_create_destination_button')();
    await _pumpUntil(
      tester,
      () => find.text('DEST:chain-created.hc').evaluate().isNotEmpty,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_veracrypt_passphrase_field')),
      findsNothing,
    );

    _invokeButton(tester, 'crypto_veracrypt_create_container_button')();
    await _pumpUntil(tester, () => capturedChain != null);

    expect(capturedChain, selected);
    expect(tester.takeException(), isNull);
  });
}

void _registerVeraCryptCreateSourceCountIsRejectedBeforePathAdoption() {
  testWidgets(
    'VeraCrypt create source count is rejected before path adoption',
    (tester) async {
      final residentBytes = Uint8List.fromList(const <int>[23, 24, 25]);
      await _pumpPage(
        tester,
        picker: ({required purpose, required allowMultiple}) async =>
            List<PlatformFile>.generate(
              513,
              (index) => PlatformFile(
                name: 'source-$index.bin',
                size: 1,
                bytes: index == 0 ? residentBytes : null,
              ),
              growable: false,
            ),
      );
      await _openCreateTab(tester);

      _invokeButton(tester, 'crypto_veracrypt_create_pick_file_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('CREATE_FAILED:').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(find.text('NO_SOURCE'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerVeraCryptCreateSourceRejectsRelativeAndChangedPaths() {
  testWidgets('VeraCrypt create source rejects relative and changed paths', (
    tester,
  ) async {
    final source = _temporaryFile('changed-source.bin', 8);
    final relativeBytes = Uint8List.fromList(const <int>[26, 27]);
    final changedBytes = Uint8List.fromList(const <int>[28, 29]);
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: ({required purpose, required allowMultiple}) async {
        invocation += 1;
        if (invocation == 1) {
          return <PlatformFile>[
            PlatformFile(
              name: 'relative.bin',
              path: r'relative\source.bin',
              size: 2,
              bytes: relativeBytes,
            ),
          ];
        }
        return <PlatformFile>[
          PlatformFile(
            name: source.uri.pathSegments.last,
            path: source.path,
            size: 9,
            bytes: changedBytes,
          ),
        ];
      },
    );
    await _openCreateTab(tester);

    _invokeButton(tester, 'crypto_veracrypt_create_pick_file_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('CREATE_FAILED:').evaluate().isNotEmpty,
    );
    expect(relativeBytes, everyElement(0));
    expect(find.text('NO_SOURCE'), findsOneWidget);

    _invokeButton(tester, 'crypto_veracrypt_create_pick_file_button')();
    await _pumpUntil(tester, () => changedBytes.every((byte) => byte == 0));
    expect(find.textContaining('CREATE_FAILED:'), findsOneWidget);
    expect(find.text('NO_SOURCE'), findsOneWidget);
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required VeraCryptOpenPickerForTesting picker,
  Duration pickerTimeout = const Duration(seconds: 60),
  VeraCryptCreateWorkerForTesting? createWorker,
  CryptoSavePathPickerForTesting? savePathPicker,
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  addTearDown(() {
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
  });
  await tester.pumpWidget(
    MaterialApp(
      home: buildVeraCryptToolPageForTesting(
        openPicker: picker,
        openPickerTimeout: pickerTimeout,
        createWorker: createWorker,
        savePathPicker: savePathPicker,
        credentialPrompt:
            ({
              required confirmation,
              required allowEmpty,
              required minimumUnicodeScalars,
            }) async => NativeCryptoCredentialResult.accepted(
              createNativeTestCredential('Correct-Horse-Battery-2026!'),
            ),
      ),
    ),
  );
  await tester.pump();
  await tester.pump(const Duration(milliseconds: 1));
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

VeraCryptOpenPickerForTesting _completerPicker(
  Completer<List<PlatformFile>?> completer,
) {
  return ({required purpose, required allowMultiple}) => completer.future;
}

PlatformFile _platformFile(File file, {Uint8List? bytes}) {
  return PlatformFile(
    name: file.uri.pathSegments.last,
    path: file.path,
    size: file.lengthSync(),
    bytes: bytes,
  );
}

File _temporaryFile(String name, int length) {
  final directory = Directory.systemTemp.createTempSync('cvt_veracrypt_pick_');
  addTearDown(() {
    if (directory.existsSync()) {
      directory.deleteSync(recursive: true);
    }
  });
  final file = File('${directory.path}${Platform.pathSeparator}$name');
  file.writeAsBytesSync(
    List<int>.generate(length, (index) => index & 0xff),
    flush: true,
  );
  return file;
}

VoidCallback _invokeButton(WidgetTester tester, String key) {
  final widget = tester.widget<Widget>(find.byKey(ValueKey<String>(key)));
  final callback = switch (widget) {
    ButtonStyleButton button => button.onPressed,
    IconButton button => button.onPressed,
    _ => null,
  };
  expect(callback, isNotNull);
  return callback!;
}

void _setViewFocus(WidgetTester tester, {required bool focused}) {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: focused ? ui.ViewFocusState.focused : ui.ViewFocusState.unfocused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 240; frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
    if (condition()) {
      return;
    }
  }
  expect(condition(), isTrue);
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.veracrypt.pick_container': 'Choose container',
      'toolbox.crypto.veracrypt.no_container': 'NO_CONTAINER',
      'toolbox.crypto.veracrypt.selected_container': 'CONTAINER:{name}',
      'toolbox.crypto.veracrypt.pick_failed': 'PICK_FAILED:{error}',
      'toolbox.crypto.veracrypt.advanced_unlock': 'Advanced',
      'toolbox.crypto.veracrypt.pick_keyfile': 'Choose key',
      'toolbox.crypto.veracrypt.clear_keyfile': 'Clear key',
      'toolbox.crypto.veracrypt.no_keyfile': 'NO_KEY',
      'toolbox.crypto.veracrypt.selected_keyfile': 'KEY:{name}',
      'toolbox.crypto.veracrypt.keyfile_pick_failed': 'KEY_FAILED:{error}',
      'toolbox.crypto.veracrypt.create.pick_file': 'Choose source',
      'toolbox.crypto.veracrypt.create.no_source': 'NO_SOURCE',
      'toolbox.crypto.veracrypt.create.selected_source': 'SOURCE:{name}',
      'toolbox.crypto.veracrypt.create.selected_sources':
          'SOURCES:{count}:{size}',
      'toolbox.crypto.veracrypt.create.source_path_unavailable':
          'SOURCE_PATH_UNAVAILABLE',
      'toolbox.crypto.veracrypt.create.failed': 'CREATE_FAILED:{error}',
      'toolbox.crypto.veracrypt.tab.manage': 'Manage',
      'toolbox.crypto.veracrypt.tab.create': 'Create',
      'toolbox.crypto.veracrypt.create.selected_destination': 'DEST:{name}',
      'toolbox.crypto.veracrypt.support.feature.cipher_chains': 'Cipher chains',
      'toolbox.crypto.veracrypt.cipher.aes': 'AES',
      'toolbox.crypto.veracrypt.cipher.serpent': 'Serpent',
      'toolbox.crypto.veracrypt.cipher.twofish': 'Twofish',
      'toolbox.crypto.veracrypt.cipher.camellia': 'Camellia',
      'toolbox.crypto.veracrypt.cipher.kuznyechik': 'Kuznyechik',
      'toolbox.crypto.veracrypt.cipher.kuznyechik_serpent_camellia':
          'Kuznyechik-Serpent-Camellia',
    },
  });
}
