@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart'
    show ToolboxCryptoException;
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_export_name.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_page_base.dart';
import 'package:cipher_vault_toolbox/src/ui/features/steganography/steganography_stage_options.dart';

import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_save_support.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
  _shareSourceTests();
  _exportNameTests();
  _otherExportNameTests();
  _exportWriteTests();
  tearDown(AppI18nCatalog.resetForTesting);

  _registerDesktopStegoSaveExposesBasenameAndWipesExportCopy();

  _registerMobileStegoSaveTimeoutIsIndeterminateAndWipesSubmittedCopy();

  _registerHiddenBoundaryRejectsALateDesktopStegoSavePath();

  _registerSecondStegoSaveReplacesTheFirstWithoutStaleAdoption();

  _registerMobileReplacedStegoSavePreservesIrreversibleUncertainty();
}

void _registerDesktopStegoSaveExposesBasenameAndWipesExportCopy() {
  testWidgets('desktop Stego save exposes basename and wipes export copy', (
    tester,
  ) async {
    final picker = Completer<String?>();
    Uint8List? localBytes;
    await _pumpPage(
      tester,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => picker.future,
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            cancellationCheckpoint();
            localBytes = bytes;
            return pickedPath;
          },
    );

    _invokeExport(tester)();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    _setViewFocus(tester, focused: false);
    await tester.pump();
    picker.complete(r'L:\private\account\stego-key.bin');
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    _setViewFocus(tester, focused: true);
    await _pumpUntil(
      tester,
      () => find.text('SAVED:stego-key.bin').evaluate().isNotEmpty,
    );

    expect(localBytes, isNotNull);
    expect(localBytes!, everyElement(0));
    expect(find.text('SAVED:stego-key.bin'), findsOneWidget);
    expect(find.textContaining(r'L:\private'), findsNothing);
    expect(find.byType(CircularProgressIndicator), findsNothing);
  });
}

void _registerMobileStegoSaveTimeoutIsIndeterminateAndWipesSubmittedCopy() {
  testWidgets(
    'mobile Stego save timeout is indeterminate and wipes submitted copy',
    (tester) async {
      final picker = Completer<String?>();
      Uint8List? submittedBytes;
      await _pumpPage(
        tester,
        picker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) {
              submittedBytes = bytes;
              return picker.future;
            },
        platformWritesBytes: true,
        pickerTimeout: const Duration(milliseconds: 10),
      );

      _invokeExport(tester)();
      await _pumpUntil(
        tester,
        () => find.text('EXPORT_INDETERMINATE').evaluate().isNotEmpty,
      );

      expect(submittedBytes, isNotNull);
      expect(submittedBytes!, everyElement(0));
      expect(find.text('EXPORT_INDETERMINATE'), findsOneWidget);
      expect(find.textContaining('SAVED:'), findsNothing);

      picker.complete(r'L:\private\late-provider-result.bin');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));
      expect(find.text('EXPORT_INDETERMINATE'), findsOneWidget);
    },
  );
}

void _registerHiddenBoundaryRejectsALateDesktopStegoSavePath() {
  testWidgets('hidden boundary rejects a late desktop Stego save path', (
    tester,
  ) async {
    final picker = Completer<String?>();
    var localWrites = 0;
    await _pumpPage(
      tester,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => picker.future,
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localWrites += 1;
            return pickedPath;
          },
    );

    _invokeExport(tester)();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();

    picker.complete(r'L:\private\late-hidden.bin');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(localWrites, 0);
    expect(find.textContaining('late-hidden.bin'), findsNothing);
    expect(find.text('EXPORT_INDETERMINATE'), findsNothing);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
  });
}

void _registerSecondStegoSaveReplacesTheFirstWithoutStaleAdoption() {
  testWidgets('second Stego save replaces the first without stale adoption', (
    tester,
  ) async {
    final firstPicker = Completer<String?>();
    final secondPicker = Completer<String?>();
    final locallyOwned = <Uint8List>[];
    var pickerCalls = 0;
    var localWrites = 0;
    await _pumpPage(
      tester,
      picker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) {
            pickerCalls += 1;
            return pickerCalls == 1 ? firstPicker.future : secondPicker.future;
          },
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            cancellationCheckpoint();
            localWrites += 1;
            locallyOwned.add(bytes);
            return pickedPath;
          },
    );

    final invoke = _invokeExport(tester);
    invoke();
    await tester.pump();
    // Invoke the captured user action again to model a replacement arriving
    // before the first platform picker settles.
    invoke();
    await tester.pump();
    expect(pickerCalls, 2);

    secondPicker.complete(r'L:\safe\winner.bin');
    await _pumpUntil(
      tester,
      () => find.text('SAVED:winner.bin').evaluate().isNotEmpty,
    );
    expect(localWrites, 1);
    expect(locallyOwned.single, everyElement(0));

    firstPicker.complete(r'L:\private\stale-first.bin');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(localWrites, 1);
    expect(find.text('SAVED:winner.bin'), findsOneWidget);
    expect(find.textContaining('stale-first.bin'), findsNothing);
  });
}

void _registerMobileReplacedStegoSavePreservesIrreversibleUncertainty() {
  testWidgets('mobile replaced Stego save preserves irreversible uncertainty', (
    tester,
  ) async {
    final firstPicker = Completer<String?>();
    final secondPicker = Completer<String?>();
    final submitted = <Uint8List>[];
    var pickerCalls = 0;
    await _pumpPage(
      tester,
      picker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) {
            pickerCalls += 1;
            submitted.add(bytes!);
            return pickerCalls == 1 ? firstPicker.future : secondPicker.future;
          },
      platformWritesBytes: true,
    );

    final invoke = _invokeExport(tester);
    invoke();
    await tester.pump();
    invoke();
    await tester.pump();
    expect(pickerCalls, 2);

    secondPicker.complete(r'L:\safe\provider-winner.bin');
    await _pumpUntil(
      tester,
      () => find.text('EXPORT_INDETERMINATE').evaluate().isNotEmpty,
    );

    expect(submitted, hasLength(2));
    expect(submitted[0], everyElement(0));
    expect(submitted[1], everyElement(0));
    expect(find.textContaining('SAVED:'), findsNothing);
    expect(find.byType(CircularProgressIndicator), findsNothing);
    expect(
      tester
          .widget<ButtonStyleButton>(
            find.byKey(const ValueKey<String>('life_crypto_export_key_file')),
          )
          .onPressed,
      isNotNull,
    );

    firstPicker.complete(r'L:\private\late-provider-result.bin');
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));
    expect(find.text('EXPORT_INDETERMINATE'), findsOneWidget);
  });
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required CryptoSavePickerForTesting picker,
  CryptoLocalSaveForTesting? localSave,
  bool platformWritesBytes = false,
  Duration pickerTimeout = const Duration(seconds: 60),
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildSteganographyToolPageForTesting(
        initialKeyFileBytes: _bytes(),
        savePicker: picker,
        localSave: localSave,
        platformWritesSaveBytes: platformWritesBytes,
        savePickerTimeout: pickerTimeout,
      ),
    ),
  );
  await tester.pumpAndSettle();
  expect(
    find.byKey(const ValueKey<String>('life_crypto_export_key_file')),
    findsOneWidget,
  );
}

VoidCallback _invokeExport(WidgetTester tester) {
  final finder = find.byKey(
    const ValueKey<String>('life_crypto_export_key_file'),
  );
  final button = tester.widget<ButtonStyleButton>(finder);
  expect(button.onPressed, isNotNull);
  return button.onPressed!;
}

Future<void> _pumpUntil(WidgetTester tester, bool Function() condition) async {
  for (var frame = 0; frame < 200 && !condition(); frame += 1) {
    await tester.pump(const Duration(milliseconds: 5));
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 1)),
    );
  }
  expect(
    condition(),
    isTrue,
    reason: tester
        .widgetList<Text>(find.byType(Text))
        .map((widget) => widget.data ?? widget.textSpan?.toPlainText() ?? '')
        .join('\n'),
  );
}

Uint8List _bytes() {
  return Uint8List.fromList(
    List<int>.generate(64, (index) => (0x31 + index) & 0xff),
  );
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

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'cipher_vault.ui.saved.7b5e2b53bc': 'SAVED:{_savedPath}',
      'toolbox.crypto.common.export_indeterminate': 'EXPORT_INDETERMINATE',
      'toolbox.crypto.public_share.file_unavailable': 'UNAVAILABLE',
    },
  });
}

void _exportWriteTests() {
  for (final fileBacked in [false, true]) {
    test(
      'accepting the long default name commits the output (file=$fileBacked)',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'cvt-stego-name-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final name = SteganographyExportName(
          '${'文' * 83}.png',
          suffix: '_file_stego',
        );
        final suggested = name.suggested('png', fileBacked: fileBacked);
        final target = File('${directory.path}/$suggested');
        final fallback = name.timestampedFallback(
          'png',
          fileBacked: fileBacked,
        );
        final bytes = _bytes();
        if (fileBacked) {
          final source = await File('${directory.path}/source')
              .writeAsBytes(bytes);
          await persistCryptoFileAfterTypedSaveSelection(
            pickedPath: target.path,
            fallbackRequired: false,
            sourcePath: source.path,
            fallbackSegments: const [],
            fallbackFileName: fallback,
            maximumBytes: bytes.length,
          );
          expect(await source.readAsBytes(), orderedEquals(bytes));
        } else {
          await persistCryptoBytesAfterTypedSaveSelection(
            pickedPath: target.path,
            fallbackRequired: false,
            bytes: bytes,
            fallbackSegments: const [],
            fallbackFileName: fallback,
          );
        }
        expect(await target.readAsBytes(), orderedEquals(bytes));
        expect(await directory.list().length, fileBacked ? 2 : 1);
      },
    );
  }
}

void _otherExportNameTests() {
  test('timestamp and compound suffixes survive each export budget', () {
    final name = SteganographyExportName(
      '${'文' * 83}.png',
      suffix: '_file_stego',
    );
    expect(
      name.suggested('png', fileBacked: true),
      '${'文' * 80}_file_stego.png',
    );
    for (final fileBacked in [false, true]) {
      final fallback = name.timestampedFallback('png', fileBacked: fileBacked);
      expect(fallback, matches(RegExp(r'^文+_\d{13}\.png$')));
      expect(
        utf8.encode(fallback).length,
        lessThanOrEqualTo(fileBacked ? 255 : 180),
      );
    }
    for (final fallback in [false, true]) {
      final sidecar = name.fingerprint(fallback: fallback);
      expect(sidecar, endsWith('_file_stego_fingerprint.cvtfp'));
      expect(
        utf8.encode(sidecar).length,
        lessThanOrEqualTo(fallback ? 180 : 214),
      );
    }
    final copy = SteganographyExportName(
      '${'😀' * 62}.png',
      suffix: '_carrier_copy',
    );
    expect(
      copy.timestampedFallback('png', includePurpose: true),
      matches(RegExp(r'^😀+_carrier_copy_\d{13}\.png$', unicode: true)),
    );
    expect(
      () => SteganographyExportName('invalid/name.png'),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });

  testWidgets('text carrier and independent fingerprint reach the picker', (
    tester,
  ) async {
    final picked = <String>[];
    final page = buildSteganographyToolPageForTesting(
      initialKeyFileBytes: _bytes(),
      savePicker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) async {
            picked.add(fileName);
            return null;
          },
    );
    await tester.pumpWidget(MaterialApp(home: page));
    await tester.pumpAndSettle();
    final state = tester.state<SteganographyPageStateBase>(find.byWidget(page));
    final fingerprint = _fileEmbed('result.png').fingerprint;
    final bytes = _bytes();
    state.steganographySourceName = '${'文' * 83}.png';
    state.steganographyOutputBytes = bytes;
    state.steganographyEmbedResult = ToolboxSteganographyEmbedResult(
      bytes: bytes,
      outputExtension: 'png',
      payloadBytes: 1,
      sourceBytes: 1,
      outputBytes: bytes.length,
      carrierDetail: 'test',
      fingerprint: fingerprint,
    );
    final carrier = state.steganographySaveOutput();
    await tester.pumpAndSettle();
    await carrier;
    final sidecar = state.steganographySaveFingerprintFile(fingerprint);
    await tester.pumpAndSettle();
    await sidecar;
    expect(picked, [endsWith('_stego.png'), endsWith('_fingerprint.cvtfp')]);
    expect(state.steganographyError, isNull);
  });
}

void _exportNameTests() {
  for (final backedByFile in [false, true]) {
    testWidgets('long stego names reach the picker (file=$backedByFile)', (
      tester,
    ) async {
      final picked = <String>[];
      final page = buildSteganographyToolPageForTesting(
        initialKeyFileBytes: _bytes(),
        savePicker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) async {
              picked.add(fileName);
              return null;
            },
      );
      await tester.pumpWidget(MaterialApp(home: page));
      await tester.pumpAndSettle();
      final state = tester.state<SteganographyPageStateBase>(
        find.byWidget(page),
      );
      state.steganographyWorkspace = SteganographyWorkspace.file;
      if (backedByFile) {
        state.steganographyFileOutputPath = 'result.png';
        state.steganographyFilePathEmbedResult = _fileEmbed('result.png');
      } else {
        state.steganographyFileOutputBytes = _bytes();
      }
      for (final stem in ['文' * 70, '文' * 80, '文' * 83, '😀' * 62]) {
        state.steganographySourceName = '$stem.png';
        final calls = picked.length;
        final save = state.steganographySaveFileOutput();
        await tester.pumpAndSettle();
        await save;
        expect(picked, hasLength(calls + 1), reason: state.steganographyError);
        expect(picked.last, endsWith('_file_stego.png'));
        expect(picked.last, isNot(contains('\ufffd')));
        expect(utf8.decode(utf8.encode(picked.last)), picked.last);
        expect(
          utf8.encode(picked.last).length,
          lessThanOrEqualTo(backedByFile ? 255 : 214),
        );
        if (backedByFile && (stem.length == 70 || stem.length == 80)) {
          expect(picked.last, '${stem}_file_stego.png');
        }
        expect(state.steganographyError, isNull);
      }
      state.steganographySourceName = '${'文' * 84}.png';
      final rejected = state.steganographySaveFileOutput();
      await tester.pumpAndSettle();
      await rejected;
      expect(picked, hasLength(4));
      expect(state.steganographyError, isNotNull);
      state.steganographyFileOutputPath = null;
      state.steganographyFilePathEmbedResult = null;
    });
  }
}

ToolboxSteganographyFileEmbedResult _fileEmbed(String outputPath) =>
    ToolboxSteganographyFileEmbedResult(
      outputPath: outputPath,
      outputExtension: 'png',
      payloadBytes: 1,
      sourceBytes: 1,
      outputBytes: 1,
      capacityBytes: 1,
      carrierDetail: 'test',
      fingerprint: ToolboxSteganographyCarrierFingerprint(
        version: 1,
        byteLength: 1,
        sha256Hex: '0' * 64,
      ),
      embeddingChannel: ToolboxSteganographyEmbeddingChannel.capacity,
    );

void _shareSourceTests() {
  for (final replaced in [false, true]) {
    testWidgets(
      'failed file metadata only reports against current output ($replaced)',
      (tester) async {
        final page = buildSteganographyToolPageForTesting(
          initialKeyFileBytes: _bytes(),
        );
        await tester.pumpWidget(MaterialApp(home: page));
        await tester.pumpAndSettle();
        final state = tester.state<SteganographyPageStateBase>(
          find.byWidget(page),
        );
        await tester.runAsync(() async {
          final dir = await Directory.systemTemp.createTemp('stego-share-');
          try {
            final file = await File('${dir.path}/result.png').writeAsBytes([1]);
            state.steganographyFileOutputPath = file.path;
            state.steganographyFilePathEmbedResult = _fileEmbed(file.path);
            final removed = _RemovedOnLength(file, () {
              if (replaced) state.steganographyFileOutputPath = null;
            });
            await IOOverrides.runZoned(
              () => state.steganographyUploadOutput(fileMode: true),
              createFile: (_) => removed,
            );
            expect(removed.checked, isTrue);
            expect(state.steganographyError, replaced ? isNull : 'UNAVAILABLE');
          } finally {
            state.steganographyFileOutputPath = null;
            state.steganographyFilePathEmbedResult = null;
            await dir.delete(recursive: true);
          }
        });
        await tester.pump();
        expect(tester.takeException(), isNull);
      },
    );
  }
}

final class _RemovedOnLength extends Fake implements File {
  _RemovedOnLength(this.file, this.onRead);
  final File file;
  final VoidCallback onRead;
  bool checked = false;
  @override
  Future<int> length() async {
    checked = true;
    await file.delete();
    onRead();
    return file.length();
  }
}
