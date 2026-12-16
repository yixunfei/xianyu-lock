@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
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
    },
  });
}
