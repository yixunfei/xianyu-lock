@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void main() {
  setUp(_installPickerTestTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerTextCryptoAdoptsAnInactivePickerOnlyAfterResume();

  _registerKeyFilesWaitsForViewRefocusBeforeProviderReads();

  _registerHiddenTextCryptoBoundaryWipesAndIgnoresALateResult();

  _registerSecondTextCryptoPickerReplacesFirstWithoutStaleStatus();

  _registerAReplacedPickerLateErrorCannotOverwriteSuccessStatus();
}

void _registerTextCryptoAdoptsAnInactivePickerOnlyAfterResume() {
  testWidgets('Text Crypto adopts an inactive picker only after resume', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final providerBytes = _bytes(32, 0x31);
    final expectedHash = crypto.sha256.convert(providerBytes).toString();
    await _pumpTextPage(tester, picker: () => picker.future);

    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'inactive.key', size: 1, bytes: providerBytes),
    ]);
    await tester.pump();

    expect(providerBytes, isNot(everyElement(0)));
    expect(find.text(expectedHash), findsNothing);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await _pumpUntil(
      tester,
      () => find.text(expectedHash).evaluate().isNotEmpty,
    );

    expect(providerBytes, everyElement(0));
    expect(find.text(expectedHash), findsOneWidget);
    expect(find.textContaining('PICKER_ERROR:'), findsNothing);
  });
}

void _registerKeyFilesWaitsForViewRefocusBeforeProviderReads() {
  testWidgets('Key Files waits for view refocus before provider reads', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    final picker = Completer<List<PlatformFile>?>();
    final providerBytes = _bytes(32, 0x41);
    final expectedHash = crypto.sha256.convert(providerBytes).toString();
    await _pumpKeyFilePage(tester, picker: () => picker.future);
    final combine = find.byKey(
      const ValueKey<String>('crypto_keyfile_combine_button'),
    );
    expect(tester.getSize(combine).height, greaterThanOrEqualTo(48));

    _invokeButton(tester, 'crypto_keyfile_combine_button');
    await tester.pump();
    _setViewFocus(tester, focused: false);
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'refocus.key', size: 1, bytes: providerBytes),
    ]);
    await tester.pump();

    expect(providerBytes, isNot(everyElement(0)));
    expect(find.text(expectedHash), findsNothing);

    _setViewFocus(tester, focused: true);
    await _pumpUntil(
      tester,
      () => find.text(expectedHash).evaluate().isNotEmpty,
    );

    expect(providerBytes, everyElement(0));
    expect(find.text(expectedHash), findsOneWidget);
    expect(find.textContaining('PICKER_ERROR:'), findsNothing);
  });
}

void _registerHiddenTextCryptoBoundaryWipesAndIgnoresALateResult() {
  testWidgets('hidden Text Crypto boundary wipes and ignores a late result', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = _bytes(32, 0x51);
    final lateHash = crypto.sha256.convert(lateBytes).toString();
    await _pumpTextPage(tester, picker: () => picker.future);

    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    picker.complete(<PlatformFile>[
      PlatformFile(name: 'late-hidden.key', size: 1, bytes: lateBytes),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.text(lateHash), findsNothing);
    expect(find.textContaining('PICKER_ERROR:'), findsNothing);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
  });
}

void _registerSecondTextCryptoPickerReplacesFirstWithoutStaleStatus() {
  testWidgets('second Text Crypto picker replaces first without stale status', (
    tester,
  ) async {
    final firstPicker = Completer<List<PlatformFile>?>();
    final secondPicker = Completer<List<PlatformFile>?>();
    var calls = 0;
    await _pumpTextPage(
      tester,
      picker: () {
        calls += 1;
        return calls == 1 ? firstPicker.future : secondPicker.future;
      },
    );

    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    expect(calls, 2);

    final secondBytes = _bytes(32, 0x61);
    final secondHash = crypto.sha256.convert(secondBytes).toString();
    secondPicker.complete(<PlatformFile>[
      PlatformFile(name: 'second.key', size: 1, bytes: secondBytes),
    ]);
    await _pumpUntil(tester, () => find.text(secondHash).evaluate().isNotEmpty);

    final firstBytes = _bytes(32, 0x71);
    final firstHash = crypto.sha256.convert(firstBytes).toString();
    firstPicker.complete(<PlatformFile>[
      PlatformFile(name: 'late-first.key', size: 1, bytes: firstBytes),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(firstBytes, everyElement(0));
    expect(secondBytes, everyElement(0));
    expect(find.text(firstHash), findsNothing);
    expect(find.text(secondHash), findsOneWidget);
    expect(find.textContaining('PICKER_ERROR:'), findsNothing);
  });
}

void _registerAReplacedPickerLateErrorCannotOverwriteSuccessStatus() {
  testWidgets('a replaced picker late error cannot overwrite success status', (
    tester,
  ) async {
    final firstPicker = Completer<List<PlatformFile>?>();
    final secondPicker = Completer<List<PlatformFile>?>();
    var calls = 0;
    await _pumpTextPage(
      tester,
      picker: () {
        calls += 1;
        return calls == 1 ? firstPicker.future : secondPicker.future;
      },
    );

    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    _invokeButton(tester, 'crypto_text_keyfile_pick_button');
    await tester.pump();
    final secondBytes = _bytes(32, 0x81);
    final secondHash = crypto.sha256.convert(secondBytes).toString();
    secondPicker.complete(<PlatformFile>[
      PlatformFile(name: 'winner.key', size: 1, bytes: secondBytes),
    ]);
    await _pumpUntil(tester, () => find.text(secondHash).evaluate().isNotEmpty);

    firstPicker.completeError(StateError('stale-picker-error-marker'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(find.text(secondHash), findsOneWidget);
    expect(find.textContaining('PICKER_ERROR:'), findsNothing);
    expect(find.textContaining('stale-picker-error-marker'), findsNothing);
  });
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

Future<void> _pumpTextPage(
  WidgetTester tester, {
  required CryptoKeyFilePickerForTesting picker,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildTextCryptoToolPageForTesting(
        keyFilePicker: picker,
        admissionController: _controller(),
      ),
    ),
  );
  await tester.pumpAndSettle();
  final pick = find.byKey(
    const ValueKey<String>('crypto_text_keyfile_pick_button'),
  );
  expect(tester.getSize(pick).height, greaterThanOrEqualTo(48));
}

Future<void> _pumpKeyFilePage(
  WidgetTester tester, {
  required CryptoKeyFilePickerForTesting picker,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildKeyFileManagerPageForTesting(
        initiallyCombineMode: true,
        skipExport: true,
        keyFilePicker: picker,
        admissionController: _controller(),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

void _invokeButton(WidgetTester tester, String key) {
  final finder = find.byKey(ValueKey<String>(key));
  final widget = tester.widget<ButtonStyleButton>(finder);
  expect(widget.onPressed, isNotNull);
  widget.onPressed!();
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

Uint8List _bytes(int length, int seed) {
  return Uint8List.fromList(
    List<int>.generate(length, (index) => (seed + index) & 0xff),
  );
}

void _installPickerTestTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'toolbox.crypto.file.key_files_failed': 'PICKER_ERROR:{error}',
      'toolbox.crypto.keyfile.mode_combine': 'Combine',
    },
  });
}
