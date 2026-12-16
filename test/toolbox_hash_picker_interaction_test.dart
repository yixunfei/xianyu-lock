@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerHashCheckAdoptsInactivePickerOnlyAfterResumeAndRefocus();

  _registerSecondHashCheckPickerWinsAndWipesStaleResidentBytes();

  _registerHiddenBoundaryRejectsAndWipesLateHashCheckResult();

  _registerHashCheckRejectsHostileMetadataBeforeRetainingProviderSources();

  _registerHashCheckPickerTimeoutIsBoundedAndWipesLateBytes();
}

void _registerHashCheckAdoptsInactivePickerOnlyAfterResumeAndRefocus() {
  testWidgets(
    'Hash Check adopts inactive picker only after resume and refocus',
    (tester) async {
      final picker = Completer<PlatformFile?>();
      final residentBytes = Uint8List.fromList(const <int>[1, 2, 3]);
      await _pumpPage(tester, picker: () => picker.future);
      await _selectFileMode(tester);

      final pick = _invokeButton(tester, 'hash_check_pick_file_button');
      expect(
        tester
            .getSize(
              find.byKey(const ValueKey<String>('hash_check_pick_file_button')),
            )
            .height,
        greaterThanOrEqualTo(48),
      );
      pick();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();

      picker.complete(
        PlatformFile(
          name: 'resumed-source.bin',
          path: r'L:\private\hashes\resumed-source.bin',
          size: residentBytes.length,
          bytes: residentBytes,
        ),
      );
      await tester.pump();

      expect(find.textContaining('resumed-source.bin'), findsNothing);
      expect(residentBytes.any((byte) => byte != 0), isTrue);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(find.textContaining('resumed-source.bin'), findsNothing);

      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.textContaining('resumed-source.bin').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerSecondHashCheckPickerWinsAndWipesStaleResidentBytes() {
  testWidgets('second Hash Check picker wins and wipes stale resident bytes', (
    tester,
  ) async {
    final first = Completer<PlatformFile?>();
    final second = Completer<PlatformFile?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: () {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );
    await _selectFileMode(tester);

    _invokeButton(tester, 'hash_check_pick_file_button')();
    await tester.pump();
    _invokeButton(tester, 'hash_check_pick_file_button')();
    await tester.pump();

    final currentBytes = Uint8List.fromList(const <int>[4, 5, 6]);
    second.complete(
      PlatformFile(
        name: 'current-source.bin',
        path: r'L:\private\hashes\current-source.bin',
        size: currentBytes.length,
        bytes: currentBytes,
      ),
    );
    await _pumpUntil(
      tester,
      () => find.textContaining('current-source.bin').evaluate().isNotEmpty,
    );

    final staleBytes = Uint8List.fromList(const <int>[7, 8, 9]);
    first.complete(
      PlatformFile(
        name: 'stale-source.bin',
        path: r'L:\private\hashes\stale-source.bin',
        size: staleBytes.length,
        bytes: staleBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(currentBytes, everyElement(0));
    expect(staleBytes, everyElement(0));
    expect(find.textContaining('current-source.bin'), findsWidgets);
    expect(find.textContaining('stale-source.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerHiddenBoundaryRejectsAndWipesLateHashCheckResult() {
  testWidgets('hidden boundary rejects and wipes late Hash Check result', (
    tester,
  ) async {
    final picker = Completer<PlatformFile?>();
    final lateBytes = Uint8List.fromList(const <int>[10, 11, 12]);
    await _pumpPage(tester, picker: () => picker.future);
    await _selectFileMode(tester);

    _invokeButton(tester, 'hash_check_pick_file_button')();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();

    picker.complete(
      PlatformFile(
        name: 'late-hidden.bin',
        path: r'L:\private\hashes\late-hidden.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-hidden.bin'), findsNothing);
    expect(_clearButton(tester).onPressed, isNull);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(tester.takeException(), isNull);
  });
}

void _registerHashCheckRejectsHostileMetadataBeforeRetainingProviderSources() {
  testWidgets(
    'Hash Check rejects hostile metadata before retaining provider sources',
    (tester) async {
      final residentBytes = Uint8List.fromList(const <int>[13, 14, 15]);
      var streamListens = 0;
      final stream = StreamController<List<int>>(
        onListen: () => streamListens += 1,
      );
      addTearDown(() => unawaited(stream.close()));
      await _pumpPage(
        tester,
        picker: () async => PlatformFile(
          name: 'report\u202Etxt.exe',
          path: 'L:\\private\\hashes\\report\u202Etxt.exe',
          size: residentBytes.length,
          bytes: residentBytes,
          readStream: stream.stream,
        ),
      );
      await _selectFileMode(tester);

      _invokeButton(tester, 'hash_check_pick_file_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(streamListens, 0);
      expect(find.textContaining('report'), findsNothing);
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(find.textContaining('SOURCE_UNAVAILABLE'), findsOneWidget);
      expect(_clearButton(tester).onPressed, isNull);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerHashCheckPickerTimeoutIsBoundedAndWipesLateBytes() {
  testWidgets('Hash Check picker timeout is bounded and wipes late bytes', (
    tester,
  ) async {
    final picker = Completer<PlatformFile?>();
    final lateBytes = Uint8List.fromList(const <int>[16, 17, 18]);
    await _pumpPage(
      tester,
      picker: () => picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
    );
    await _selectFileMode(tester);

    _invokeButton(tester, 'hash_check_pick_file_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );
    expect(_clearButton(tester).onPressed, isNull);

    picker.complete(
      PlatformFile(
        name: 'late-timeout.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-timeout.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required HashCheckFilePickerForTesting picker,
  Duration pickerTimeout = const Duration(seconds: 60),
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildHashCheckToolPageForTesting(
        filePicker: picker,
        pickerTimeout: pickerTimeout,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _selectFileMode(WidgetTester tester) async {
  await tester.tap(find.text('File input'));
  await tester.pumpAndSettle();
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

IconButton _clearButton(WidgetTester tester) {
  return tester.widget<IconButton>(
    find.byKey(const ValueKey<String>('hash_check_clear_file_button')),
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
      'toolbox.crypto.hash.mode_file': 'File input',
      'toolbox.crypto.hash.pick_file': 'Choose file',
      'toolbox.crypto.hash.no_file': 'NO_FILE',
      'toolbox.crypto.hash.file_ready': 'READY:{name}:{size}',
      'toolbox.crypto.hash.file_selected': 'SELECTED:{name}:{size}',
      'toolbox.crypto.hash.pick_failed': 'PICK_FAILED:{error}',
      'toolbox.crypto.hash.error_source_unavailable': 'SOURCE_UNAVAILABLE',
    },
  });
}
