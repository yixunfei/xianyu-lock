@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerContentMediaAdoptsInactivePickerOnlyAfterResumeAndRefocus();

  _registerSecondContentMediaPickerWinsAndWipesTheStaleResult();

  _registerStaleContentMediaPickerErrorCannotReplaceCurrentState();

  _registerContentMediaInputModeChangeRevokesAPendingFilePicker();

  _registerHiddenBoundaryRejectsLateContentMediaPickerMaterial();

  _registerContentMediaRejectsHostileMetadataBeforeProviderSubscription();

  _registerContentMediaPickerTimeoutIsBoundedAndWipesLateBytes();
}

void _registerContentMediaAdoptsInactivePickerOnlyAfterResumeAndRefocus() {
  testWidgets(
    'Content Media adopts inactive picker only after resume and refocus',
    (tester) async {
      final picker = Completer<List<PlatformFile>?>();
      final residentBytes = Uint8List.fromList(const <int>[1, 2, 3]);
      await _pumpPage(tester, picker: (_) => picker.future);
      await _selectFileInput(tester);

      final pick = _invokeButton(
        tester,
        'content_media_pick_plain_file_button',
      );
      expect(
        tester
            .getSize(
              find.byKey(
                const ValueKey<String>('content_media_pick_plain_file_button'),
              ),
            )
            .height,
        greaterThanOrEqualTo(48),
      );
      pick();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();

      picker.complete(<PlatformFile>[
        PlatformFile(
          name: 'resumed-plain.bin',
          path: r'L:\private\content\resumed-plain.bin',
          size: residentBytes.length,
          bytes: residentBytes,
        ),
      ]);
      await tester.pump();

      expect(find.textContaining('resumed-plain.bin'), findsNothing);
      expect(residentBytes.any((byte) => byte != 0), isTrue);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(find.textContaining('resumed-plain.bin'), findsNothing);

      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.textContaining('resumed-plain.bin').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerSecondContentMediaPickerWinsAndWipesTheStaleResult() {
  testWidgets('second Content Media picker wins and wipes the stale result', (
    tester,
  ) async {
    final first = Completer<List<PlatformFile>?>();
    final second = Completer<List<PlatformFile>?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: (_) {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );
    await _selectFileInput(tester);

    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();
    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();

    final currentBytes = Uint8List.fromList(const <int>[4, 5, 6]);
    second.complete(<PlatformFile>[
      PlatformFile(
        name: 'current-content.bin',
        size: currentBytes.length,
        bytes: currentBytes,
      ),
    ]);
    await _pumpUntil(
      tester,
      () => find.textContaining('current-content.bin').evaluate().isNotEmpty,
    );

    final staleBytes = Uint8List.fromList(const <int>[7, 8, 9]);
    first.complete(<PlatformFile>[
      PlatformFile(
        name: 'stale-content.bin',
        size: staleBytes.length,
        bytes: staleBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(currentBytes, everyElement(0));
    expect(staleBytes, everyElement(0));
    expect(find.textContaining('current-content.bin'), findsWidgets);
    expect(find.textContaining('stale-content.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerStaleContentMediaPickerErrorCannotReplaceCurrentState() {
  testWidgets('stale Content Media picker error cannot replace current state', (
    tester,
  ) async {
    final first = Completer<List<PlatformFile>?>();
    final second = Completer<List<PlatformFile>?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: (_) {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );
    await _selectFileInput(tester);

    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();
    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();

    final currentBytes = Uint8List.fromList(const <int>[10, 11, 12]);
    second.complete(<PlatformFile>[
      PlatformFile(
        name: 'current-after-error.bin',
        size: currentBytes.length,
        bytes: currentBytes,
      ),
    ]);
    await _pumpUntil(
      tester,
      () =>
          find.textContaining('current-after-error.bin').evaluate().isNotEmpty,
    );

    first.completeError(StateError(r'provider failed at L:\private\secret'));
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(find.textContaining('current-after-error.bin'), findsWidgets);
    expect(find.textContaining('PICK_FAILED:'), findsNothing);
    expect(find.textContaining(r'L:\private'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerContentMediaInputModeChangeRevokesAPendingFilePicker() {
  testWidgets('Content Media input-mode change revokes a pending file picker', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = Uint8List.fromList(const <int>[13, 14, 15]);
    await _pumpPage(tester, picker: (_) => picker.future);
    await _selectFileInput(tester);

    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();
    await tester.tap(find.text('Text input'));
    await tester.pump();

    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-after-mode-change.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-after-mode-change.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerHiddenBoundaryRejectsLateContentMediaPickerMaterial() {
  testWidgets('hidden boundary rejects late Content Media picker material', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = Uint8List.fromList(const <int>[16, 17, 18]);
    await _pumpPage(tester, picker: (_) => picker.future);
    await _selectFileInput(tester);

    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();

    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-hidden-content.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));
    expect(lateBytes, everyElement(0));

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(find.textContaining('late-hidden-content.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerContentMediaRejectsHostileMetadataBeforeProviderSubscription() {
  testWidgets(
    'Content Media rejects hostile metadata before provider subscription',
    (tester) async {
      final residentBytes = Uint8List.fromList(const <int>[19, 20, 21]);
      var streamListens = 0;
      final stream = StreamController<List<int>>(
        onListen: () => streamListens += 1,
      );
      addTearDown(() => unawaited(stream.close()));
      await _pumpPage(
        tester,
        picker: (_) async => <PlatformFile>[
          PlatformFile(
            name: 'report\u202Egnp.bin',
            path: 'L:\\private\\content\\report\u202Egnp.bin',
            size: residentBytes.length,
            bytes: residentBytes,
            readStream: stream.stream,
          ),
        ],
      );
      await _selectFileInput(tester);

      _invokeButton(tester, 'content_media_pick_plain_file_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
      );

      expect(residentBytes, everyElement(0));
      expect(streamListens, 0);
      expect(find.textContaining('report'), findsNothing);
      expect(find.textContaining(r'L:\private'), findsNothing);
      expect(find.textContaining('REDACTED'), findsOneWidget);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerContentMediaPickerTimeoutIsBoundedAndWipesLateBytes() {
  testWidgets('Content Media picker timeout is bounded and wipes late bytes', (
    tester,
  ) async {
    final picker = Completer<List<PlatformFile>?>();
    final lateBytes = Uint8List.fromList(const <int>[22, 23, 24]);
    await _pumpPage(
      tester,
      picker: (_) => picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
    );
    await _selectFileInput(tester);

    _invokeButton(tester, 'content_media_pick_plain_file_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );

    picker.complete(<PlatformFile>[
      PlatformFile(
        name: 'late-timeout-content.bin',
        size: lateBytes.length,
        bytes: lateBytes,
      ),
    ]);
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-timeout-content.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

Future<void> _pumpPage(
  WidgetTester tester, {
  required ContentMediaFilePickerForTesting picker,
  Duration pickerTimeout = const Duration(seconds: 60),
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildContentMediaToolPageForTesting(
        filePicker: picker,
        pickerTimeout: pickerTimeout,
        admissionController: _controller(),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _selectFileInput(WidgetTester tester) async {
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
      'toolbox.crypto.content_media.input_file': 'File input',
      'toolbox.crypto.content_media.input_text': 'Text input',
      'toolbox.crypto.content_media.pick_plain_file': 'Choose plain file',
      'toolbox.crypto.content_media.no_plain_file': 'NO_PLAIN_FILE',
      'toolbox.crypto.content_media.selected_file': 'SELECTED:{name}:{size}',
      'toolbox.crypto.file.source_ready': 'READY:{name}',
      'toolbox.crypto.file.pick_failed': 'PICK_FAILED:{error}',
      'toolbox.crypto.error.operation_failed_redacted': 'REDACTED',
    },
  });
}
