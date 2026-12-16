@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_window_focus_recovery.dart';
import 'package:cipher_vault_toolbox/src/core/io/document_source_failure.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void main() {
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerFileCryptoExposesAnOrderedDuplicateSafeCascadePicker();

  _registerFileCryptoAdoptsInactiveSourceOnlyAfterResumeAndRefocus();

  _registerFileCryptoRecoversMissingWindowsPickerFocusEvent();

  _registerSourceAndKeyFileSelectionsSurviveEachOthersPickers();

  _registerSecondFileCryptoPickerWinsAndWipesStaleProviderBytes();

  _registerStaleFileCryptoPickerErrorCannotReplaceCurrentState();

  _registerFileCryptoModeChangeRevokesAPendingSourcePicker();

  _registerHiddenBoundaryRejectsLateFileCryptoSourceMaterial();

  _registerFileCryptoRejectsHostileNamesBeforeProviderReads();

  _registerFileCryptoPickerTimeoutIsBoundedAndWipesLateBytes();

  _registerDocumentPermissionRetry();
}

void _registerDocumentPermissionRetry() {
  testWidgets('denied document access offers one authorized picker retry', (
    tester,
  ) async {
    var calls = 0;
    await _pumpPage(
      tester,
      picker: () async {
        calls += 1;
        if (calls == 1) throw DocumentSourceFailure.documentAccessDenied;
        return _source('authorized.bin', Uint8List.fromList([1, 2, 3]));
      },
    );

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await _pumpUntil(
      tester,
      () => find.text('DOCUMENT_ACCESS').evaluate().isNotEmpty,
    );
    expect(calls, 1);
    await tester.tap(find.text('Continue'));
    await _pumpUntil(
      tester,
      () => find.textContaining('authorized.bin').evaluate().isNotEmpty,
    );
    expect(calls, 2);
    expect(find.textContaining('PICK_FAILED:'), findsNothing);
    expect(tester.takeException(), isNull);
  });

  testWidgets('document permission retry waits for the page to regain focus', (
    tester,
  ) async {
    final result = Completer<FileCryptoTestingSource?>();
    await _pumpPage(tester, picker: () => result.future);
    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();
    _setViewFocus(tester, focused: false);
    result.completeError(DocumentSourceFailure.documentAccessDenied);
    await tester.pump();
    expect(find.text('DOCUMENT_ACCESS'), findsNothing);
    _setViewFocus(tester, focused: true);
    await _pumpUntil(
      tester,
      () => find.text('DOCUMENT_ACCESS').evaluate().isNotEmpty,
    );
    await tester.tap(find.text('Cancel'));
    await _pumpUntil(
      tester,
      () => find.text('PICK_FAILED:ACCESS_DENIED').evaluate().isNotEmpty,
    );
    expect(find.text('DOCUMENT_ACCESS'), findsNothing);
  });

  testWidgets('wrong file type shows the .vsc hint without requesting access', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      picker: () async => throw DocumentSourceFailure.wrongType,
    );
    await tester.tap(find.text('Decrypt mode'));
    await tester.pump();
    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await _pumpUntil(
      tester,
      () => find.text('PICK_FAILED:USE_VSC').evaluate().isNotEmpty,
    );
    expect(find.text('DOCUMENT_ACCESS'), findsNothing);
  });

  testWidgets('unrelated read failures do not request document authorization', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      picker: () async => throw DocumentSourceFailure.readFailed,
    );
    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await _pumpUntil(
      tester,
      () => find.text('PICK_FAILED:READ_FAILED').evaluate().isNotEmpty,
    );
    expect(find.text('DOCUMENT_ACCESS'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerSourceAndKeyFileSelectionsSurviveEachOthersPickers() {
  testWidgets(
    'File Crypto preserves source and key files across controlled pickers',
    (tester) async {
      final replacementSource = Completer<FileCryptoTestingSource?>();
      final keyPicker = Completer<List<PlatformFile>?>();
      var sourcePickerCalls = 0;
      await _pumpPage(
        tester,
        picker: () {
          sourcePickerCalls += 1;
          if (sourcePickerCalls == 1) {
            return Future<FileCryptoTestingSource?>.value(
              _source(
                'original-source.bin',
                Uint8List.fromList(const <int>[1, 2, 3]),
              ),
            );
          }
          return replacementSource.future;
        },
        keyPicker: () => keyPicker.future,
      );

      _invokeButton(tester, 'file_crypto_pick_source_button')();
      await _pumpUntil(
        tester,
        () => find.textContaining('original-source.bin').evaluate().isNotEmpty,
      );

      _invokeButton(tester, 'file_crypto_import_key_files_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();
      expect(find.textContaining('original-source.bin'), findsWidgets);

      keyPicker.complete(<PlatformFile>[
        PlatformFile(
          name: 'credential.key',
          size: 32,
          readStream: Stream<List<int>>.value(List<int>.filled(32, 7)),
        ),
      ]);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.textContaining('credential.key').evaluate().isNotEmpty,
      );
      expect(find.textContaining('original-source.bin'), findsWidgets);

      _invokeButton(tester, 'file_crypto_pick_source_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();
      expect(find.textContaining('credential.key'), findsWidgets);

      replacementSource.complete(
        _source(
          'replacement-source.bin',
          Uint8List.fromList(const <int>[4, 5, 6]),
        ),
      );
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () =>
            find.textContaining('replacement-source.bin').evaluate().isNotEmpty,
      );

      expect(find.textContaining('credential.key'), findsWidgets);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerFileCryptoExposesAnOrderedDuplicateSafeCascadePicker() {
  testWidgets('File Crypto exposes an ordered duplicate-safe cascade picker', (
    tester,
  ) async {
    await _pumpPage(tester, picker: () async => null);

    final configToggle = find.byKey(
      const ValueKey<String>('file_crypto_config_toggle'),
    );
    await tester.scrollUntilVisible(
      configToggle,
      400,
      scrollable: find.byType(Scrollable).first,
    );
    await tester.tap(configToggle);
    await tester.pumpAndSettle();
    final customChoice = find.ancestor(
      of: find.text('Custom cascade'),
      matching: find.byType(ChoiceChip),
    );
    expect(customChoice, findsOneWidget);
    tester.widget<ChoiceChip>(customChoice).onSelected!(true);
    await tester.pump();
    expect(
      find.byKey(const ValueKey<String>('file_crypto_custom_cascade_picker')),
      findsOneWidget,
    );

    _addFileCryptoCascadeStage(tester, ToolboxCryptoCascadeCipher.sm4.name);
    await tester.pump();
    _addFileCryptoCascadeStage(
      tester,
      ToolboxCryptoCascadeCipher.xchacha20.name,
    );
    await tester.pump();
    tester
        .widget<IconButton>(
          find.byKey(const ValueKey<String>('file_crypto_cascade_up_4')),
        )
        .onPressed!();
    await tester.pump();
    expect(
      find.byKey(const ValueKey<String>('file_crypto_cascade_stage_4')),
      findsOneWidget,
    );

    expect(
      tester
          .widget<ActionChip>(
            find.byKey(const ValueKey<String>('file_crypto_cascade_add_sm4')),
          )
          .onPressed,
      isNull,
    );
    expect(
      tester
          .widget<ActionChip>(
            find.byKey(
              const ValueKey<String>('file_crypto_cascade_add_xchacha20'),
            ),
          )
          .onPressed,
      isNull,
    );
    expect(
      tester
          .widget<ActionChip>(
            find.byKey(const ValueKey<String>('file_crypto_cascade_add_aes')),
          )
          .onPressed,
      isNull,
    );

    for (var stageCount = 5; stageCount > 1; stageCount -= 1) {
      final remove = tester.widget<IconButton>(
        find.byKey(const ValueKey<String>('file_crypto_cascade_remove_0')),
      );
      expect(remove.onPressed, isNotNull);
      remove.onPressed!();
      await tester.pump();
    }
    expect(
      tester
          .widget<IconButton>(
            find.byKey(const ValueKey<String>('file_crypto_cascade_remove_0')),
          )
          .onPressed,
      isNull,
    );
    expect(
      find.byKey(const ValueKey<String>('file_crypto_cascade_stage_1')),
      findsNothing,
    );
    expect(tester.takeException(), isNull);
  });
}

void _addFileCryptoCascadeStage(WidgetTester tester, String name) {
  final chip = tester.widget<ActionChip>(
    find.byKey(ValueKey<String>('file_crypto_cascade_add_$name')),
  );
  expect(chip.onPressed, isNotNull);
  chip.onPressed!();
}

void _registerFileCryptoAdoptsInactiveSourceOnlyAfterResumeAndRefocus() {
  testWidgets(
    'File Crypto adopts inactive source only after resume and refocus',
    (tester) async {
      final picker = Completer<FileCryptoTestingSource?>();
      final providerChunk = Uint8List.fromList(const <int>[1, 2, 3]);
      var streamListens = 0;
      await _pumpPage(tester, picker: () => picker.future);

      final pick = _invokeButton(tester, 'file_crypto_pick_source_button');
      expect(
        tester
            .getSize(
              find.byKey(
                const ValueKey<String>('file_crypto_pick_source_button'),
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

      picker.complete(
        FileCryptoTestingSource(
          name: 'resumed-file.bin',
          declaredLength: providerChunk.length,
          readStream: Stream<List<int>>.multi((controller) {
            streamListens += 1;
            controller.add(providerChunk);
            controller.close();
          }),
        ),
      );
      await tester.pump();
      expect(streamListens, 0);
      expect(find.textContaining('resumed-file.bin'), findsNothing);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(streamListens, 0);

      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.textContaining('resumed-file.bin').evaluate().isNotEmpty,
      );

      expect(streamListens, 1);
      expect(providerChunk, everyElement(0));
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerFileCryptoRecoversMissingWindowsPickerFocusEvent() {
  testWidgets(
    'File Crypto adopts a Windows picker result when refocus is not reported',
    (tester) async {
      final picker = Completer<FileCryptoTestingSource?>();
      final focusRecovery = _FakeWindowFocusRecovery(true);
      final providerChunk = Uint8List.fromList(const <int>[31, 32, 33]);
      await _pumpPage(
        tester,
        picker: () => picker.future,
        pickerFocusRecovery: focusRecovery,
      );

      _invokeButton(tester, 'file_crypto_pick_source_button')();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();

      picker.complete(_source('windows-refocused.bin', providerChunk));
      await _pumpUntil(
        tester,
        () =>
            find.textContaining('windows-refocused.bin').evaluate().isNotEmpty,
      );

      expect(focusRecovery.calls, 1);
      expect(providerChunk, everyElement(0));
      expect(find.textContaining('PICK_FAILED:'), findsNothing);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerSecondFileCryptoPickerWinsAndWipesStaleProviderBytes() {
  testWidgets('second File Crypto picker wins and wipes stale provider bytes', (
    tester,
  ) async {
    final first = Completer<FileCryptoTestingSource?>();
    final second = Completer<FileCryptoTestingSource?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: () {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();
    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();

    final currentChunk = Uint8List.fromList(const <int>[4, 5, 6]);
    second.complete(_source('current-file.bin', currentChunk));
    await _pumpUntil(
      tester,
      () => find.textContaining('current-file.bin').evaluate().isNotEmpty,
    );

    final staleBytes = Uint8List.fromList(const <int>[7, 8, 9]);
    first.complete(
      FileCryptoTestingSource(
        name: 'stale-file.bin',
        declaredLength: 1,
        readStream: const Stream<List<int>>.empty(),
        bytesToWipeOnDiscard: staleBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(currentChunk, everyElement(0));
    expect(staleBytes, everyElement(0));
    expect(find.textContaining('current-file.bin'), findsWidgets);
    expect(find.textContaining('stale-file.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerStaleFileCryptoPickerErrorCannotReplaceCurrentState() {
  testWidgets('stale File Crypto picker error cannot replace current state', (
    tester,
  ) async {
    final first = Completer<FileCryptoTestingSource?>();
    final second = Completer<FileCryptoTestingSource?>();
    var invocation = 0;
    await _pumpPage(
      tester,
      picker: () {
        invocation += 1;
        return invocation == 1 ? first.future : second.future;
      },
    );

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();
    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();

    final currentChunk = Uint8List.fromList(const <int>[10, 11, 12]);
    second.complete(_source('current-after-error.bin', currentChunk));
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

void _registerFileCryptoModeChangeRevokesAPendingSourcePicker() {
  testWidgets('File Crypto mode change revokes a pending source picker', (
    tester,
  ) async {
    final picker = Completer<FileCryptoTestingSource?>();
    final lateBytes = Uint8List.fromList(const <int>[13, 14, 15]);
    await _pumpPage(tester, picker: () => picker.future);

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();
    await tester.tap(find.text('Decrypt mode'));
    await tester.pump();

    picker.complete(
      FileCryptoTestingSource(
        name: 'late-mode-file.bin',
        declaredLength: 1,
        readStream: const Stream<List<int>>.empty(),
        bytesToWipeOnDiscard: lateBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-mode-file.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerHiddenBoundaryRejectsLateFileCryptoSourceMaterial() {
  testWidgets('hidden boundary rejects late File Crypto source material', (
    tester,
  ) async {
    final picker = Completer<FileCryptoTestingSource?>();
    final lateBytes = Uint8List.fromList(const <int>[16, 17, 18]);
    await _pumpPage(tester, picker: () => picker.future);

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();

    picker.complete(
      FileCryptoTestingSource(
        name: 'late-hidden-file.bin',
        declaredLength: 1,
        readStream: const Stream<List<int>>.empty(),
        bytesToWipeOnDiscard: lateBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));
    expect(lateBytes, everyElement(0));

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(find.textContaining('late-hidden-file.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileCryptoRejectsHostileNamesBeforeProviderReads() {
  testWidgets('File Crypto rejects hostile names before provider reads', (
    tester,
  ) async {
    final discardBytes = Uint8List.fromList(const <int>[19, 20, 21]);
    var streamListens = 0;
    await _pumpPage(
      tester,
      picker: () async => FileCryptoTestingSource(
        name: 'report\u202Etxt.bin',
        declaredLength: 3,
        readStream: Stream<List<int>>.multi((controller) {
          streamListens += 1;
          controller.close();
        }),
        bytesToWipeOnDiscard: discardBytes,
      ),
    );

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );

    expect(discardBytes, everyElement(0));
    expect(streamListens, 0);
    expect(find.textContaining('report'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileCryptoPickerTimeoutIsBoundedAndWipesLateBytes() {
  testWidgets('File Crypto picker timeout is bounded and wipes late bytes', (
    tester,
  ) async {
    final picker = Completer<FileCryptoTestingSource?>();
    final lateBytes = Uint8List.fromList(const <int>[22, 23, 24]);
    await _pumpPage(
      tester,
      picker: () => picker.future,
      sourcePickerTimeout: const Duration(milliseconds: 10),
    );

    _invokeButton(tester, 'file_crypto_pick_source_button')();
    await _pumpUntil(
      tester,
      () => find.textContaining('PICK_FAILED:').evaluate().isNotEmpty,
    );

    picker.complete(
      FileCryptoTestingSource(
        name: 'late-timeout-file.bin',
        declaredLength: 1,
        readStream: const Stream<List<int>>.empty(),
        bytesToWipeOnDiscard: lateBytes,
      ),
    );
    await tester.pump();
    await tester.pump(const Duration(milliseconds: 1));

    expect(lateBytes, everyElement(0));
    expect(find.textContaining('late-timeout-file.bin'), findsNothing);
    expect(tester.takeException(), isNull);
  });
}

FileCryptoTestingSource _source(String name, Uint8List chunk) {
  return FileCryptoTestingSource(
    name: name,
    declaredLength: chunk.length,
    readStream: Stream<List<int>>.value(chunk),
  );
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
  required FileCryptoSourcePickerForTesting picker,
  CryptoKeyFilePickerForTesting? keyPicker,
  ToolboxWindowFocusRecovery? pickerFocusRecovery,
  Duration sourcePickerTimeout = const Duration(seconds: 60),
}) async {
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(
    MaterialApp(
      home: buildFileCryptoToolPageForTesting(
        sourcePicker: picker,
        keyFilePicker: keyPicker,
        pickerFocusRecovery: pickerFocusRecovery,
        sourcePickerTimeout: sourcePickerTimeout,
        admissionController: _controller(),
      ),
    ),
  );
  await tester.pumpAndSettle();
}

final class _FakeWindowFocusRecovery implements ToolboxWindowFocusRecovery {
  _FakeWindowFocusRecovery(this.result);

  final bool result;
  int calls = 0;

  @override
  Future<bool> restoreAndConfirmForeground() async {
    calls += 1;
    return result;
  }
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
      'toolbox.crypto.file.mode_decrypt': 'Decrypt mode',
      'toolbox.crypto.file.pick_plain': 'Choose source',
      'toolbox.crypto.file.no_source': 'NO_SOURCE',
      'toolbox.crypto.file.selected_source': 'SELECTED:{name}:{size}',
      'toolbox.crypto.file.source_ready': 'READY:{name}',
      'toolbox.crypto.file.import_key_files': 'Import key files',
      'toolbox.crypto.file.key_files_ready': 'KEY_READY:{count}:{size}',
      'toolbox.crypto.file.key_files_selected': 'KEY_SELECTED:{count}:{size}',
      'toolbox.crypto.common.key_file_entry': 'KEY_ENTRY:{size}',
      'toolbox.crypto.file.pick_failed': 'PICK_FAILED:{error}',
      'toolbox.crypto.file.document_access_retry_title': 'DOCUMENT_ACCESS',
      'toolbox.crypto.file.document_access_retry_body':
          'Select the document again.',
      'toolbox.crypto.file.error.document_access_denied': 'ACCESS_DENIED',
      'toolbox.crypto.file.error.invalid_envelope': 'USE_VSC',
      'toolbox.crypto.file.error.source_read_failed': 'READ_FAILED',
      'toolbox.crypto.common.cancel': 'Cancel',
      'toolbox.crypto.common.continue': 'Continue',
      'toolbox.crypto.file.config_section': 'Configuration',
      'toolbox.crypto.algorithm.custom_cascade': 'Custom cascade',
      'toolbox.crypto.file.cascade_label': 'Cascade order',
      'cipher_vault.ui.custom_cascade_encrypts_in_the_order.5ccc9729aa9e':
          'Encrypts in the displayed order.',
      'toolbox.crypto.algorithm.aes_gcm': 'AES-GCM',
      'toolbox.crypto.algorithm.twofish_gcm': 'Twofish-GCM',
      'toolbox.crypto.algorithm.serpent_gcm': 'Serpent-GCM',
      'toolbox.crypto.algorithm.sm4_gcm': 'SM4-GCM',
    },
  });
}
