@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/app/non_sensitive_navigation_observer.dart';
import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_image_upscale_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

const int _mib = 1024 * 1024;

void main() {
  testWidgets('cancelling a path-only export preserves the image for retry', (
    tester,
  ) async {
    final pick = Completer<String?>();
    final fixture = await _pumpReadyPage(
      tester,
      savePicker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => pick.future,
    );
    _invokeSave(tester)();
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    _setViewFocus(tester, focused: false);
    pick.complete(null);
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    _setViewFocus(tester, focused: true);
    await tester.pumpAndSettle();
    expect(fixture.resultBytes, isNot(everyElement(0)));
    expect(_saveButton(tester).onPressed, isNotNull);
  });
  setUp(_installTexts);
  tearDown(AppI18nCatalog.resetForTesting);

  _registerDesktopImageCapacitySaveExposesBasenameAndWipesExportCopy();

  _registerMobileImageCapacitySaveTimeoutIsIndeterminateAndWipesSubmittedCopy();

  _registerImageCapacitySaveAdoptsInactivePickerOnlyAfterResumeAndRefocus();

  _registerHiddenBoundaryMakesImageCapacityProviderSaveIndeterminateAndIsolatesLateResult();

  _registerSecondImageCapacitySaveReplacesTheFirstAndIsolatesItsLateError();

  _registerImageCapacityResetRevokesQueuedSaveBeforeExportCopyAdmission();
}

void _registerDesktopImageCapacitySaveExposesBasenameAndWipesExportCopy() {
  testWidgets(
    'desktop Image Capacity save exposes basename and wipes export copy',
    (tester) async {
      Uint8List? locallyOwnedBytes;
      final fixture = await _pumpReadyPage(
        tester,
        savePicker: _pickerReturning(r'L:\private\account\upscaled-output.png'),
        localSave:
            ({
              required pickedPath,
              required bytes,
              required cancellationCheckpoint,
            }) async {
              cancellationCheckpoint();
              locallyOwnedBytes = bytes;
              return pickedPath;
            },
      );

      _invokeSave(tester)();
      await _pumpUntil(
        tester,
        () => find.text('SAVED:upscaled-output.png').evaluate().isNotEmpty,
      );

      expect(locallyOwnedBytes, isNotNull);
      expect(identical(locallyOwnedBytes, fixture.resultBytes), isFalse);
      expect(locallyOwnedBytes!, everyElement(0));
      expect(fixture.resultBytes, isNot(everyElement(0)));
      expect(find.textContaining(r'L:\private'), findsNothing);
    },
  );
}

void
_registerMobileImageCapacitySaveTimeoutIsIndeterminateAndWipesSubmittedCopy() {
  testWidgets(
    'mobile Image Capacity save timeout is indeterminate and wipes submitted copy',
    (tester) async {
      final picker = Completer<String?>();
      Uint8List? submittedBytes;
      await _pumpReadyPage(
        tester,
        savePicker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) {
              submittedBytes = bytes;
              return picker.future;
            },
        platformWritesSaveBytes: true,
        savePickerTimeout: const Duration(milliseconds: 10),
      );

      _invokeSave(tester)();
      await _pumpUntil(
        tester,
        () => find.text('EXPORT_INDETERMINATE').evaluate().isNotEmpty,
      );

      expect(submittedBytes, isNotNull);
      expect(submittedBytes!, everyElement(0));
      expect(find.textContaining('SAVED:'), findsNothing);

      picker.complete(r'L:\private\late-provider-output.png');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));
      expect(find.text('EXPORT_INDETERMINATE'), findsOneWidget);
      expect(find.textContaining('late-provider-output.png'), findsNothing);
    },
  );
}

void _registerImageCapacitySaveAdoptsInactivePickerOnlyAfterResumeAndRefocus() {
  testWidgets(
    'Image Capacity save adopts inactive picker only after resume and refocus',
    (tester) async {
      final picker = Completer<String?>();
      Uint8List? exportCopy;
      var localWrites = 0;
      await _pumpReadyPage(
        tester,
        savePicker: ({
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
              localWrites += 1;
              exportCopy = bytes;
              return pickedPath;
            },
      );

      _invokeSave(tester)();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      _setViewFocus(tester, focused: false);
      await tester.pump();
      picker.complete(r'L:\safe\resumed-output.png');
      await tester.pump();
      expect(localWrites, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.text('SAVED:resumed-output.png').evaluate().isNotEmpty,
      );

      expect(localWrites, 1);
      expect(exportCopy, isNotNull);
      expect(exportCopy!, everyElement(0));
    },
  );
}

void
_registerHiddenBoundaryMakesImageCapacityProviderSaveIndeterminateAndIsolatesLateResult() {
  testWidgets(
    'hidden boundary makes Image Capacity provider save indeterminate and isolates late result',
    (tester) async {
      final picker = Completer<String?>();
      Uint8List? submittedBytes;
      await _pumpReadyPage(
        tester,
        savePicker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) {
              submittedBytes = bytes;
              return picker.future;
            },
        platformWritesSaveBytes: true,
      );

      _invokeSave(tester)();
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      _setViewFocus(tester, focused: true);
      await _pumpUntil(
        tester,
        () => find.text('EXPORT_INDETERMINATE').evaluate().isNotEmpty,
      );

      expect(submittedBytes, isNotNull);
      expect(submittedBytes!, everyElement(0));
      picker.complete(r'L:\private\late-hidden-output.png');
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));
      expect(find.text('EXPORT_INDETERMINATE'), findsOneWidget);
      expect(find.textContaining('late-hidden-output.png'), findsNothing);
    },
  );
}

void _registerSecondImageCapacitySaveReplacesTheFirstAndIsolatesItsLateError() {
  testWidgets(
    'second Image Capacity save replaces the first and isolates its late error',
    (tester) async {
      final firstPicker = Completer<String?>();
      final secondPicker = Completer<String?>();
      final exportCopies = <Uint8List>[];
      var pickerCalls = 0;
      var localWrites = 0;
      await _pumpReadyPage(
        tester,
        savePicker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) {
              pickerCalls += 1;
              return pickerCalls == 1
                  ? firstPicker.future
                  : secondPicker.future;
            },
        localSave:
            ({
              required pickedPath,
              required bytes,
              required cancellationCheckpoint,
            }) async {
              cancellationCheckpoint();
              localWrites += 1;
              return pickedPath;
            },
        admissionHooks: ImageUpscaleAdmissionHooksForTesting(
          onSaveExportCopyCreated: exportCopies.add,
        ),
      );

      final invoke = _invokeSave(tester);
      invoke();
      await tester.pump();
      invoke();
      await _pumpUntil(tester, () => pickerCalls == 2);
      secondPicker.complete(r'L:\safe\winner-output.png');
      await _pumpUntil(
        tester,
        () => find.text('SAVED:winner-output.png').evaluate().isNotEmpty,
      );

      expect(localWrites, 1);
      firstPicker.completeError(
        StateError(r'late provider secret C:\private\stale.png'),
      );
      await tester.pump();
      await tester.pump(const Duration(milliseconds: 1));
      expect(find.text('SAVED:winner-output.png'), findsOneWidget);
      expect(find.textContaining('late provider secret'), findsNothing);
      expect(exportCopies, hasLength(2));
      expect(exportCopies, everyElement(everyElement(0)));
    },
  );
}

void _registerImageCapacityResetRevokesQueuedSaveBeforeExportCopyAdmission() {
  for (final changeRoute in [false, true]) {
    testWidgets(
      changeRoute
          ? 'Image Capacity route change revokes queued save before export copy admission'
          : 'Image Capacity reset revokes queued save before export copy admission',
      (tester) async {
        final controller = _controller();
        var pickerCalls = 0;
        var exportCopiesCreated = 0;
        await _pumpReadyPage(
          tester,
          controller: controller,
          savePicker:
              ({
                required dialogTitle,
                required fileName,
                required extension,
                required bytes,
              }) async {
                pickerCalls += 1;
                return r'L:\safe\must-not-save.png';
              },
          admissionHooks: ImageUpscaleAdmissionHooksForTesting(
            onSaveExportCopyCreated: (_) => exportCopiesCreated += 1,
          ),
        );

        final blockerRelease = Completer<void>();
        final blocker = controller.schedule<void>(
          spec: const ToolboxSecurityWorkSpec(
            operationId: 'image-save-admission-blocker',
            estimatedAdditionalPeakBytes: 1,
            memoryHardBytes: 0,
            cpuSlots: 1,
          ),
          body: () => blockerRelease.future,
        );
        expect(controller.runningCount, 1);

        final reset = _invokeButton(
          tester,
          'crypto_image_capacity_clear_button',
        );
        _invokeSave(tester)();
        await tester.pump();
        expect(controller.queuedCount, 1);
        expect(exportCopiesCreated, 0);
        if (changeRoute) {
          final navigator = tester.state<NavigatorState>(
            find.byType(Navigator),
          );
          unawaited(
            navigator.push<void>(
              MaterialPageRoute(builder: (_) => const SizedBox()),
            ),
          );
          await tester.pumpAndSettle();
          navigator.pop();
        } else {
          reset();
        }
        await tester.pump();
        blockerRelease.complete();
        await blocker;
        await _pumpUntil(
          tester,
          () => controller.runningCount == 0 && controller.queuedCount == 0,
        );

        expect(pickerCalls, 0);
        expect(exportCopiesCreated, 0);
        expect(find.textContaining('SAVED:'), findsNothing);
      },
    );
  }
}

final class _ReadyPageFixture {
  const _ReadyPageFixture({required this.resultBytes});

  final Uint8List resultBytes;
}

Future<_ReadyPageFixture> _pumpReadyPage(
  WidgetTester tester, {
  ToolboxSecurityWorkAdmissionController? controller,
  required CryptoSavePickerForTesting savePicker,
  CryptoLocalSaveForTesting? localSave,
  bool platformWritesSaveBytes = false,
  Duration savePickerTimeout = const Duration(seconds: 60),
  ImageUpscaleAdmissionHooksForTesting? admissionHooks,
}) async {
  final sourceBytes = _samplePng(width: 2, height: 2);
  final resultBytes = _samplePng(width: 4, height: 4);
  final preview = await tester.runAsync(() => _decodeUiImage(resultBytes));
  final effectiveController = controller ?? _controller();
  await tester.pumpWidget(
    MaterialApp(
      navigatorObservers: [NonSensitiveNavigationObserver()],
      home: buildImageCapacityToolPageForTesting(
        initialSource: ImageUpscaleOwnedSourceForTesting(
          bytes: sourceBytes,
          width: 2,
          height: 2,
        ),
        admissionController: effectiveController,
        worker: (request) async => ToolboxImageUpscaleResult(
          bytes: resultBytes,
          sourceWidth: 2,
          sourceHeight: 2,
          width: 4,
          height: 4,
          sourceBytesLength: request.sourceBytes.length,
          outputBytesLength: resultBytes.length,
        ),
        savePicker: savePicker,
        localSave: localSave,
        platformWritesSaveBytes: platformWritesSaveBytes,
        savePickerTimeout: savePickerTimeout,
        previewDecoder: (_) async => preview!,
        admissionHooks: admissionHooks,
      ),
    ),
  );
  await tester.pumpAndSettle();
  final runButton = find.byKey(
    const ValueKey<String>('crypto_image_capacity_run_button'),
  );
  await tester.ensureVisible(runButton);
  await tester.pumpAndSettle();
  await tester.tap(runButton);
  await tester.pumpAndSettle();
  expect(_saveButton(tester).onPressed, isNotNull);
  return _ReadyPageFixture(resultBytes: resultBytes);
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

ButtonStyleButton _saveButton(WidgetTester tester) {
  return tester.widget<ButtonStyleButton>(
    find.byKey(const ValueKey<String>('crypto_image_capacity_save_button')),
  );
}

VoidCallback _invokeSave(WidgetTester tester) {
  final callback = _saveButton(tester).onPressed;
  expect(callback, isNotNull);
  return callback!;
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

CryptoSavePickerForTesting _pickerReturning(String? path) {
  return ({
    required dialogTitle,
    required fileName,
    required extension,
    required bytes,
  }) async => path;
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
  for (var frame = 0; frame < 240 && !condition(); frame += 1) {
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

Uint8List _samplePng({required int width, required int height}) {
  final image = img.Image(width: width, height: height, numChannels: 4);
  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgba(
        x,
        y,
        (x * 31 + 17) & 0xff,
        (y * 47 + 29) & 0xff,
        ((x + y) * 23 + 41) & 0xff,
        0xff,
      );
    }
  }
  return Uint8List.fromList(img.encodePng(image));
}

Future<ui.Image> _decodeUiImage(Uint8List bytes) async {
  final codec = await ui.instantiateImageCodec(bytes);
  try {
    final frame = await codec.getNextFrame();
    return frame.image;
  } finally {
    codec.dispose();
  }
}

void _installTexts() {
  AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
    'en': <String, String>{
      'cipher_vault.ui.saved.7b5e2b53bc': 'SAVED:{_savedPath}',
      'cipher_vault.ui.save_failed.733e2f2246': 'SAVE_FAILED:{error}',
      'toolbox.crypto.common.export_indeterminate': 'EXPORT_INDETERMINATE',
      'toolbox.crypto.error.operation_failed_redacted': 'REDACTED',
    },
  });
}
