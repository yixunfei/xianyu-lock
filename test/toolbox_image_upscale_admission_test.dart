@Tags(<String>['slow'])
library;

import 'dart:async';

import 'package:cipher_vault_toolbox/src/ui/features/image_capacity/image_capacity_page_base.dart';

import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_image_upscale_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

const int _mib = 1024 * 1024;
const String _providerSecret =
    r'provider failure at C:\private\account\secret-image.png?token=abcd';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'cipher_vault.ui.failed_to_pick_image.6e0bad236d':
            'Pick failed: {error}',
        'cipher_vault.ui.save_failed.733e2f2246': 'Save failed: {error}',
        'cipher_vault.ui.upscale_failed.78f8fb476d': 'Upscale failed: {error}',
        'toolbox.crypto.error.operation_failed_redacted':
            'The operation failed; platform details were hidden.',
        'toolbox.crypto.otp.auth_error_resource':
            'A parameter or resource exceeds the safety limit.',
        'toolbox.crypto.content_media.error_image_invalid':
            'The image or settings are invalid.',
      },
    });
  });

  tearDown(AppI18nCatalog.resetForTesting);

  _dimensionTests();
  _registerReservesTheExactPreflightPeakOnOneNonKDFCPULane();

  _registerPermanentBudgetRejectionConstructsNoAdmittedRequest();

  _registerSharesTheMobileCPULaneWithFileCryptoWork();

  _registerPickerPreviewWaitsForSharedCPUAndCancellationDecodesZeroPixels();

  _registerCurrentPickerResultWaitsForLifecycleResumeBeforeSafeAdoption();

  _registerQueuedLifecycleCancellationBuildsNoRequestOrWorker();

  _registerViewFocusLossCancelsQueuedImageUpscaleBeforeRequestConstruction();

  _registerQueuedSourceReplacementCancelsAndWipesTheOldSource();

  _registerRunningCancellationRetainsThePermitThroughByteAndPreviewDisposal();

  _registerLateWorkerOutputIsWipedWithoutStalePreviewAdoption();

  _registerSourceReplacementWipesSuccessfulSourceAndResultBytes();

  _registerLifecycleBoundaryWipesOwnedSourceResultBytesAndPreviews();

  _registerResetWipesSuccessfulSourceAndResultBytes();

  _registerDisposeWipesSuccessfulSourceAndResultBytes();

  _registerPickerProviderExceptionsAreRedactedFromRenderedText();

  _registerSaveProviderExceptionsAreRedactedFromRenderedText();

  _registerWorkerExceptionsAreRedactedFromRenderedText();

  _register375dpKeepsImageUpscaleActionsUsableWithoutOverflow();

  _registerAllSelectedAlgorithmFormatAndQualityValuesReachWorker();
}

void _registerReservesTheExactPreflightPeakOnOneNonKDFCPULane() {
  test('reserves the exact preflight peak on one non-KDF CPU lane', () {
    final request = ToolboxImageUpscaleRequest(
      sourceBytes: _samplePng(width: 2, height: 2),
      scale: 2,
      expectedSourceWidth: 2,
      expectedSourceHeight: 2,
    );
    final preflight = ToolboxImageUpscaleService.preflight(request);
    final spec = buildImageUpscaleWorkSpecForTesting(
      operationId: 'image-upscale-exact',
      preflight: preflight,
    );

    expect(spec.estimatedAdditionalPeakBytes, preflight.estimatedPeakBytes);
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
    expect(spec.exclusive, isFalse);
  });
}

void _registerPermanentBudgetRejectionConstructsNoAdmittedRequest() {
  testWidgets('permanent budget rejection constructs no admitted request', (
    tester,
  ) async {
    final controller = _controller(transientBudgetMib: 8);
    var requests = 0;
    var workers = 0;
    final source = _samplePng(width: 2, height: 2);

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(source),
        admissionController: controller,
        admissionHooks: ImageUpscaleAdmissionHooksForTesting(
          onRequestConstructed: () => requests += 1,
        ),
        worker: (request) async {
          workers += 1;
          return _resultFor(request, _samplePng(width: 4, height: 4));
        },
      ),
    );

    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');

    expect(requests, 0);
    expect(workers, 0);
    _expectControllerIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerSharesTheMobileCPULaneWithFileCryptoWork() {
  testWidgets('shares the mobile CPU lane with File Crypto work', (
    tester,
  ) async {
    final controller = _controller();
    final blockerRelease = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _cpuSpec('file-crypto-running'),
      body: () => blockerRelease.future,
    );
    var requests = 0;
    var workers = 0;
    final source = _samplePng(width: 2, height: 2);
    final outputBytes = _samplePng(width: 4, height: 4);
    final outputPreview = await tester.runAsync(
      () => _decodeUiImage(outputBytes),
    );

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(source),
        admissionController: controller,
        admissionHooks: ImageUpscaleAdmissionHooksForTesting(
          onRequestConstructed: () => requests += 1,
        ),
        worker: (request) async {
          workers += 1;
          return _resultFor(request, outputBytes);
        },
        previewDecoder: (_) async => outputPreview!,
      ),
    );
    await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');

    expect(controller.queuedCount, 1);
    expect(requests, 0);
    expect(workers, 0);

    blockerRelease.complete();
    await blocker;
    await tester.pumpAndSettle();

    expect(requests, 1);
    expect(workers, 1);
    _expectControllerIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerPickerPreviewWaitsForSharedCPUAndCancellationDecodesZeroPixels() {
  testWidgets(
    'picker preview waits for shared CPU and cancellation decodes zero pixels',
    (tester) async {
      final controller = _controller();
      final blockerRelease = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _cpuSpec('file-crypto-picker-blocker'),
        body: () => blockerRelease.future,
      );
      final source = _samplePng(width: 2, height: 2);
      var previewDecodes = 0;

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          admissionController: controller,
          platformPicker: () async => <PlatformFile>[
            PlatformFile(
              name: 'queued-source.png',
              size: source.length,
              bytes: source,
            ),
          ],
          previewDecoder: (_) async {
            previewDecodes += 1;
            return _decodeUiImage(source);
          },
        ),
      );
      await _tapWithoutSettling(tester, 'crypto_image_capacity_pick_button');

      expect(controller.queuedCount, 1);
      expect(previewDecodes, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      expect(controller.queuedCount, 0);
      expect(previewDecodes, 0);
      expect(source, everyElement(0));

      blockerRelease.complete();
      await blocker;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      _expectControllerIdle(controller);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerCurrentPickerResultWaitsForLifecycleResumeBeforeSafeAdoption() {
  testWidgets(
    'current picker result waits for lifecycle resume before safe adoption',
    (tester) async {
      final controller = _controller();
      final source = _samplePng(width: 2, height: 2);
      final sourcePreview = await tester.runAsync(() => _decodeUiImage(source));
      final pickerResult = Completer<List<PlatformFile>?>();
      var previewDecodes = 0;

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          admissionController: controller,
          platformPicker: () => pickerResult.future,
          previewDecoder: (_) async {
            previewDecodes += 1;
            return sourcePreview!;
          },
        ),
      );
      await _tapWithoutSettling(tester, 'crypto_image_capacity_pick_button');
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      pickerResult.complete(<PlatformFile>[
        PlatformFile(
          name: 'resumed-source.png',
          size: source.length,
          bytes: source,
        ),
      ]);
      await tester.pump();

      expect(previewDecodes, 0);
      expect(controller.queuedCount, 0);
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(
                const ValueKey<String>('crypto_image_capacity_run_button'),
              ),
            )
            .onPressed,
        isNull,
      );

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();

      expect(previewDecodes, 1);
      expect(source, everyElement(0));
      expect(
        tester
            .widget<FilledButton>(
              find.byKey(
                const ValueKey<String>('crypto_image_capacity_run_button'),
              ),
            )
            .onPressed,
        isNotNull,
      );
      _expectControllerIdle(controller);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerQueuedLifecycleCancellationBuildsNoRequestOrWorker() {
  testWidgets('queued lifecycle cancellation builds no request or worker', (
    tester,
  ) async {
    final controller = _controller();
    final blockerRelease = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _cpuSpec('file-crypto-lifecycle-blocker'),
      body: () => blockerRelease.future,
    );
    var requests = 0;
    var workers = 0;
    final source = _samplePng(width: 2, height: 2);

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(source),
        admissionController: controller,
        admissionHooks: ImageUpscaleAdmissionHooksForTesting(
          onRequestConstructed: () => requests += 1,
        ),
        worker: (request) async {
          workers += 1;
          return _resultFor(request, _samplePng(width: 4, height: 4));
        },
      ),
    );
    await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');
    expect(controller.queuedCount, 1);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();

    expect(controller.queuedCount, 0);
    expect(requests, 0);
    expect(workers, 0);
    expect(source, everyElement(0));

    blockerRelease.complete();
    await blocker;
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pumpAndSettle();
    _expectControllerIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void
_registerViewFocusLossCancelsQueuedImageUpscaleBeforeRequestConstruction() {
  testWidgets(
    'view-focus loss cancels queued Image Upscale before request construction',
    (tester) async {
      final controller = _controller();
      final blockerRelease = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _cpuSpec('file-crypto-view-focus-blocker'),
        body: () => blockerRelease.future,
      );
      final source = _samplePng(width: 2, height: 2);
      var requests = 0;
      var workers = 0;

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          initialSource: _ownedSource(source),
          admissionController: controller,
          admissionHooks: ImageUpscaleAdmissionHooksForTesting(
            onRequestConstructed: () => requests += 1,
          ),
          worker: (request) async {
            workers += 1;
            return _resultFor(request, _samplePng(width: 4, height: 4));
          },
        ),
      );
      await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');
      expect(controller.queuedCount, 1);

      tester.binding.handleViewFocusChanged(
        ui.ViewFocusEvent(
          viewId: tester.view.viewId,
          state: ui.ViewFocusState.unfocused,
          direction: ui.ViewFocusDirection.undefined,
        ),
      );
      await tester.pump();

      expect(controller.queuedCount, 0);
      expect(requests, 0);
      expect(workers, 0);
      expect(source, everyElement(0));

      blockerRelease.complete();
      await blocker;
      await _refocus(tester);
      _expectControllerIdle(controller);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerQueuedSourceReplacementCancelsAndWipesTheOldSource() {
  testWidgets('queued source replacement cancels and wipes the old source', (
    tester,
  ) async {
    final controller = _controller();
    final blockerRelease = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _cpuSpec('file-crypto-source-blocker'),
      body: () => blockerRelease.future,
    );
    final oldSource = _samplePng(width: 2, height: 2);
    final newSource = _samplePng(width: 3, height: 3);
    var requests = 0;
    var workers = 0;

    Widget page(ImageUpscaleOwnedSourceForTesting source) {
      return buildImageCapacityToolPageForTesting(
        initialSource: source,
        admissionController: controller,
        admissionHooks: ImageUpscaleAdmissionHooksForTesting(
          onRequestConstructed: () => requests += 1,
        ),
        worker: (request) async {
          workers += 1;
          return _resultFor(request, _samplePng(width: 4, height: 4));
        },
      );
    }

    await _pumpPage(tester, page(_ownedSource(oldSource)));
    await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');
    expect(controller.queuedCount, 1);

    await tester.pumpWidget(MaterialApp(home: page(_ownedSource(newSource))));
    await tester.pumpAndSettle();

    expect(oldSource, everyElement(0));
    expect(controller.queuedCount, 0);
    expect(requests, 0);
    expect(workers, 0);

    blockerRelease.complete();
    await blocker;
    await tester.pump();
    _expectControllerIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void
_registerRunningCancellationRetainsThePermitThroughByteAndPreviewDisposal() {
  testWidgets(
    'running cancellation retains the permit through byte and preview disposal',
    (tester) async {
      final controller = _controller();
      final resultBytes = _samplePng(width: 4, height: 4);
      final decodeStarted = Completer<void>();
      final previewResult = Completer<ui.Image>();
      var bytesWiped = false;
      var previewDisposed = false;
      var productDisposed = false;

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          initialSource: _ownedSource(_samplePng(width: 2, height: 2)),
          admissionController: controller,
          admissionHooks: ImageUpscaleAdmissionHooksForTesting(
            onCancelledResultBytesWiped: () => bytesWiped = true,
            onCancelledPreviewDisposed: () => previewDisposed = true,
            onCancelledProductDisposed: () => productDisposed = true,
          ),
          worker: (request) async => _resultFor(request, resultBytes),
          previewDecoder: (_) {
            decodeStarted.complete();
            return previewResult.future;
          },
        ),
      );
      await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');
      await decodeStarted.future;
      expect(controller.cpuSlotsInUse, 1);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      final probeStarted = Completer<void>();
      final probeRelease = Completer<void>();
      var probeObservedDisposal = false;
      final probe = controller.schedule<void>(
        spec: _cpuSpec('after-image-upscale-cancel'),
        body: () {
          probeObservedDisposal =
              resultBytes.every((byte) => byte == 0) &&
              bytesWiped &&
              previewDisposed &&
              productDisposed;
          probeStarted.complete();
          return probeRelease.future;
        },
      );
      expect(controller.queuedCount, 1);

      final latePreview = await tester.runAsync(
        () => _decodeUiImage(resultBytes),
      );
      previewResult.complete(latePreview!);
      await tester.pump();
      await probeStarted.future;

      expect(probeObservedDisposal, isTrue);
      expect(resultBytes, everyElement(0));
      final saveButton = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey<String>('crypto_image_capacity_save_button')),
      );
      expect(saveButton.onPressed, isNull);

      probeRelease.complete();
      await probe;
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pumpAndSettle();
      _expectControllerIdle(controller);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerLateWorkerOutputIsWipedWithoutStalePreviewAdoption() {
  testWidgets('late worker output is wiped without stale preview adoption', (
    tester,
  ) async {
    final controller = _controller();
    final workerStarted = Completer<void>();
    final workerResult = Completer<ToolboxImageUpscaleResult>();
    final resultBytes = _samplePng(width: 4, height: 4);
    var decoderCalls = 0;

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(_samplePng(width: 2, height: 2)),
        admissionController: controller,
        worker: (request) {
          workerStarted.complete();
          return workerResult.future;
        },
        previewDecoder: (bytes) async {
          decoderCalls += 1;
          return _decodeUiImage(bytes);
        },
      ),
    );
    await _tapWithoutSettling(tester, 'crypto_image_capacity_run_button');
    await workerStarted.future;

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    workerResult.complete(
      ToolboxImageUpscaleResult(
        bytes: resultBytes,
        sourceWidth: 2,
        sourceHeight: 2,
        width: 4,
        height: 4,
        sourceBytesLength: 1,
        outputBytesLength: resultBytes.length,
      ),
    );
    await tester.pumpAndSettle();

    expect(resultBytes, everyElement(0));
    expect(decoderCalls, 0);
    final saveButton = tester.widget<OutlinedButton>(
      find.byKey(const ValueKey<String>('crypto_image_capacity_save_button')),
    );
    expect(saveButton.onPressed, isNull);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    _expectControllerIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerSourceReplacementWipesSuccessfulSourceAndResultBytes() {
  testWidgets('source replacement wipes successful source and result bytes', (
    tester,
  ) async {
    final oldSource = _samplePng(width: 2, height: 2);
    final resultBytes = _samplePng(width: 4, height: 4);
    final nextSource = _samplePng(width: 3, height: 3);
    final controller = _controller();
    final resultPreview = await tester.runAsync(
      () => _decodeUiImage(resultBytes),
    );

    Widget page(Uint8List source) => buildImageCapacityToolPageForTesting(
      initialSource: _ownedSource(source),
      admissionController: controller,
      worker: (request) async => _resultFor(request, resultBytes),
      previewDecoder: (_) async => resultPreview!,
    );

    await _pumpPage(tester, page(oldSource));
    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
    expect(resultBytes.any((byte) => byte != 0), isTrue);

    await tester.pumpWidget(MaterialApp(home: page(nextSource)));
    await tester.pumpAndSettle();

    expect(oldSource, everyElement(0));
    expect(resultBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerLifecycleBoundaryWipesOwnedSourceResultBytesAndPreviews() {
  testWidgets(
    'lifecycle boundary wipes owned source, result bytes and previews',
    (tester) async {
      final source = _samplePng(width: 2, height: 2);
      final resultBytes = _samplePng(width: 4, height: 4);
      final sourcePreview = await tester.runAsync(() => _decodeUiImage(source));
      final resultPreview = await tester.runAsync(
        () => _decodeUiImage(resultBytes),
      );
      var previewCalls = 0;
      var sourcePreviewDisposals = 0;
      var resultPreviewDisposals = 0;

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          admissionController: _controller(),
          platformPicker: () async => <PlatformFile>[
            PlatformFile(
              name: 'owned-source.png',
              size: source.length,
              bytes: source,
            ),
          ],
          worker: (request) async => _resultFor(request, resultBytes),
          previewDecoder: (_) async {
            previewCalls += 1;
            return previewCalls == 1 ? sourcePreview! : resultPreview!;
          },
          admissionHooks: ImageUpscaleAdmissionHooksForTesting(
            onOwnedSourcePreviewDisposed: () => sourcePreviewDisposals += 1,
            onOwnedResultPreviewDisposed: () => resultPreviewDisposals += 1,
          ),
        ),
      );
      await _tapAndSettle(tester, 'crypto_image_capacity_pick_button');
      await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
      expect(previewCalls, 2);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      expect(source, everyElement(0));
      expect(resultBytes, everyElement(0));
      expect(sourcePreviewDisposals, 1);
      expect(resultPreviewDisposals, 1);
      expect(
        find.byKey(const ValueKey<String>('crypto_image_capacity_save_button')),
        findsOneWidget,
      );
      final saveButton = tester.widget<OutlinedButton>(
        find.byKey(const ValueKey<String>('crypto_image_capacity_save_button')),
      );
      expect(saveButton.onPressed, isNull);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerResetWipesSuccessfulSourceAndResultBytes() {
  testWidgets('reset wipes successful source and result bytes', (tester) async {
    final source = _samplePng(width: 2, height: 2);
    final resultBytes = _samplePng(width: 4, height: 4);
    final resultPreview = await tester.runAsync(
      () => _decodeUiImage(resultBytes),
    );

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(source),
        admissionController: _controller(),
        worker: (request) async => _resultFor(request, resultBytes),
        previewDecoder: (_) async => resultPreview!,
      ),
    );
    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
    await _tapAndSettle(tester, 'crypto_image_capacity_clear_button');

    expect(source, everyElement(0));
    expect(resultBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerDisposeWipesSuccessfulSourceAndResultBytes() {
  testWidgets('dispose wipes successful source and result bytes', (
    tester,
  ) async {
    final source = _samplePng(width: 2, height: 2);
    final resultBytes = _samplePng(width: 4, height: 4);
    final resultPreview = await tester.runAsync(
      () => _decodeUiImage(resultBytes),
    );

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(source),
        admissionController: _controller(),
        worker: (request) async => _resultFor(request, resultBytes),
        previewDecoder: (_) async => resultPreview!,
      ),
    );
    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump();

    expect(source, everyElement(0));
    expect(resultBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerPickerProviderExceptionsAreRedactedFromRenderedText() {
  testWidgets('picker provider exceptions are redacted from rendered text', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        platformPicker: () async => throw StateError(_providerSecret),
      ),
    );

    await _tapAndSettle(tester, 'crypto_image_capacity_pick_button');
    final rendered = _renderedText(tester);

    expect(rendered, contains('platform details were hidden'));
    expect(rendered, isNot(contains(_providerSecret)));
    expect(rendered, isNot(contains(r'C:\private')));
    expect(tester.takeException(), isNull);
  });
}

void _registerSaveProviderExceptionsAreRedactedFromRenderedText() {
  testWidgets('save provider exceptions are redacted from rendered text', (
    tester,
  ) async {
    final resultBytes = _samplePng(width: 4, height: 4);
    final resultPreview = await tester.runAsync(
      () => _decodeUiImage(resultBytes),
    );
    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(_samplePng(width: 2, height: 2)),
        admissionController: _controller(),
        worker: (request) async => _resultFor(request, resultBytes),
        previewDecoder: (_) async => resultPreview!,
        savePicker: ({
          required dialogTitle,
          required fileName,
          required extension,
          required bytes,
        }) async => throw StateError(_providerSecret),
      ),
    );
    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
    await _tapAndSettle(tester, 'crypto_image_capacity_save_button');
    final rendered = _renderedText(tester);

    expect(rendered, contains('platform details were hidden'));
    expect(rendered, isNot(contains(_providerSecret)));
    expect(rendered, isNot(contains(r'C:\private')));
    expect(tester.takeException(), isNull);
  });
}

void _registerWorkerExceptionsAreRedactedFromRenderedText() {
  testWidgets('worker exceptions are redacted from rendered text', (
    tester,
  ) async {
    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(_samplePng(width: 2, height: 2)),
        admissionController: _controller(),
        worker: (_) async => throw StateError(_providerSecret),
      ),
    );

    await _tapAndSettle(tester, 'crypto_image_capacity_run_button');
    final rendered = _renderedText(tester);

    expect(rendered, contains('platform details were hidden'));
    expect(rendered, isNot(contains(_providerSecret)));
    expect(rendered, isNot(contains(r'C:\private')));
    expect(tester.takeException(), isNull);
  });
}

void _register375dpKeepsImageUpscaleActionsUsableWithoutOverflow() {
  testWidgets('375dp keeps Image Upscale actions usable without overflow', (
    tester,
  ) async {
    await tester.binding.setSurfaceSize(const Size(375, 812));
    addTearDown(() => tester.binding.setSurfaceSize(null));

    await _pumpPage(
      tester,
      buildImageCapacityToolPageForTesting(
        initialSource: _ownedSource(_samplePng(width: 2, height: 2)),
        admissionController: _controller(),
        worker: (request) async =>
            _resultFor(request, _samplePng(width: 4, height: 4)),
      ),
    );

    for (final key in const <String>[
      'crypto_image_capacity_pick_button',
      'crypto_image_capacity_clear_button',
      'crypto_image_capacity_run_button',
      'crypto_image_capacity_save_button',
    ]) {
      final action = find.byKey(ValueKey<String>(key));
      expect(action, findsOneWidget);
      await tester.ensureVisible(action);
      await tester.pump();
      expect(tester.getSize(action).height, greaterThanOrEqualTo(48));
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerAllSelectedAlgorithmFormatAndQualityValuesReachWorker() {
  testWidgets(
    'all selected algorithm, format and quality values reach worker',
    (tester) async {
      ToolboxImageUpscaleRequest? captured;
      final source = _samplePng(width: 2, height: 2);
      final outputBytes = _samplePng(width: 7, height: 9);
      final outputPreview = await tester.runAsync(
        () => _decodeUiImage(outputBytes),
      );

      await _pumpPage(
        tester,
        buildImageCapacityToolPageForTesting(
          initialSource: _ownedSource(source),
          initialSettings: const ImageUpscaleSettingsForTesting(
            mode: ToolboxImageUpscaleMode.canvas,
            algorithm: ToolboxImageUpscaleAlgorithm.average,
            format: ToolboxImageUpscaleFormat.jpg,
            canvasMode: ToolboxImageUpscaleCanvasMode.solid,
            scale: 3.25,
            targetWidth: 7,
            targetHeight: 9,
            jpegQuality: 73,
            canvasRgb: 0x123456,
          ),
          admissionController: _controller(),
          worker: (request) async {
            captured = request;
            return _resultFor(request, outputBytes, width: 7, height: 9);
          },
          previewDecoder: (_) async => outputPreview!,
        ),
      );
      await _tapAndSettle(tester, 'crypto_image_capacity_run_button');

      final request = captured;
      expect(request, isNotNull);
      expect(identical(request!.sourceBytes, source), isTrue);
      expect(request.mode, ToolboxImageUpscaleMode.canvas);
      expect(request.algorithm, ToolboxImageUpscaleAlgorithm.average);
      expect(request.format, ToolboxImageUpscaleFormat.jpg);
      expect(request.canvasMode, ToolboxImageUpscaleCanvasMode.solid);
      expect(request.scale, 3.25);
      expect(request.targetWidth, 7);
      expect(request.targetHeight, 9);
      expect(request.jpegQuality, 73);
      expect(request.canvasRgb, 0x123456);
      expect(request.expectedSourceWidth, 2);
      expect(request.expectedSourceHeight, 2);
      expect(tester.takeException(), isNull);
    },
  );
}

ToolboxSecurityWorkAdmissionController _controller({
  int transientBudgetMib = 384,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetMib * _mib,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

ToolboxSecurityWorkSpec _cpuSpec(String operationId) {
  return ToolboxSecurityWorkSpec(
    operationId: operationId,
    estimatedAdditionalPeakBytes: 1,
    memoryHardBytes: 0,
    cpuSlots: 1,
  );
}

ImageUpscaleOwnedSourceForTesting _ownedSource(Uint8List bytes) {
  final decoded = img.decodeImage(bytes)!;
  return ImageUpscaleOwnedSourceForTesting(
    bytes: bytes,
    width: decoded.width,
    height: decoded.height,
  );
}

ToolboxImageUpscaleResult _resultFor(
  ToolboxImageUpscaleRequest request,
  Uint8List bytes, {
  int width = 4,
  int height = 4,
}) {
  return ToolboxImageUpscaleResult(
    bytes: bytes,
    sourceWidth: request.expectedSourceWidth ?? 2,
    sourceHeight: request.expectedSourceHeight ?? 2,
    width: width,
    height: height,
    sourceBytesLength: request.sourceBytes.length,
    outputBytesLength: bytes.length,
  );
}

Uint8List _samplePng({required int width, required int height}) {
  final image = img.Image(width: width, height: height, numChannels: 4);
  for (var y = 0; y < height; y += 1) {
    for (var x = 0; x < width; x += 1) {
      image.setPixelRgba(
        x,
        y,
        (x * 31 + 17) & 0xFF,
        (y * 47 + 29) & 0xFF,
        ((x + y) * 23 + 41) & 0xFF,
        0xFF,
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

Future<void> _pumpPage(WidgetTester tester, Widget page) async {
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
}

Future<void> _tapWithoutSettling(WidgetTester tester, String key) async {
  final finder = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pump();
}

Future<void> _tapAndSettle(WidgetTester tester, String key) async {
  final finder = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(finder);
  await tester.pumpAndSettle();
  await tester.tap(finder);
  await tester.pumpAndSettle();
}

Future<void> _refocus(WidgetTester tester) async {
  tester.binding.handleViewFocusChanged(
    ui.ViewFocusEvent(
      viewId: tester.view.viewId,
      state: ui.ViewFocusState.focused,
      direction: ui.ViewFocusDirection.undefined,
    ),
  );
  await tester.pump();
}

String _renderedText(WidgetTester tester) {
  return tester
      .widgetList<Text>(find.byType(Text))
      .map((widget) => widget.data ?? widget.textSpan?.toPlainText() ?? '')
      .join('\n');
}

void _expectControllerIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}

void _dimensionTests() {
  for (final (width, height) in [
    (5000, 100),
    (100, 5000),
    (4096, 100),
    (1800, 1600),
  ]) {
    testWidgets(
      'size defaults stay within output budget for $width x $height',
      (tester) async {
        final page = buildImageCapacityToolPageForTesting(
          initialSource: ImageUpscaleOwnedSourceForTesting(
            width: width,
            height: height,
            bytes: Uint8List.fromList([1]),
          ),
        );
        await _pumpPage(tester, page);
        final state = tester.state<ImageCapacityPageStateBase>(
          find.byWidget(page),
        );
        final settings = state.imageCapacityCaptureSettings();
        expect(
          settings.targetWidth * settings.targetHeight,
          lessThanOrEqualTo(ToolboxImageUpscaleService.maxOutputPixels),
        );
        if (width >= 4096) expect(settings.targetWidth, 8192);
        if (height >= 4096) expect(settings.targetHeight, 8192);
      },
    );
  }
  testWidgets('small custom scale changes affect the estimate and request', (
    tester,
  ) async {
    final page = buildImageCapacityToolPageForTesting(
      initialSource: ImageUpscaleOwnedSourceForTesting(
        width: 1000,
        height: 100,
        bytes: Uint8List.fromList([1]),
      ),
    );
    await _pumpPage(tester, page);
    final field = find.byKey(
      const ValueKey('crypto_image_capacity_custom_scale_field'),
    );
    await tester.ensureVisible(field);
    await tester.enterText(field, '2.0009');
    await tester.pump();
    final state = tester.state<ImageCapacityPageStateBase>(find.byWidget(page));
    expect(state.imageCapacityCaptureSettings().scale, 2.0009);
    expect(state.imageCapacityExpectedSize().width, 2001);
  });
}
