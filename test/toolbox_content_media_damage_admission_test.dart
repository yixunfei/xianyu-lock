@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_content_media_codec_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/content_media/content_media_page_base.dart';
import 'package:file_picker/file_picker.dart';
// ignore: implementation_imports
import 'package:file_picker/src/platform/file_picker_platform_interface.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

import 'support/native_credential_test_support.dart';

const int _mib = 1024 * 1024;
const String _sha256 =
    '0000000000000000000000000000000000000000000000000000000000000000';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{},
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  _registerPNGDamageReservesTheCompleteCodecCapAndOneCPUSlot();
  testWidgets(
    'cancelling damage export leaves the selected original and clears temporary bytes',
    (tester) async {
      late final FilePickerPlatform previous;
      try {
        previous = FilePickerPlatform.instance;
      } catch (_) {
        previous = _CancelSave();
      }
      final picker = _CancelSave();
      FilePickerPlatform.instance = picker;
      addTearDown(() => FilePickerPlatform.instance = previous);
      final controller = _controller();
      late Uint8List copy;
      await _pumpEncodedPng(
        tester,
        controller: controller,
        damageWorker: (input) async {
          copy = Uint8List.fromList(input);
          return copy;
        },
      );
      final page = tester
          .state<ContentMediaPageStateBase<ContentMediaPageConfig>>(
            find.byWidgetPredicate((w) => w is ContentMediaPageConfig),
          );
      final original = page.contentMediaOutputBytes;
      final encoded = page.contentMediaEncodeResult;
      final name = page.contentMediaOutputName;
      final before = Uint8List.fromList(original!);
      await _tapAndSettle(tester, 'content_media_damage_button');
      expect(picker.name, isNotNull);
      expect(picker.name, isNot(name));
      expect(page.contentMediaOutputBytes, same(original));
      expect(page.contentMediaEncodeResult, same(encoded));
      expect(page.contentMediaOutputName, name);
      expect(original, before);
      expect(copy, everyElement(0));
      expect(page.contentMediaBusy, isFalse);
      await tester.pumpWidget(const SizedBox());
    },
  );

  _registerQueuedLifecycleCancellationInvokesZeroDamageWorker();

  _registerRunningCancellationWipesDamageInputAndResultBeforeCPURelease();

  _registerPermanentDamageResourceRejectionInvokesZeroWorker();
}

void _registerPNGDamageReservesTheCompleteCodecCapAndOneCPUSlot() {
  test('PNG damage reserves the complete codec cap and one CPU slot', () {
    final spec = buildContentMediaDamageWorkSpecForTesting(
      operationId: 'content-damage-boundary',
    );
    expect(
      spec.estimatedAdditionalPeakBytes,
      ToolboxContentMediaCodecService.maxPngMediaWorkingSetBytes,
    );
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
  });
}

void _registerQueuedLifecycleCancellationInvokesZeroDamageWorker() {
  testWidgets('queued lifecycle cancellation invokes zero damage worker', (
    tester,
  ) async {
    final controller = _controller();
    var damageWorkers = 0;
    await _pumpEncodedPng(
      tester,
      controller: controller,
      damageWorker: (_) async {
        damageWorkers += 1;
        return Uint8List.fromList(<int>[1]);
      },
    );

    final blockerRelease = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _cpuSpec('file-crypto-running'),
      body: () => blockerRelease.future,
    );
    await _tapWithoutSettling(tester, 'content_media_damage_button');
    expect(controller.queuedCount, 1);
    expect(damageWorkers, 0);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
    await tester.pump();
    expect(controller.queuedCount, 0);
    expect(damageWorkers, 0);

    blockerRelease.complete();
    await blocker;
    await tester.pump();
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
    expect(controller.runningCount, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerRunningCancellationWipesDamageInputAndResultBeforeCPURelease() {
  testWidgets(
    'running cancellation wipes damage input and result before CPU release',
    (tester) async {
      final controller = _controller();
      final workerStarted = Completer<void>();
      final workerResult = Completer<Uint8List>();
      Uint8List? workerInput;
      Uint8List? lateResult;
      await _pumpEncodedPng(
        tester,
        controller: controller,
        damageWorker: (imageBytes) {
          workerInput = imageBytes;
          workerStarted.complete();
          return workerResult.future;
        },
      );

      await _tapWithoutSettling(tester, 'content_media_damage_button');
      await workerStarted.future;
      expect(controller.cpuSlotsInUse, 1);
      expect(workerInput, isNotNull);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      final probeStarted = Completer<void>();
      final probeRelease = Completer<void>();
      var probeObservedWipe = false;
      final probe = controller.schedule<void>(
        spec: _cpuSpec('after-content-damage-cancel'),
        body: () {
          probeObservedWipe =
              workerInput!.every((byte) => byte == 0) &&
              lateResult!.every((byte) => byte == 0);
          probeStarted.complete();
          return probeRelease.future;
        },
      );
      expect(controller.queuedCount, 1);

      lateResult = Uint8List.fromList(<int>[9, 8, 7, 6]);
      workerResult.complete(lateResult);
      await tester.pump();
      await probeStarted.future;
      expect(probeObservedWipe, isTrue);
      expect(workerInput, everyElement(0));
      expect(lateResult, everyElement(0));

      probeRelease.complete();
      await probe;
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(controller.runningCount, 0);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerPermanentDamageResourceRejectionInvokesZeroWorker() {
  testWidgets('permanent damage resource rejection invokes zero worker', (
    tester,
  ) async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 255 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var damageWorkers = 0;
    await _pumpEncodedPng(
      tester,
      controller: controller,
      damageWorker: (_) async {
        damageWorkers += 1;
        return Uint8List.fromList(<int>[1]);
      },
    );

    await _tapAndSettle(tester, 'content_media_damage_button');
    expect(damageWorkers, 0);
    expect(controller.runningCount, 0);
    expect(controller.queuedCount, 0);
    expect(tester.takeException(), isNull);
  });
}

Future<void> _pumpEncodedPng(
  WidgetTester tester, {
  required ToolboxSecurityWorkAdmissionController controller,
  required ContentMediaDamageWorkerForTesting damageWorker,
}) async {
  final pngBytes = Uint8List.fromList(
    img.encodePng(img.Image(width: 2, height: 2)),
  );
  await tester.pumpWidget(
    MaterialApp(
      home: buildContentMediaToolPageForTesting(
        admissionController: controller,
        textUtf8Limit: 64,
        damageWorker: damageWorker,
        credentialPrompt: _promptStrongCredential,
        encodeWorker: (plainBytes) async {
          return ToolboxContentMediaEncodeResult(
            format: ToolboxContentMediaFormat.imagePng,
            bytes: pngBytes,
            fileName: 'encrypted.png',
            envelopeBytes: Uint8List.fromList(<int>[1, 2, 3]),
            envelopeSha256: _sha256,
            outputSha256: _sha256,
            plainBytes: plainBytes.length,
            cipherPreview: 'unused',
            imageWidth: 2,
            imageHeight: 2,
          );
        },
      ),
    ),
  );
  await tester.pumpAndSettle();
  await _enter(tester, 'content_media_text_field', 'payload');
  await _tapAndSettle(tester, 'content_media_action_button');
  expect(
    find.byKey(const ValueKey<String>('content_media_damage_button')),
    findsOneWidget,
  );
}

Future<NativeCryptoCredentialResult> _promptStrongCredential({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential('Correct horse battery staple for media 2026!'),
);

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 512 * _mib,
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

Future<void> _enter(WidgetTester tester, String key, String value) async {
  final field = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(field);
  await tester.enterText(field, value);
  await tester.pump();
}

Future<void> _tapWithoutSettling(WidgetTester tester, String key) async {
  final action = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pump();
}

Future<void> _tapAndSettle(WidgetTester tester, String key) async {
  final action = find.byKey(ValueKey<String>(key));
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pumpAndSettle();
}

final class _CancelSave extends FilePickerPlatform {
  String? name;
  @override
  Future<String?> saveFile({
    String? dialogTitle,
    String? fileName,
    String? initialDirectory,
    FileType type = FileType.any,
    List<String>? allowedExtensions,
    Uint8List? bytes,
    bool lockParentWindow = false,
  }) async {
    name = fileName;
    return null;
  }
}
