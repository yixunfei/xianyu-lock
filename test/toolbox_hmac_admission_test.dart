@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{},
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  _registerHMACSpecAccountsForBoundedCopiesAndTheSharedCPUSlot();

  _registerQueuedLifecycleCancellationPerformsNoCopyRequestOrWorker();

  _registerRunningCancellationWipesWorkerInputBeforeReleasingTheCPUSlot();

  _registerPermanentResourceRejectionInvokesNoWorker();
}

void _registerHMACSpecAccountsForBoundedCopiesAndTheSharedCPUSlot() {
  test('HMAC spec accounts for bounded copies and the shared CPU slot', () {
    final spec = buildHmacWorkSpecForTesting(
      operationId: 'hmac-boundary',
      inputBytes: ToolboxCryptoExtraService.maxHmacInputBytes,
      keyBytes: ToolboxCryptoExtraService.maxHmacKeyBytes,
    );
    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
    expect(
      spec.estimatedAdditionalPeakBytes,
      16 * _mib +
          ToolboxCryptoExtraService.maxHmacInputBytes * 4 +
          ToolboxCryptoExtraService.maxHmacKeyBytes * 4,
    );
    expect(
      () => buildHmacWorkSpecForTesting(
        operationId: 'hmac-invalid',
        inputBytes: ToolboxCryptoExtraService.maxHmacInputBytes + 1,
        keyBytes: 1,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerQueuedLifecycleCancellationPerformsNoCopyRequestOrWorker() {
  testWidgets(
    'queued lifecycle cancellation performs no copy, request, or worker',
    (tester) async {
      final controller = _controller();
      final blockerRelease = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _cpuSpec('file-crypto-running'),
        body: () => blockerRelease.future,
      );
      var copies = 0;
      var requests = 0;
      var workers = 0;

      await _pumpPage(
        tester,
        buildHmacToolPageForTesting(
          admissionController: controller,
          admissionHooks: HmacAdmissionHooksForTesting(
            onInputCopied: () => copies += 1,
            onRequestConstructed: () => requests += 1,
          ),
          worker:
              ({
                required Uint8List inputBytes,
                required String secret,
                required ToolboxCryptoHmacAlgorithm algorithm,
              }) async {
                workers += 1;
                return _result(algorithm, inputBytes.length, secret.length);
              },
        ),
      );
      await _enter(tester, 'crypto_hmac_text_field', 'sensitive payload');
      await _enter(tester, 'crypto_hmac_secret_field', 'sensitive key');
      await _tapWithoutSettling(tester, 'crypto_hmac_calculate_button');

      expect(controller.queuedCount, 1);
      expect(copies, 0);
      expect(requests, 0);
      expect(workers, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.queuedCount, 0);
      expect(copies, 0);
      expect(requests, 0);
      expect(workers, 0);

      blockerRelease.complete();
      await blocker;
      await tester.pump();
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(controller.runningCount, 0);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerRunningCancellationWipesWorkerInputBeforeReleasingTheCPUSlot() {
  testWidgets(
    'running cancellation wipes worker input before releasing the CPU slot',
    (tester) async {
      final controller = _controller();
      final workerResult = Completer<ToolboxCryptoHmacResult>();
      final workerStarted = Completer<void>();
      Uint8List? observedInput;

      await _pumpPage(
        tester,
        buildHmacToolPageForTesting(
          admissionController: controller,
          worker:
              ({
                required Uint8List inputBytes,
                required String secret,
                required ToolboxCryptoHmacAlgorithm algorithm,
              }) {
                observedInput = inputBytes;
                workerStarted.complete();
                return workerResult.future;
              },
        ),
      );
      await _enter(tester, 'crypto_hmac_text_field', 'late secret payload');
      await _enter(tester, 'crypto_hmac_secret_field', 'late secret key');
      await _tapWithoutSettling(tester, 'crypto_hmac_calculate_button');
      await workerStarted.future;
      expect(observedInput, isNotNull);
      expect(controller.cpuSlotsInUse, 1);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      final probeStarted = Completer<void>();
      final probeRelease = Completer<void>();
      var probeObservedWipe = false;
      final probe = controller.schedule<void>(
        spec: _cpuSpec('after-hmac-cancel'),
        body: () {
          probeObservedWipe = observedInput!.every((byte) => byte == 0);
          probeStarted.complete();
          return probeRelease.future;
        },
      );
      expect(controller.queuedCount, 1);

      workerResult.complete(
        _result(
          ToolboxCryptoHmacAlgorithm.sha256,
          observedInput!.length,
          'late secret key'.length,
        ),
      );
      await tester.pump();
      await probeStarted.future;
      expect(probeObservedWipe, isTrue);
      expect(observedInput, everyElement(0));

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

void _registerPermanentResourceRejectionInvokesNoWorker() {
  testWidgets('HMAC permanent resource rejection invokes no worker', (
    tester,
  ) async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 32 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var copies = 0;
    var workers = 0;
    await _pumpPage(
      tester,
      buildHmacToolPageForTesting(
        admissionController: controller,
        admissionHooks: HmacAdmissionHooksForTesting(
          onInputCopied: () => copies += 1,
        ),
        worker:
            ({
              required Uint8List inputBytes,
              required String secret,
              required ToolboxCryptoHmacAlgorithm algorithm,
            }) async {
              workers += 1;
              return _result(algorithm, inputBytes.length, secret.length);
            },
      ),
    );
    await _enter(tester, 'crypto_hmac_text_field', 'payload');
    await _enter(tester, 'crypto_hmac_secret_field', 'key');
    await _tapAndSettle(tester, 'crypto_hmac_calculate_button');

    expect(copies, 0);
    expect(workers, 0);
    expect(controller.runningCount, 0);
    expect(controller.queuedCount, 0);
    expect(tester.takeException(), isNull);
  });
}

ToolboxCryptoHmacResult _result(
  ToolboxCryptoHmacAlgorithm algorithm,
  int inputBytes,
  int keyBytes,
) {
  return ToolboxCryptoHmacResult(
    algorithm: algorithm,
    hex: '00',
    base64: 'AA==',
    inputBytes: inputBytes,
    keyBytes: keyBytes,
  );
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 128 * _mib,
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

Future<void> _pumpPage(WidgetTester tester, Widget page) async {
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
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
