@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_hash_stream_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

const int _mib = 1024 * 1024;

class _ControllableHashService extends ToolboxCryptoHashStreamService {
  _ControllableHashService({this.delayResult = false});

  final bool delayResult;
  final Completer<void> started = Completer<void>();
  final Completer<ToolboxCryptoStreamHashResult> completion =
      Completer<ToolboxCryptoStreamHashResult>();
  int hashBytesInvocations = 0;
  Uint8List? receivedBytes;

  @override
  Future<ToolboxCryptoStreamHashResult> hashBytes({
    required Uint8List bytes,
    required ToolboxCryptoStreamHashAlgorithm algorithm,
    ToolboxCryptoHashCancellationToken? cancellationToken,
    int maxBytes = ToolboxCryptoHashStreamService.maxWebBytesFallback,
    Duration maxDuration = ToolboxCryptoHashStreamService.defaultMaxDuration,
  }) {
    hashBytesInvocations += 1;
    receivedBytes = bytes;
    if (!started.isCompleted) {
      started.complete();
    }
    final result = _result(algorithm, bytes.length);
    if (!delayResult) {
      return Future<ToolboxCryptoStreamHashResult>.value(result);
    }
    return completion.future;
  }
}

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{},
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  _registerHashSpecReservesBoundedCopiesAndOneSharedCPUSlot();

  _registerStrictUTF8GuardRejectsEveryUnpairedSurrogate();

  _registerCrossModuleQueuedLifecycleCancellationPerformsNoValidation();

  _registerRunningCancellationWipesTextBytesBeforeReleasingTheCPUSlot();

  _registerPermanentResourceRejectionInvokesNoHashService();
}

void _registerHashSpecReservesBoundedCopiesAndOneSharedCPUSlot() {
  test('hash spec reserves bounded copies and one shared CPU slot', () {
    final textSpec = buildHashCheckWorkSpecForTesting(
      operationId: 'hash-text-boundary',
      maximumTextUtf8Bytes: hashCheckMaxTextUtf8Bytes,
    );
    expect(textSpec.memoryHardBytes, 0);
    expect(textSpec.cpuSlots, 1);
    expect(
      textSpec.estimatedAdditionalPeakBytes,
      64 * _mib + hashCheckMaxTextUtf8Bytes * 2,
    );

    final fileSpec = buildHashCheckWorkSpecForTesting(
      operationId: 'hash-file-boundary',
    );
    expect(fileSpec.memoryHardBytes, 0);
    expect(fileSpec.cpuSlots, 1);
    expect(fileSpec.estimatedAdditionalPeakBytes, 64 * _mib);
    expect(
      () => buildHashCheckWorkSpecForTesting(
        operationId: 'hash-invalid',
        maximumTextUtf8Bytes: hashCheckMaxTextUtf8Bytes + 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerStrictUTF8GuardRejectsEveryUnpairedSurrogate() {
  test('strict UTF-8 guard rejects every unpaired surrogate', () {
    final loneHigh = String.fromCharCode(0xd800);
    final loneLow = String.fromCharCode(0xdc00);
    final highThenText = '${String.fromCharCode(0xd800)}a';
    final validPair = String.fromCharCodes(const <int>[0xd83d, 0xdd10]);

    for (final malformed in <String>[loneHigh, loneLow, highThenText]) {
      expect(
        () => validateHashCheckUtf8ResourceForTesting(
          malformed,
          maximumBytes: 16,
        ),
        throwsA(anything),
      );
    }
    expect(
      validateHashCheckUtf8ResourceForTesting(validPair, maximumBytes: 4),
      4,
    );
  });
}

void _registerCrossModuleQueuedLifecycleCancellationPerformsNoValidation() {
  testWidgets(
    'cross-module queued lifecycle cancellation performs no validation, '
    'encoding, or service call',
    (tester) async {
      final controller = _controller();
      final blockerRelease = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: buildFileCryptoWorkSpecForTesting(
          operationId: 'file-crypto-running-before-hash',
          strength: ToolboxCryptoStrength.standard,
          sourceLength: 1,
          memoryFallback: false,
        ),
        body: () => blockerRelease.future,
      );
      final service = _ControllableHashService();
      var exactValidations = 0;
      var encodings = 0;
      var serviceCalls = 0;

      await _pumpPage(
        tester,
        buildHashCheckToolPageForTesting(
          service: service,
          admissionController: controller,
          admissionHooks: HashCheckAdmissionHooksForTesting(
            onExactTextValidated: () => exactValidations += 1,
            onInputEncoded: () => encodings += 1,
            onServiceInvoked: () => serviceCalls += 1,
          ),
        ),
      );
      await _enterText(tester, 'queued sensitive hash input');
      await _tapWithoutSettling(tester);

      expect(controller.queuedCount, 1);
      expect(exactValidations, 0);
      expect(encodings, 0);
      expect(serviceCalls, 0);
      expect(service.hashBytesInvocations, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.queuedCount, 0);
      expect(exactValidations, 0);
      expect(encodings, 0);
      expect(serviceCalls, 0);
      expect(service.hashBytesInvocations, 0);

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

void _registerRunningCancellationWipesTextBytesBeforeReleasingTheCPUSlot() {
  testWidgets(
    'running cancellation wipes text bytes before releasing the CPU slot',
    (tester) async {
      final controller = _controller();
      final service = _ControllableHashService(delayResult: true);
      var disposedWhilePermitHeld = false;

      await _pumpPage(
        tester,
        buildHashCheckToolPageForTesting(
          service: service,
          admissionController: controller,
          admissionHooks: HashCheckAdmissionHooksForTesting(
            onInputDisposed: () {
              disposedWhilePermitHeld =
                  controller.cpuSlotsInUse == 1 &&
                  service.receivedBytes?.every((byte) => byte == 0) == true;
            },
          ),
        ),
      );
      await _enterText(tester, 'late sensitive hash input');
      await _tapWithoutSettling(tester);
      await service.started.future;

      expect(service.receivedBytes, isNotNull);
      expect(service.receivedBytes, isNot(everyElement(0)));
      expect(controller.cpuSlotsInUse, 1);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.cpuSlotsInUse, 1);

      final probeStarted = Completer<void>();
      final probeRelease = Completer<void>();
      var probeObservedWipe = false;
      final probe = controller.schedule<void>(
        spec: _cpuSpec('after-cancelled-hash'),
        body: () {
          probeObservedWipe = service.receivedBytes!.every((byte) => byte == 0);
          probeStarted.complete();
          return probeRelease.future;
        },
      );
      expect(controller.queuedCount, 1);

      service.completion.complete(
        _result(
          ToolboxCryptoStreamHashAlgorithm.sha256,
          service.receivedBytes!.length,
        ),
      );
      await tester.pump();
      await probeStarted.future;

      expect(disposedWhilePermitHeld, isTrue);
      expect(probeObservedWipe, isTrue);
      expect(service.receivedBytes, everyElement(0));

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

void _registerPermanentResourceRejectionInvokesNoHashService() {
  testWidgets('permanent resource rejection invokes no hash service', (
    tester,
  ) async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 32 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    final service = _ControllableHashService();
    var exactValidations = 0;
    var encodings = 0;

    await _pumpPage(
      tester,
      buildHashCheckToolPageForTesting(
        service: service,
        admissionController: controller,
        admissionHooks: HashCheckAdmissionHooksForTesting(
          onExactTextValidated: () => exactValidations += 1,
          onInputEncoded: () => encodings += 1,
        ),
      ),
    );
    await _enterText(tester, 'resource rejection input');
    await _tapAndSettle(tester);

    expect(exactValidations, 0);
    expect(encodings, 0);
    expect(service.hashBytesInvocations, 0);
    expect(controller.runningCount, 0);
    expect(controller.queuedCount, 0);
    expect(tester.takeException(), isNull);
  });
}

ToolboxCryptoStreamHashResult _result(
  ToolboxCryptoStreamHashAlgorithm algorithm,
  int bytesRead,
) {
  return ToolboxCryptoStreamHashResult(
    algorithm: algorithm,
    hex: '0000000000000000000000000000000000000000000000000000000000000000',
    base64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
    bytesRead: bytesRead,
  );
}

ToolboxSecurityWorkAdmissionController _controller() {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: 384 * _mib,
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
  tester.view.physicalSize = const Size(375, 812);
  tester.view.devicePixelRatio = 1;
  addTearDown(tester.view.resetPhysicalSize);
  addTearDown(tester.view.resetDevicePixelRatio);
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
}

Future<void> _enterText(WidgetTester tester, String value) async {
  final field = find.byKey(const ValueKey<String>('hash_check_text_field'));
  await tester.ensureVisible(field);
  await tester.enterText(field, value);
  await tester.pump();
}

Future<void> _tapWithoutSettling(WidgetTester tester) async {
  final action = find.byKey(
    const ValueKey<String>('hash_check_calculate_button'),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump();
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pump();
}

Future<void> _tapAndSettle(WidgetTester tester) async {
  final action = find.byKey(
    const ValueKey<String>('hash_check_calculate_button'),
  );
  FocusManager.instance.primaryFocus?.unfocus();
  await tester.pump();
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pumpAndSettle();
}
