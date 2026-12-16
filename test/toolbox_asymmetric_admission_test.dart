@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const int _mib = 1024 * 1024;
const String _fingerprint =
    '0000000000000000000000000000000000000000000000000000000000000000';

void main() {
  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{},
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  _registerAsymmetricSpecReservesBoundedCPUWorkWithoutAKDFLane();

  _registerQueuedLifecycleCancellationBuildsNoInputRequestOrWorker();

  _registerRunningCancellationWipesLateDecryptBytesBeforeReleasingCPU();

  _registerSharesTheGlobalCPUSlotWithAnotherSecurityModule();

  _registerPermanentResourceRejectionInvokesNoWorker();
}

void _registerAsymmetricSpecReservesBoundedCPUWorkWithoutAKDFLane() {
  test('asymmetric spec reserves bounded CPU work without a KDF lane', () {
    final spec = buildAsymmetricWorkSpecForTesting(
      operationId: 'asymmetric-boundary',
      messageBytes: ToolboxCryptoService.maxAsymmetricTextUtf8Bytes,
      jsonCharacters: ToolboxCryptoService.maxAsymmetricJsonCharacters * 2,
    );

    expect(spec.memoryHardBytes, 0);
    expect(spec.cpuSlots, 1);
    expect(
      spec.estimatedAdditionalPeakBytes,
      64 * _mib +
          ToolboxCryptoService.maxAsymmetricTextUtf8Bytes * 4 +
          ToolboxCryptoService.maxAsymmetricJsonCharacters * 2 * 4,
    );
    expect(
      () => buildAsymmetricWorkSpecForTesting(
        operationId: 'asymmetric-invalid',
        messageBytes: ToolboxCryptoService.maxAsymmetricTextUtf8Bytes + 1,
        jsonCharacters: 0,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerQueuedLifecycleCancellationBuildsNoInputRequestOrWorker() {
  testWidgets(
    'queued lifecycle cancellation builds no input, request, or worker',
    (tester) async {
      final controller = _controller();
      final blockerRelease = Completer<void>();
      final blocker = controller.schedule<void>(
        spec: _cpuSpec('file-crypto-running'),
        body: () => blockerRelease.future,
      );
      var encoded = 0;
      var requests = 0;
      var workers = 0;

      await _pumpPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          credentialPrompt: _promptPrivateKeyCredential,
          startInSignVerifyMode: true,
          admissionController: controller,
          admissionHooks: AsymmetricAdmissionHooksForTesting(
            onInputEncoded: () => encoded += 1,
            onRequestConstructed: () => requests += 1,
          ),
          signWorker: ({required Uint8List bytes}) async {
            workers += 1;
            return const ToolboxCryptoAsymmetricSignatureResult(
              algorithm: ToolboxCryptoAsymmetricAlgorithm.ecP256,
              signatureText: 'signature',
              publicKeyFingerprint: _fingerprint,
            );
          },
        ),
      );
      await _enter(tester, 'crypto_asymmetric_message_field', 'message');
      await _tapWithoutSettling(tester, 'crypto_asymmetric_sign_button');

      expect(controller.queuedCount, 1);
      expect(encoded, 0);
      expect(requests, 0);
      expect(workers, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.queuedCount, 0);
      expect(encoded, 0);
      expect(requests, 0);
      expect(workers, 0);

      blockerRelease.complete();
      await blocker;
      await tester.pump();
      expect(controller.runningCount, 0);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerRunningCancellationWipesLateDecryptBytesBeforeReleasingCPU() {
  testWidgets(
    'running cancellation wipes late decrypt bytes before releasing CPU',
    (tester) async {
      final controller = _controller();
      final workerResult = Completer<Uint8List>();
      final workerStarted = Completer<void>();
      Uint8List? lateBytes;

      await _pumpPage(
        tester,
        buildAsymmetricCryptoToolPageForTesting(
          credentialPrompt: _promptPrivateKeyCredential,
          startInRecipientMode: true,
          admissionController: controller,
          decryptWorker: ({required String cipherText}) {
            workerStarted.complete();
            return workerResult.future;
          },
        ),
      );
      await _enter(tester, 'crypto_asymmetric_cipher_field', 'cipher');
      await _tapWithoutSettling(tester, 'crypto_asymmetric_decrypt_button');
      await workerStarted.future;
      expect(controller.cpuSlotsInUse, 1);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();

      final probeStarted = Completer<void>();
      final probeRelease = Completer<void>();
      var probeObservedWipe = false;
      final probe = controller.schedule<void>(
        spec: _cpuSpec('after-asymmetric-cancel'),
        body: () {
          probeObservedWipe = lateBytes?.every((byte) => byte == 0) ?? false;
          probeStarted.complete();
          return probeRelease.future;
        },
      );
      expect(controller.queuedCount, 1);

      lateBytes = Uint8List.fromList(<int>[0x73, 0x65, 0x63, 0x72, 0x65, 0x74]);
      workerResult.complete(lateBytes);
      await tester.pump();
      await probeStarted.future;
      expect(probeObservedWipe, isTrue);
      expect(lateBytes, everyElement(0));
      expect(
        find.byKey(const ValueKey<String>('crypto_asymmetric_plain_output')),
        findsNothing,
      );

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

void _registerSharesTheGlobalCPUSlotWithAnotherSecurityModule() {
  testWidgets('shares the global CPU slot with another security module', (
    tester,
  ) async {
    final controller = _controller();
    final blockerRelease = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _cpuSpec('veracrypt-running'),
      body: () => blockerRelease.future,
    );
    var workers = 0;

    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        credentialPrompt: _promptPrivateKeyCredential,
        admissionController: controller,
        generateWorker: ({required algorithm}) async {
          workers += 1;
          return CryptoNative.generateAsymmetricKey(
            algorithm: CryptoNativeAsymmetricAlgorithm.p256,
          );
        },
      ),
    );
    await _tapWithoutSettling(tester, 'crypto_asymmetric_generate_button');
    expect(workers, 0);
    expect(controller.queuedCount, 1);

    blockerRelease.complete();
    await blocker;
    await tester.pumpAndSettle();
    expect(workers, 1);
    expect(controller.runningCount, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerPermanentResourceRejectionInvokesNoWorker() {
  testWidgets('asymmetric permanent resource rejection invokes no worker', (
    tester,
  ) async {
    final controller = ToolboxSecurityWorkAdmissionController(
      totalTransientBudgetBytes: 32 * _mib,
      memoryHardLaneCount: 1,
      totalCpuSlots: 1,
    );
    var workers = 0;
    var requests = 0;
    await _pumpPage(
      tester,
      buildAsymmetricCryptoToolPageForTesting(
        credentialPrompt: _promptPrivateKeyCredential,
        startInSignVerifyMode: true,
        admissionController: controller,
        admissionHooks: AsymmetricAdmissionHooksForTesting(
          onRequestConstructed: () => requests += 1,
        ),
        signWorker: ({required Uint8List bytes}) async {
          workers += 1;
          return const ToolboxCryptoAsymmetricSignatureResult(
            algorithm: ToolboxCryptoAsymmetricAlgorithm.ecP256,
            signatureText: 'signature',
            publicKeyFingerprint: _fingerprint,
          );
        },
      ),
    );
    await _enter(tester, 'crypto_asymmetric_message_field', 'message');
    await _tapAndSettle(tester, 'crypto_asymmetric_sign_button');

    expect(workers, 0);
    expect(requests, 0);
    expect(controller.runningCount, 0);
    expect(controller.queuedCount, 0);
    expect(tester.takeException(), isNull);
  });
}

Future<CryptoNativeCredentialHandle?> _promptPrivateKeyCredential({
  required bool confirmation,
}) async => createNativeTestCredential('test private key passphrase');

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

Future<void> _enter(WidgetTester tester, String fieldKey, String value) async {
  final field = find.byKey(ValueKey<String>(fieldKey));
  await tester.ensureVisible(field);
  await tester.enterText(field, value);
  await tester.pump();
}

Future<void> _tapWithoutSettling(WidgetTester tester, String actionKey) async {
  final action = find.byKey(ValueKey<String>(actionKey));
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pump();
}

Future<void> _tapAndSettle(WidgetTester tester, String actionKey) async {
  final action = find.byKey(ValueKey<String>(actionKey));
  await tester.ensureVisible(action);
  await tester.pumpAndSettle();
  await tester.tap(action);
  await tester.pumpAndSettle();
}
