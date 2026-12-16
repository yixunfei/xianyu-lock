@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const int _mib = 1024 * 1024;
const int _smallPlainLimit = 64;
const int _smallEnvelopeLimit = 48;

ToolboxSecurityWorkAdmissionController _controller({
  int totalBytes = 384 * _mib,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: totalBytes,
    memoryHardLaneCount: 1,
    totalCpuSlots: 1,
  );
}

ToolboxCryptoEncryptResult _encryptResult({
  Uint8List? envelopeBytes,
  Uint8List? cipherBytes,
}) {
  return ToolboxCryptoEncryptResult(
    envelopeBytes: envelopeBytes ?? Uint8List.fromList(const <int>[1, 2, 3]),
    cipherBytes: cipherBytes ?? Uint8List.fromList(const <int>[4, 5, 6]),
    algorithm: ToolboxCryptoAlgorithm.aesGcm,
    strength: ToolboxCryptoStrength.standard,
    cipherPreview: '',
    plainBytes: 5,
    keyFileSha256: null,
    keyProtection: CryptoNativeMemoryProtection.locked,
    workspaceProtection: CryptoNativeMemoryProtection.locked,
  );
}

ToolboxCryptoDecryptResult _decryptResult(Uint8List bytes) {
  return ToolboxCryptoDecryptResult(
    plainBytes: bytes,
    algorithm: ToolboxCryptoAlgorithm.aesGcm,
    strength: ToolboxCryptoStrength.standard,
    cipherPreview: '',
    keyFileSha256: null,
    keyProtection: CryptoNativeMemoryProtection.locked,
    workspaceProtection: CryptoNativeMemoryProtection.locked,
  );
}

ToolboxCryptoCombinedKeyFileResult _keyFile(Uint8List bytes) {
  return ToolboxCryptoCombinedKeyFileResult(
    bytes: bytes,
    length: bytes.length,
    sha256: 'a' * 64,
    fileName: 'test-key.bin',
    entries: const <ToolboxCryptoKeyFileEntryInfo>[],
  );
}

Future<void> _enterEncryptInput(WidgetTester tester) async {
  await tester.enterText(
    find.byKey(const ValueKey<String>('crypto_text_input_field')),
    'hello',
  );
}

Future<void> _enterDecryptInput(WidgetTester tester) async {
  await tester.enterText(
    find.byKey(const ValueKey<String>('crypto_text_input_field')),
    base64Encode(Uint8List.fromList(const <int>[1, 2, 3, 4])),
  );
}

Future<NativeCryptoCredentialResult> _promptStrongCredential({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential('Bounded-Passphrase-2026!'),
);

Future<void> _startTextCryptoAction(WidgetTester tester) async {
  final button = tester.widget<FilledButton>(
    find.byKey(const ValueKey<String>('crypto_text_action_button')),
  );
  expect(button.onPressed, isNotNull);
  button.onPressed!();
  await tester.pump();
}

Future<void> _resumeFromPaused(WidgetTester tester) async {
  for (final state in <AppLifecycleState>[
    AppLifecycleState.hidden,
    AppLifecycleState.inactive,
    AppLifecycleState.resumed,
  ]) {
    tester.binding.handleAppLifecycleStateChanged(state);
    await tester.pump();
  }
}

void _expectIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}

void main() {
  group('text crypto admission resource model', () {
    _registerUsesOneActualStrengthKDFAndBoundedTextKeyFileCopies();

    _registerInvalidOrWiderDescriptorsFailClosed();
  });

  group('text crypto shared admission widget lifecycle', () {
    _registerMobile384MiBAdmitsAnExplicitlySelectedExtremeKDF();

    _registerPermanentOverBudgetWorkIsStableWorkerZeroFailClosed();

    _registerDecryptReservesExtremeBeforeBase64DecodeOrInspection();

    _registerFileCryptoLaneQueuesTextCryptoAndLifecycleCancelAllocatesZero();

    _registerRunningLifecycleCancelWipesLateResultBeforeReleasingSharedLane();

    _registerBase64DecodeAndDecryptRequestRunInsideThePermit();

    _registerTextCryptoKeepsIts48dpActionInsideA375dpViewport();
  });
}

void _registerUsesOneActualStrengthKDFAndBoundedTextKeyFileCopies() {
  test('uses one actual-strength KDF and bounded text/key-file copies', () {
    for (final strength in ToolboxCryptoStrength.values) {
      final kdfBytes = strength.argon2WorkingMemoryBytes;
      final encrypt = buildTextCryptoWorkSpecForTesting(
        operationId: 'encrypt-${strength.name}',
        decrypting: false,
        kdfMemoryBytes: kdfBytes,
        plainBytes: textCryptoMaxPlainUtf8Bytes,
        envelopeBytes: textCryptoMaxEnvelopeBytes,
        keyFileBytes: ToolboxCryptoService.maxKeyFileBytes,
      );
      final decrypt = buildTextCryptoWorkSpecForTesting(
        operationId: 'decrypt-${strength.name}',
        decrypting: true,
        kdfMemoryBytes: kdfBytes,
        plainBytes: textCryptoMaxPlainUtf8Bytes,
        envelopeBytes: textCryptoMaxEnvelopeBytes,
        keyFileBytes: ToolboxCryptoService.maxKeyFileBytes,
      );
      final expectedPeak = kdfBytes + 31 * _mib;
      expect(encrypt.memoryHardBytes, kdfBytes);
      expect(encrypt.estimatedAdditionalPeakBytes, expectedPeak);
      expect(decrypt.memoryHardBytes, kdfBytes);
      expect(decrypt.estimatedAdditionalPeakBytes, expectedPeak);
    }

    final extreme = buildTextCryptoWorkSpecForTesting(
      operationId: 'extreme-mobile',
      decrypting: false,
      kdfMemoryBytes: ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
      plainBytes: textCryptoMaxPlainUtf8Bytes,
      envelopeBytes: textCryptoMaxEnvelopeBytes,
      keyFileBytes: ToolboxCryptoService.maxKeyFileBytes,
    );
    expect(extreme.estimatedAdditionalPeakBytes, lessThan(384 * _mib));
  });
}

void _registerInvalidOrWiderDescriptorsFailClosed() {
  test('invalid or wider descriptors fail closed', () {
    expect(
      () => buildTextCryptoWorkSpecForTesting(
        operationId: 'wide-kdf',
        decrypting: false,
        kdfMemoryBytes:
            ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes + 1,
        plainBytes: 1,
        envelopeBytes: 1,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => buildTextCryptoWorkSpecForTesting(
        operationId: 'wide-plain',
        decrypting: false,
        kdfMemoryBytes: ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
        plainBytes: textCryptoMaxPlainUtf8Bytes + 1,
        envelopeBytes: 1,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => buildTextCryptoWorkSpecForTesting(
        operationId: 'wide-envelope',
        decrypting: true,
        kdfMemoryBytes: ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
        plainBytes: 1,
        envelopeBytes: textCryptoMaxEnvelopeBytes + 1,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => buildTextCryptoWorkSpecForTesting(
        operationId: 'wide-key-file',
        decrypting: false,
        kdfMemoryBytes: ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
        plainBytes: 1,
        envelopeBytes: 1,
        keyFileBytes: ToolboxCryptoService.maxKeyFileBytes + 1,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerMobile384MiBAdmitsAnExplicitlySelectedExtremeKDF() {
  testWidgets('mobile 384 MiB admits an explicitly selected Extreme KDF', (
    tester,
  ) async {
    final controller = _controller();
    final keyBytes = Uint8List.fromList(List<int>.filled(32, 0x7a));
    var workerInvocations = 0;
    var encodedInsidePermit = 0;
    var keyCopiesInsidePermit = 0;
    var requestsInsidePermit = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          admissionController: controller,
          initialStrength: ToolboxCryptoStrength.extreme,
          initialKeyFile: _keyFile(keyBytes),
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          admissionHooks: TextCryptoAdmissionHooksForTesting(
            onPlainUtf8Encoded: () {
              expectSync(controller.runningCount, 1);
              encodedInsidePermit += 1;
            },
            onRequestConstructed: () {
              expectSync(controller.runningCount, 1);
              requestsInsidePermit += 1;
            },
            onKeyFileCopied: () {
              expectSync(controller.runningCount, 1);
              keyCopiesInsidePermit += 1;
            },
          ),
          encryptWorker: () async {
            expectSync(controller.runningCount, 1);
            workerInvocations += 1;
            return _encryptResult();
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _enterEncryptInput(tester);
    await _startTextCryptoAction(tester);
    await tester.pumpAndSettle();

    expect(
      workerInvocations,
      1,
      reason: tester
          .widgetList<Text>(find.byType(Text))
          .map((widget) => widget.data ?? widget.textSpan?.toPlainText() ?? '')
          .join('\n'),
    );
    expect(encodedInsidePermit, 1);
    expect(keyCopiesInsidePermit, 1);
    expect(requestsInsidePermit, 1);
    _expectIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerPermanentOverBudgetWorkIsStableWorkerZeroFailClosed() {
  testWidgets('permanent over-budget work is stable worker-zero fail closed', (
    tester,
  ) async {
    final controller = _controller(totalBytes: 128 * _mib);
    final keyBytes = Uint8List.fromList(List<int>.filled(32, 0x5a));
    var workerInvocations = 0;
    var plainCopies = 0;
    var keyCopies = 0;
    var requests = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          admissionController: controller,
          initialStrength: ToolboxCryptoStrength.extreme,
          initialKeyFile: _keyFile(keyBytes),
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          admissionHooks: TextCryptoAdmissionHooksForTesting(
            onPlainUtf8Encoded: () => plainCopies += 1,
            onKeyFileCopied: () => keyCopies += 1,
            onRequestConstructed: () => requests += 1,
          ),
          encryptWorker: () async {
            workerInvocations += 1;
            return _encryptResult();
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _enterEncryptInput(tester);

    for (var attempt = 0; attempt < 2; attempt += 1) {
      await _startTextCryptoAction(tester);
      await tester.pumpAndSettle();
    }

    expect(workerInvocations, 0);
    expect(plainCopies, 0);
    expect(keyCopies, 0);
    expect(requests, 0);
    _expectIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerDecryptReservesExtremeBeforeBase64DecodeOrInspection() {
  testWidgets('decrypt reserves Extreme before Base64 decode or inspection', (
    tester,
  ) async {
    final controller = _controller(totalBytes: 200 * _mib);
    var base64Decodes = 0;
    var requests = 0;
    var workerInvocations = 0;
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          admissionController: controller,
          initiallyDecrypt: true,
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          admissionHooks: TextCryptoAdmissionHooksForTesting(
            onEnvelopeBase64Decoded: () => base64Decodes += 1,
            onRequestConstructed: () => requests += 1,
          ),
          decryptWorker: () async {
            workerInvocations += 1;
            return _decryptResult(Uint8List.fromList(utf8.encode('hello')));
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _enterDecryptInput(tester);
    await _startTextCryptoAction(tester);
    await tester.pumpAndSettle();

    expect(base64Decodes, 0);
    expect(requests, 0);
    expect(workerInvocations, 0);
    _expectIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileCryptoLaneQueuesTextCryptoAndLifecycleCancelAllocatesZero() {
  testWidgets(
    'File Crypto lane queues Text Crypto and lifecycle cancel allocates zero',
    (tester) async {
      final controller = _controller();
      final blockerStarted = Completer<void>();
      final releaseBlocker = Completer<void>();
      final blocker = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoWorkSpecForTesting(
          operationId: 'file-crypto-blocker',
          strength: ToolboxCryptoStrength.standard,
          sourceLength: 1,
          memoryFallback: false,
        ),
        operation: () async {
          blockerStarted.complete();
          await releaseBlocker.future;
        },
      );
      await blockerStarted.future;

      final keyBytes = Uint8List.fromList(List<int>.filled(32, 0x33));
      var plainCopies = 0;
      var keyCopies = 0;
      var requests = 0;
      var workerInvocations = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            credentialPrompt: _promptStrongCredential,
            admissionController: controller,
            initialKeyFile: _keyFile(keyBytes),
            plainUtf8Limit: _smallPlainLimit,
            envelopeBytesLimit: _smallEnvelopeLimit,
            admissionHooks: TextCryptoAdmissionHooksForTesting(
              onPlainUtf8Encoded: () => plainCopies += 1,
              onKeyFileCopied: () => keyCopies += 1,
              onRequestConstructed: () => requests += 1,
            ),
            encryptWorker: () async {
              workerInvocations += 1;
              return _encryptResult();
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      await _enterEncryptInput(tester);
      await _startTextCryptoAction(tester);

      expect(controller.runningCount, 1);
      expect(controller.queuedCount, 1);
      expect(plainCopies, 0);
      expect(keyCopies, 0);
      expect(requests, 0);
      expect(workerInvocations, 0);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();

      expect(controller.queuedCount, 0);
      expect(plainCopies, 0);
      expect(keyCopies, 0);
      expect(requests, 0);
      expect(workerInvocations, 0);
      expect(keyBytes, everyElement(0));

      releaseBlocker.complete();
      await blocker;
      _expectIdle(controller);
      await _resumeFromPaused(tester);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerRunningLifecycleCancelWipesLateResultBeforeReleasingSharedLane() {
  testWidgets(
    'running lifecycle cancel wipes late result before releasing shared lane',
    (tester) async {
      final controller = _controller();
      final workerStarted = Completer<void>();
      final workerResult = Completer<ToolboxCryptoEncryptResult>();
      final envelopeBytes = Uint8List.fromList(const <int>[9, 8, 7]);
      final cipherBytes = Uint8List.fromList(const <int>[6, 5, 4]);
      var workerInvocations = 0;
      await tester.pumpWidget(
        MaterialApp(
          home: buildTextCryptoToolPageForTesting(
            credentialPrompt: _promptStrongCredential,
            admissionController: controller,
            plainUtf8Limit: _smallPlainLimit,
            envelopeBytesLimit: _smallEnvelopeLimit,
            encryptWorker: () {
              workerInvocations += 1;
              workerStarted.complete();
              return workerResult.future;
            },
          ),
        ),
      );
      await tester.pumpAndSettle();
      await _enterEncryptInput(tester);
      await _startTextCryptoAction(tester);
      await workerStarted.future;

      expect(workerInvocations, 1);
      expect(controller.runningCount, 1);
      expect(controller.memoryHardLanesInUse, 1);

      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.paused);
      await tester.pump();
      expect(controller.runningCount, 1);
      expect(controller.memoryHardLanesInUse, 1);

      var followerStarted = false;
      final follower = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: buildFileCryptoWorkSpecForTesting(
          operationId: 'file-crypto-follower',
          strength: ToolboxCryptoStrength.standard,
          sourceLength: 1,
          memoryFallback: false,
        ),
        operation: () {
          expect(envelopeBytes, everyElement(0));
          expect(cipherBytes, everyElement(0));
          followerStarted = true;
        },
      );
      expect(controller.queuedCount, 1);
      expect(followerStarted, isFalse);

      workerResult.complete(
        _encryptResult(envelopeBytes: envelopeBytes, cipherBytes: cipherBytes),
      );
      await follower;
      await tester.pumpAndSettle();

      expect(followerStarted, isTrue);
      expect(envelopeBytes, everyElement(0));
      expect(cipherBytes, everyElement(0));
      _expectIdle(controller);
      await _resumeFromPaused(tester);
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerBase64DecodeAndDecryptRequestRunInsideThePermit() {
  testWidgets('Base64 decode and decrypt request run inside the permit', (
    tester,
  ) async {
    final controller = _controller();
    var decodes = 0;
    var requests = 0;
    var workerInvocations = 0;
    final plainBytes = Uint8List.fromList(utf8.encode('restored'));
    await tester.pumpWidget(
      MaterialApp(
        home: buildTextCryptoToolPageForTesting(
          credentialPrompt: _promptStrongCredential,
          admissionController: controller,
          initiallyDecrypt: true,
          plainUtf8Limit: _smallPlainLimit,
          envelopeBytesLimit: _smallEnvelopeLimit,
          admissionHooks: TextCryptoAdmissionHooksForTesting(
            onEnvelopeBase64Decoded: () {
              expectSync(controller.runningCount, 1);
              decodes += 1;
            },
            onRequestConstructed: () {
              expectSync(controller.runningCount, 1);
              requests += 1;
            },
          ),
          decryptWorker: () async {
            expectSync(controller.runningCount, 1);
            workerInvocations += 1;
            return _decryptResult(plainBytes);
          },
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _enterDecryptInput(tester);
    await _startTextCryptoAction(tester);
    await tester.pumpAndSettle();

    expect(decodes, 1);
    expect(requests, 1);
    expect(workerInvocations, 1);
    expect(plainBytes, everyElement(0));
    _expectIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void _registerTextCryptoKeepsIts48dpActionInsideA375dpViewport() {
  testWidgets('Text Crypto keeps its 48dp action inside a 375dp viewport', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await tester.pumpWidget(
      MaterialApp(home: buildTextCryptoToolPageForTesting()),
    );
    await tester.pumpAndSettle();

    final action = find.byKey(
      const ValueKey<String>('crypto_text_action_button'),
    );
    await tester.ensureVisible(action);
    await tester.pumpAndSettle();
    final rect = tester.getRect(action);
    expect(rect.left, greaterThanOrEqualTo(0));
    expect(rect.right, lessThanOrEqualTo(375));
    expect(rect.height, greaterThanOrEqualTo(48));
    expect(tester.takeException(), isNull);
  });
}
