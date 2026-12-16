@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const _mib = 1024 * 1024;
const _strongPassphrase = 'Correct-Horse-93!Battery';
const _strongSalt = 'dW5pcXVlLXNhbHQtMTIzNDU2Nw';

final class _MetadataOnlyCredential implements CryptoNativeCredentialHandle {
  _MetadataOnlyCredential({
    required this.utf8Length,
    required this.utf16Length,
    required this.unicodeScalarLength,
  });

  @override
  final int utf8Length;

  @override
  final int utf16Length;

  @override
  final int unicodeScalarLength;

  bool _disposed = false;

  @override
  int get handleForNativePlatformUse {
    _requireActive();
    return 1;
  }

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() {
    _requireActive();
    return _MetadataOnlyCredential(
      utf8Length: utf8Length,
      utf16Length: utf16Length,
      unicodeScalarLength: unicodeScalarLength,
    );
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) {
    _requireActive();
    return identical(this, other);
  }

  @override
  void dispose() => _disposed = true;

  void _requireActive() {
    if (_disposed) {
      throw StateError('Metadata-only credential is disposed.');
    }
  }
}

ToolboxSecurityWorkAdmissionController _admissionController({
  int cpuSlots = 1,
}) => ToolboxSecurityWorkAdmissionController(
  totalTransientBudgetBytes: 384 * _mib,
  memoryHardLaneCount: 1,
  totalCpuSlots: cpuSlots,
);

ToolboxCryptoKeyFileResult _result(Uint8List bytes) =>
    ToolboxCryptoKeyFileResult(
      bytes: bytes,
      length: bytes.length,
      sha256: 'test-fingerprint',
      fileName: 'derived.bin',
    );

Future<NativeCryptoCredentialResult> _promptStrongCredential({
  required bool confirmation,
  required bool allowEmpty,
  required int minimumUnicodeScalars,
}) async => NativeCryptoCredentialResult.accepted(
  createNativeTestCredential(_strongPassphrase),
);

Future<void> _pumpKeyFilePage(
  WidgetTester tester, {
  required KeyFileDeriveWorkerForTesting worker,
  ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
  ToolboxSecurityWorkAdmissionController? controller,
  NativeCryptoCredentialPrompt credentialPrompt = _promptStrongCredential,
}) async {
  await tester.pumpWidget(
    MaterialApp(
      home: buildKeyFileManagerPageForTesting(
        deriveWorker: worker,
        initiallyPassphraseMode: true,
        initialStrength: strength,
        confirmedLength: ToolboxCryptoService.minKeyFileBytes,
        skipExport: true,
        admissionController: controller ?? _admissionController(),
        credentialPrompt: credentialPrompt,
      ),
    ),
  );
  await tester.pumpAndSettle();
}

Future<void> _enterDerivationInputs(
  WidgetTester tester, {
  required String salt,
}) async {
  await tester.enterText(
    find.byKey(const ValueKey<String>('crypto_keyfile_salt_field')),
    salt,
  );
}

Future<void> _invokeDerive(WidgetTester tester, {bool queued = false}) async {
  final finder = find.byKey(
    const ValueKey<String>('crypto_keyfile_derive_button'),
  );
  final callback = tester.widget<FilledButton>(finder).onPressed;
  expect(callback, isNotNull);
  callback!();
  await tester.pump();
  if (!queued) await tester.pumpAndSettle();
}

void main() {
  setUpAll(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  group('key-file derivation hostile input preflight', () {
    _registerOversizedCredentialNeverEntersAdmissionOrWorker();

    _registerOversizedDerivationSaltNeverReachesWorker();

    _registerResourceGuardsCountExactMultibyteUTF8Length();
  });

  group('key-file derivation advisory confirmation', () {
    _registerNativeCredentialPromptCanBeCancelledWithoutWorkerInvocation();

    _registerAcceptedNativeCredentialIsForwardedOpaquelyAndDisposed();

    _registerWeakSaltWarnsButRemainsExplicitlyUsable();

    _registerExtremeKDFIsWarnedAndPassedThroughWithoutDowngrade();
  });

  group('key-file derivation admission lifecycle', () {
    _registerFileCryptoAndKeyFilesShareOneMemoryHardLane();

    _registerQueuedLifecycleCancellationInvokesWorkerZeroTimes();

    _registerRunningLifecycleCancellationWipesTheLateResult();
  });

  group('key-file random salt', () {
    _registerGeneratorReturnsIndependentCanonical128BitSalts();

    _registerPageNoLongerStartsWithASharedFixedDerivationSalt();

    _registerTestingSeamCannotWidenTheProductionOutputCap();
  });

  group('key-file length dialog lifecycle', () {
    _registerShortRandomKeyFilesRequireExplicitUnchangedApproval();

    _registerRouteOwnsItsControllerThroughReverseTransition();

    _registerAttackerSizedNumericInputIsNotCopiedOrClamped();
  });
}

void _registerOversizedCredentialNeverEntersAdmissionOrWorker() {
  testWidgets('oversized native credential never enters admission or worker', (
    tester,
  ) async {
    var workerInvocations = 0;
    var promptInvocations = 0;
    bool? requestedConfirmation;
    bool? requestedAllowEmpty;
    int? requestedMinimumUnicodeScalars;
    CryptoNativeCredentialHandle? rejectedCredential;
    final controller = _admissionController();
    await _pumpKeyFilePage(
      tester,
      controller: controller,
      credentialPrompt:
          ({
            required confirmation,
            required allowEmpty,
            required minimumUnicodeScalars,
          }) async {
            promptInvocations += 1;
            requestedConfirmation = confirmation;
            requestedAllowEmpty = allowEmpty;
            requestedMinimumUnicodeScalars = minimumUnicodeScalars;
            rejectedCredential = _MetadataOnlyCredential(
              utf8Length:
                  NativeCryptoCredentialCoordinator.maximumUtf8Bytes + 1,
              utf16Length:
                  NativeCryptoCredentialCoordinator.maximumUtf8Bytes + 1,
              unicodeScalarLength:
                  NativeCryptoCredentialCoordinator.maximumUtf8Bytes + 1,
            );
            return NativeCryptoCredentialResult.accepted(rejectedCredential);
          },
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester);

    expect(promptInvocations, 1);
    expect(requestedConfirmation, isFalse);
    expect(requestedAllowEmpty, isFalse);
    expect(requestedMinimumUnicodeScalars, 1);
    expect(workerInvocations, 0);
    expect(controller.queuedCount, 0);
    expect(controller.runningCount, 0);
    expect(rejectedCredential, isNotNull);
    expect(
      () => rejectedCredential!.handleForNativePlatformUse,
      throwsStateError,
      reason: 'the coordinator must destroy a rejected owned handle',
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerOversizedDerivationSaltNeverReachesWorker() {
  testWidgets('oversized derivation salt never reaches worker', (tester) async {
    var workerInvocations = 0;
    var promptInvocations = 0;
    await _pumpKeyFilePage(
      tester,
      credentialPrompt:
          ({
            required confirmation,
            required allowEmpty,
            required minimumUnicodeScalars,
          }) async {
            promptInvocations += 1;
            throw StateError('credential prompt must not run');
          },
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
    );
    final oversized = List<String>.filled(
      ToolboxCryptoService.maxDerivationSaltUtf8Bytes + 1,
      's',
    ).join();
    await _enterDerivationInputs(tester, salt: oversized);
    await _invokeDerive(tester);

    expect(promptInvocations, 0);
    expect(workerInvocations, 0);
    expect(
      tester
          .widget<TextField>(
            find.byKey(const ValueKey<String>('crypto_keyfile_salt_field')),
          )
          .controller!
          .text,
      oversized,
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerResourceGuardsCountExactMultibyteUTF8Length() {
  test('resource guards count exact multibyte UTF-8 length', () {
    final credentialText = List<String>.filled(
      NativeCryptoCredentialCoordinator.maximumUtf8Bytes ~/ 3 + 1,
      '\u754c',
    ).join();
    final salt = List<String>.filled(
      ToolboxCryptoService.maxDerivationSaltUtf8Bytes ~/ 3 + 1,
      '\u754c',
    ).join();
    expect(
      credentialText.length,
      lessThan(NativeCryptoCredentialCoordinator.maximumUtf8Bytes),
    );
    expect(
      salt.length,
      lessThan(ToolboxCryptoService.maxDerivationSaltUtf8Bytes),
    );
    final credential = createNativeTestCredential(credentialText);
    addTearDown(credential.dispose);
    expect(
      credential.utf8Length,
      greaterThan(NativeCryptoCredentialCoordinator.maximumUtf8Bytes),
    );
    expect(credential.unicodeScalarLength, credentialText.runes.length);
    expect(
      () => ToolboxCryptoService.validateDerivationSaltResource(salt),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerNativeCredentialPromptCanBeCancelledWithoutWorkerInvocation() {
  testWidgets('native credential prompt cancellation never invokes worker', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 900);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    var workerInvocations = 0;
    var promptInvocations = 0;
    bool? requestedConfirmation;
    bool? requestedAllowEmpty;
    int? requestedMinimumUnicodeScalars;
    await _pumpKeyFilePage(
      tester,
      credentialPrompt:
          ({
            required confirmation,
            required allowEmpty,
            required minimumUnicodeScalars,
          }) async {
            promptInvocations += 1;
            requestedConfirmation = confirmation;
            requestedAllowEmpty = allowEmpty;
            requestedMinimumUnicodeScalars = minimumUnicodeScalars;
            return const NativeCryptoCredentialResult.cancelled();
          },
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            throw StateError('worker must not run');
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester);

    expect(promptInvocations, 1);
    expect(requestedConfirmation, isFalse);
    expect(requestedAllowEmpty, isFalse);
    expect(requestedMinimumUnicodeScalars, 1);
    expect(workerInvocations, 0);
    expect(
      find.byKey(
        const ValueKey<String>('crypto_keyfile_native_credential_notice'),
      ),
      findsOneWidget,
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerAcceptedNativeCredentialIsForwardedOpaquelyAndDisposed() {
  testWidgets('accepted native credential is forwarded opaquely and disposed', (
    tester,
  ) async {
    var workerInvocations = 0;
    var promptInvocations = 0;
    ToolboxCryptoStrength? receivedStrength;
    final promptedCredential = createNativeTestCredential(_strongPassphrase);
    addTearDown(promptedCredential.dispose);
    expect(
      promptedCredential.utf8Length,
      utf8.encode(_strongPassphrase).length,
    );
    expect(
      promptedCredential.unicodeScalarLength,
      _strongPassphrase.runes.length,
    );
    CryptoNativeCredentialHandle? receivedCredential;
    int? receivedNativeHandle;
    final sensitiveResult = Uint8List.fromList(
      List<int>.filled(ToolboxCryptoService.minKeyFileBytes, 0x5a),
    );
    await _pumpKeyFilePage(
      tester,
      credentialPrompt:
          ({
            required confirmation,
            required allowEmpty,
            required minimumUnicodeScalars,
          }) async {
            promptInvocations += 1;
            return NativeCryptoCredentialResult.accepted(promptedCredential);
          },
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            receivedStrength = strength;
            receivedCredential = credential;
            receivedNativeHandle = credential.handleForNativePlatformUse;
            return _result(sensitiveResult);
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester);

    expect(promptInvocations, 1);
    expect(receivedNativeHandle, greaterThan(0));
    expect(
      workerInvocations,
      1,
      reason: tester
          .widgetList<Text>(find.byType(Text))
          .map((widget) => widget.data)
          .whereType<String>()
          .join(' | '),
    );
    expect(receivedStrength, ToolboxCryptoStrength.standard);
    expect(receivedCredential, same(promptedCredential));
    expect(
      () => promptedCredential.handleForNativePlatformUse,
      throwsStateError,
      reason: 'the page owns and destroys the accepted credential handle',
    );
    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pumpAndSettle();
    expect(sensitiveResult, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerWeakSaltWarnsButRemainsExplicitlyUsable() {
  testWidgets('weak salt warns but remains explicitly usable', (tester) async {
    var workerInvocations = 0;
    await _pumpKeyFilePage(
      tester,
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            throw StateError('worker must not run after cancellation');
          },
    );
    await _enterDerivationInputs(tester, salt: 'aaaaaaaaaaaaaaaa');
    await _invokeDerive(tester);

    expect(
      find.byKey(
        const ValueKey<String>('crypto_keyfile_derivation_risk_dialog'),
      ),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(
        const ValueKey<String>('crypto_keyfile_derivation_risk_cancel'),
      ),
    );
    await tester.pumpAndSettle();
    expect(workerInvocations, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerExtremeKDFIsWarnedAndPassedThroughWithoutDowngrade() {
  testWidgets('Extreme KDF is warned and passed through without downgrade', (
    tester,
  ) async {
    var workerInvocations = 0;
    ToolboxCryptoStrength? receivedStrength;
    final resultBytes = Uint8List(ToolboxCryptoService.minKeyFileBytes);
    await _pumpKeyFilePage(
      tester,
      strength: ToolboxCryptoStrength.extreme,
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            receivedStrength = strength;
            return _result(resultBytes);
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester);
    expect(workerInvocations, 0);
    await tester.tap(
      find.byKey(
        const ValueKey<String>('crypto_keyfile_derivation_risk_continue'),
      ),
    );
    await tester.pumpAndSettle();

    expect(workerInvocations, 1);
    expect(receivedStrength, ToolboxCryptoStrength.extreme);
    expect(tester.takeException(), isNull);
  });
}

void _registerFileCryptoAndKeyFilesShareOneMemoryHardLane() {
  testWidgets('File Crypto and Key Files share one memory-hard lane', (
    tester,
  ) async {
    final controller = _admissionController(cpuSlots: 2);
    final fileStarted = Completer<void>();
    final releaseFile = Completer<void>();
    final fileOperation = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: buildFileCryptoWorkSpecForTesting(
        operationId: 'cross-module-file',
        strength: ToolboxCryptoStrength.standard,
        sourceLength: 1024,
        memoryFallback: false,
      ),
      operation: () async {
        fileStarted.complete();
        await releaseFile.future;
      },
    );
    await fileStarted.future;
    var keyFileWorkerInvocations = 0;
    await _pumpKeyFilePage(
      tester,
      controller: controller,
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            keyFileWorkerInvocations += 1;
            return _result(Uint8List(length));
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester, queued: true);

    expect(controller.memoryHardLanesInUse, 1);
    expect(controller.queuedCount, 1);
    expect(keyFileWorkerInvocations, 0);
    releaseFile.complete();
    await fileOperation;
    await tester.pumpAndSettle();

    expect(keyFileWorkerInvocations, 1);
    expect(controller.queuedCount, 0);
    expect(controller.runningCount, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerQueuedLifecycleCancellationInvokesWorkerZeroTimes() {
  testWidgets('queued lifecycle cancellation invokes worker zero times', (
    tester,
  ) async {
    final controller = _admissionController();
    final blockerStarted = Completer<void>();
    final releaseBlocker = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: const ToolboxSecurityWorkSpec(
        operationId: 'test-blocker',
        estimatedAdditionalPeakBytes: 1,
        memoryHardBytes: 0,
        cpuSlots: 1,
      ),
      body: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;
    var workerInvocations = 0;
    await _pumpKeyFilePage(
      tester,
      controller: controller,
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerInvocations += 1;
            return _result(Uint8List(length));
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    await _invokeDerive(tester, queued: true);
    expect(controller.queuedCount, 1);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pumpAndSettle();
    expect(controller.queuedCount, 0);
    expect(workerInvocations, 0);

    releaseBlocker.complete();
    await blocker;
    expect(controller.runningCount, 0);
    expect(tester.takeException(), isNull);
  });
}

void _registerRunningLifecycleCancellationWipesTheLateResult() {
  testWidgets('running lifecycle cancellation wipes the late result', (
    tester,
  ) async {
    final workerStarted = Completer<void>();
    final releaseWorker = Completer<void>();
    final lateBytes = Uint8List.fromList(
      List<int>.filled(ToolboxCryptoService.minKeyFileBytes, 0x6b),
    );
    await _pumpKeyFilePage(
      tester,
      worker:
          ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async {
            workerStarted.complete();
            await releaseWorker.future;
            return _result(lateBytes);
          },
    );
    await _enterDerivationInputs(tester, salt: _strongSalt);
    final action = find.byKey(
      const ValueKey<String>('crypto_keyfile_derive_button'),
    );
    tester.widget<FilledButton>(action).onPressed!();
    await tester.pump();
    await workerStarted.future;

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.hidden);
    await tester.pump();
    releaseWorker.complete();
    await tester.pumpAndSettle();

    expect(lateBytes, everyElement(0));
    expect(tester.takeException(), isNull);
  });
}

void _registerGeneratorReturnsIndependentCanonical128BitSalts() {
  test('generator returns independent canonical 128-bit salts', () {
    final first = ToolboxCryptoService.generateDerivationSaltText();
    final second = ToolboxCryptoService.generateDerivationSaltText();
    expect(first, matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
    expect(second, matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
    expect(base64Url.decode('$first==').length, 16);
    expect(base64Url.decode('$second==').length, 16);
    expect(second, isNot(first));
    expect(isWeakKeyFileDerivationSaltForTesting(first), isFalse);
  });
}

void _registerPageNoLongerStartsWithASharedFixedDerivationSalt() {
  testWidgets('page no longer starts with a shared fixed derivation salt', (
    tester,
  ) async {
    await _pumpKeyFilePage(
      tester,
      worker: ({
        required credential,
        required length,
        required strength,
        required saltText,
      }) async => _result(Uint8List(length)),
    );
    final salt = tester
        .widget<TextField>(
          find.byKey(const ValueKey<String>('crypto_keyfile_salt_field')),
        )
        .controller!
        .text;
    expect(salt, isNot('cipher_vault_keyfile_derived_v1'));
    expect(salt, matches(RegExp(r'^[A-Za-z0-9_-]{22}$')));
  });
}

void _registerTestingSeamCannotWidenTheProductionOutputCap() {
  test('testing seam cannot widen the production output cap', () {
    expect(
      () => buildKeyFileManagerPageForTesting(
        confirmedLength: ToolboxCryptoService.maxKeyFileBytes + 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerShortRandomKeyFilesRequireExplicitUnchangedApproval() {
  testWidgets('short random key files require explicit unchanged approval', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: buildKeyFileManagerPageForTesting(
          skipExport: true,
          admissionController: _admissionController(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final lengthField = find.byKey(
      const ValueKey<String>('crypto_keyfile_length_field'),
    );
    await tester.enterText(lengthField, '32');
    final randomButton = find.byKey(
      const ValueKey<String>('crypto_keyfile_random_button'),
    );
    await tester.ensureVisible(randomButton);
    await tester.pumpAndSettle();
    await tester.tap(randomButton);
    await tester.pumpAndSettle();
    await tester.pumpAndSettle();

    final riskDialog = find.byKey(
      const ValueKey<String>('crypto_keyfile_length_risk_dialog'),
    );
    expect(riskDialog, findsOneWidget);
    expect(
      tester
          .getSize(
            find.byKey(
              const ValueKey<String>('crypto_keyfile_length_risk_cancel'),
            ),
          )
          .height,
      greaterThanOrEqualTo(48),
    );
    expect(
      tester
          .getSize(
            find.byKey(
              const ValueKey<String>('crypto_keyfile_length_risk_continue'),
            ),
          )
          .height,
      greaterThanOrEqualTo(48),
    );
    await tester.binding.handlePopRoute();
    await tester.pumpAndSettle();
    expect(riskDialog, findsOneWidget);
    expect(
      find.byKey(const ValueKey<String>('crypto_keyfile_export_button')),
      findsNothing,
    );

    await tester.tap(
      find.byKey(const ValueKey<String>('crypto_keyfile_length_risk_continue')),
    );
    await tester.pump();
    // Let the production random-generation isolate return before asking
    // pumpAndSettle to wait for the busy indicator to disappear.
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 250)),
    );
    await tester.pump();
    await tester.pumpAndSettle();

    expect(tester.widget<TextField>(lengthField).controller!.text, '32');
    expect(
      find.byKey(const ValueKey<String>('crypto_keyfile_export_button')),
      findsOneWidget,
      reason: tester
          .widgetList<Text>(find.byType(Text))
          .map((widget) => widget.data)
          .whereType<String>()
          .join(' | '),
    );
    expect(tester.takeException(), isNull);
  });
}

void _registerRouteOwnsItsControllerThroughReverseTransition() {
  testWidgets('route owns its controller through reverse transition', (
    tester,
  ) async {
    final resultBytes = Uint8List(ToolboxCryptoService.minKeyFileBytes);
    await tester.pumpWidget(
      MaterialApp(
        home: buildKeyFileManagerPageForTesting(
          deriveWorker: ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async => _result(resultBytes),
          initiallyPassphraseMode: true,
          skipExport: true,
          admissionController: _admissionController(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    await _enterDerivationInputs(tester, salt: _strongSalt);
    final derive = find.byKey(
      const ValueKey<String>('crypto_keyfile_derive_button'),
    );
    tester.widget<FilledButton>(derive).onPressed!();
    await tester.pumpAndSettle();
    expect(
      find.byKey(const ValueKey<String>('crypto_keyfile_length_dialog')),
      findsNothing,
    );

    await tester.pump();
    await tester.pump(const Duration(milliseconds: 100));
    expect(tester.takeException(), isNull);
    await tester.pumpAndSettle();
    expect(tester.takeException(), isNull);
  });
}

void _registerAttackerSizedNumericInputIsNotCopiedOrClamped() {
  testWidgets('attacker-sized numeric input is not copied or clamped', (
    tester,
  ) async {
    await tester.pumpWidget(
      MaterialApp(
        home: buildKeyFileManagerPageForTesting(
          deriveWorker: ({
            required credential,
            required length,
            required strength,
            required saltText,
          }) async => _result(Uint8List(length)),
          initiallyPassphraseMode: true,
          skipExport: true,
          admissionController: _admissionController(),
        ),
      ),
    );
    await tester.pumpAndSettle();
    final pageLength = find.byKey(
      const ValueKey<String>('crypto_keyfile_length_field'),
    );
    final hostile = List<String>.filled(4096, '9').join();
    await tester.enterText(pageLength, hostile);
    final derive = find.byKey(
      const ValueKey<String>('crypto_keyfile_derive_button'),
    );
    tester.widget<FilledButton>(derive).onPressed!();
    await tester.pumpAndSettle();

    expect(
      find.byKey(const ValueKey('crypto_keyfile_length_dialog')),
      findsNothing,
    );
    final input = tester.widget<TextField>(pageLength);
    expect(input.controller!.text, hostile);
    expect(input.decoration!.errorText, isNotEmpty);
    expect(tester.takeException(), isNull);
  });
}
