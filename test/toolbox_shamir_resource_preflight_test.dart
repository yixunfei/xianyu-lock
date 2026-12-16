@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';
import 'dart:ui' as ui;

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/native_crypto_credential_coordinator.dart';
import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

final service = ToolboxCryptoExtraService();

void main() {
  setUpAll(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  setUp(() {
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{},
    });
  });
  tearDown(AppI18nCatalog.resetForTesting);

  group('Shamir service resource and canonical boundaries', () {
    _registerPreflightsExactUTF8SecretAndSaltLimits();

    _registerSaltedPasswordKDFRejectsRatherThanClampsInvalidWork();

    _registerRejectsWhitespaceAndNonCanonicalVss2Fields();

    _registerBoundsLineCountAndPredictedDecodedShareBytes();

    _registerLargeRecoveryObeysAByteWeightedCombinationBudget();
  });

  group('Shamir shared CPU admission', () {
    _registerResourceAdmissionErrorsUseStableRedactedLocalizationKeys();

    _registerSplitAndRecoverSpecsReserveOneCPUSlotAndNoHardMemoryLane();

    _registerShamirSharesTheGlobalCPUSlotWithOtherSecurityModules();

    _registerQueuedSplitCancellationConstructsZeroRequestAndInvokesZeroWorker();

    _registerViewFocusLossCancelsQueuedShamirBeforeMaterialization();

    _registerDisposeCancelsQueuedShamirBeforeMaterialization();

    _registerQueuedRecoverCancellationConstructsZeroShareListAndInvokesZeroWorker();

    _registerRunningSplitCancellationReleasesCPUOnlyAfterLateSharesAreWiped();

    _registerRunningRecoverCancellationReleasesCPUOnlyAfterLateSecretIsWiped();
  });

  group('Shamir widget hostile input', () {
    _registerTestingLimitsCanOnlyTightenProductionLimits();

    _registerSecretCap1PreservesInputAndNeverInvokesWorker();

    _registerExactSecretRequiresRiskConfirmationBeforeWorker();

    _registerLowThresholdCancellationPreservesTheExplicitChoice();

    _registerZeroLossToleranceShareCountRequiresConfirmation();

    _registerNumericHostilePasteIsNotDefaultedOrClamped();

    _registerSaltedPasswordAndSaltPreflightBeforeWorker();

    _registerRecoveryBoundsEachLineAndTotalLineCountBeforeWorker();

    _registerShamirInputsDisableIMELearningAndSmartRewriting();

    _registerShamirControlsAndRiskActionsRemain48dpAt375dp();
  });
}

void _registerPreflightsExactUTF8SecretAndSaltLimits() {
  test('preflights exact UTF-8 secret and public salt limits', () {
    final exactSecret = List<String>.filled(
      ToolboxCryptoExtraService.maxShamirSecretBytes ~/ 2,
      '\u00e9',
    ).join();
    expect(
      service.validateShamirSecretTextResource(exactSecret),
      ToolboxCryptoExtraService.maxShamirSecretBytes,
    );
    expect(
      () => service.validateShamirSecretTextResource('${exactSecret}a'),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );

    final exactSalt = List<String>.filled(
      ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes,
      's',
    ).join();
    expect(
      service.validateShamirSaltTextResource(exactSalt),
      ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes,
    );
    expect(
      () => service.validateShamirSaltTextResource('${exactSalt}s'),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerSaltedPasswordKDFRejectsRatherThanClampsInvalidWork() {
  test('salted password Argon2id enforces its salt and input bounds', () {
    final credential = createAutoDisposedNativeTestCredential(
      'long unique password',
    );
    expect(
      () => service.defineSaltedPassword(
        credential: credential,
        salt: 'short salt',
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    final oversizedCredential = createAutoDisposedNativeTestCredential(
      List<String>.filled(
        ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes + 1,
        'p',
      ).join(),
    );
    expect(
      () => service.defineSaltedPassword(
        credential: oversizedCredential,
        salt: 'unique random salt',
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerRejectsWhitespaceAndNonCanonicalVss2Fields() {
  test('rejects whitespace and non-canonical vss1 fields', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('12345678901234567890')),
      threshold: 3,
      shareCount: 5,
      random: math.Random(71),
    );
    final share = split.shares.first.text;
    final parts = share.split(':');

    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[' $share', ..._otherShares(split)],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          _rewriteShare(parts, threshold: '03'),
          ..._otherShares(split),
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          _rewriteShare(parts, setId: '${parts[1]}='),
          ..._otherShares(split),
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(parts[4].endsWith('='), isTrue);
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          _rewriteShare(
            parts,
            payload: parts[4].replaceFirst(RegExp(r'=+$'), ''),
          ),
          ..._otherShares(split),
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          '${share.substring(0, share.length - 16)}A${share.substring(share.length - 15)}',
          ..._otherShares(split),
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    _wipeSplit(split);
  });
}

void _registerBoundsLineCountAndPredictedDecodedShareBytes() {
  test('bounds line count and predicted decoded share bytes', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('resource boundaries')),
      threshold: 3,
      shareCount: 5,
      random: math.Random(72),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: List<String>.filled(
          ToolboxCryptoExtraService.maxShamirRecoveryInputLines + 1,
          split.shares.first.text,
        ),
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );

    final parts = split.shares.first.text.split(':');
    final overPredictedPayload = List<String>.filled(
      ToolboxCryptoExtraService.maxShamirSharePayloadCharacters,
      'A',
    ).join();
    final overPredicted = _rewriteShare(parts, payload: overPredictedPayload);
    expect(
      overPredicted.length,
      lessThanOrEqualTo(ToolboxCryptoExtraService.maxShamirShareTextCharacters),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[overPredicted, ..._otherShares(split)],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    _wipeSplit(split);
  });
}

void _registerLargeRecoveryObeysAByteWeightedCombinationBudget() {
  test('large recovery obeys a byte-weighted combination budget', () {
    final secret = Uint8List(ToolboxCryptoExtraService.maxShamirSecretBytes)
      ..fillRange(0, ToolboxCryptoExtraService.maxShamirSecretBytes, 0x61);
    final split = service.splitShamirSecret(
      secretBytes: secret,
      threshold: 5,
      shareCount: 10,
      random: math.Random(73),
    );
    secret.fillRange(0, secret.length, 0);
    final malicious = _tamperSharePayload(split.shares.first.text);
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          malicious,
          for (final share in split.shares.skip(1)) share.text,
        ],
      ),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          contains('Too many share combinations'),
        ),
      ),
    );
    _wipeSplit(split);
  });
}

void _registerResourceAdmissionErrorsUseStableRedactedLocalizationKeys() {
  test('resource admission errors use stable redacted localization keys', () {
    expect(
      shamirSecurityWorkErrorKeyForTesting(
        const ToolboxSecurityWorkResourceLimitException(
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
      'toolbox.crypto.otp.auth_error_resource',
    );
    expect(
      shamirSecurityWorkErrorKeyForTesting(
        const ToolboxSecurityWorkDuplicateOperationException(
          r'C:\private\vault\secret',
        ),
      ),
      'toolbox.crypto.error.operation_failed_redacted',
    );
    expect(
      shamirSecurityWorkErrorKeyForTesting(
        const ToolboxCryptoExtraException('closed validation outcome'),
      ),
      isNull,
    );
  });
}

void _registerSplitAndRecoverSpecsReserveOneCPUSlotAndNoHardMemoryLane() {
  test('salted split reserves the Argon2id hard-memory lane', () {
    final split = buildShamirSplitWorkSpecForTesting(
      operationId: 'shamir-spec-split',
      saltedPassword: false,
      primaryUtf8Bytes: ToolboxCryptoExtraService.maxShamirSecretBytes,
      saltUtf8Bytes: 0,
      shareCount: ToolboxCryptoExtraService.maxShamirShareCount,
    );
    final salted = buildShamirSplitWorkSpecForTesting(
      operationId: 'shamir-spec-salted',
      saltedPassword: true,
      primaryUtf8Bytes: ToolboxCryptoExtraService.maxShamirPasswordUtf8Bytes,
      saltUtf8Bytes: ToolboxCryptoExtraService.maxShamirSaltUtf8Bytes,
      shareCount: ToolboxCryptoExtraService.maxShamirShareCount,
    );
    final recover = buildShamirRecoverWorkSpecForTesting(
      operationId: 'shamir-spec-recover',
      inputCharacters:
          ToolboxCryptoExtraService.maxShamirRecoveryInputCharacters,
      lineCount: ToolboxCryptoExtraService.maxShamirRecoveryInputLines,
    );

    for (final spec in <ToolboxSecurityWorkSpec>[split, recover]) {
      expect(spec.memoryHardBytes, 0);
      expect(spec.cpuSlots, 1);
      expect(spec.estimatedAdditionalPeakBytes, lessThan(320 * 1024 * 1024));
    }
    expect(salted.memoryHardBytes, 64 * 1024 * 1024);
    expect(salted.cpuSlots, 1);
    expect(salted.estimatedAdditionalPeakBytes, lessThan(320 * 1024 * 1024));
    expect(
      split.estimatedAdditionalPeakBytes,
      greaterThanOrEqualTo(27 * 1024 * 1024),
    );
    expect(
      salted.estimatedAdditionalPeakBytes,
      greaterThanOrEqualTo(27 * 1024 * 1024),
    );
    expect(
      recover.estimatedAdditionalPeakBytes,
      greaterThanOrEqualTo(46 * 1024 * 1024),
    );
    expect(
      recover.estimatedAdditionalPeakBytes,
      greaterThan(split.estimatedAdditionalPeakBytes),
    );
  });
}

void _registerShamirSharesTheGlobalCPUSlotWithOtherSecurityModules() {
  test(
    'Shamir shares the global CPU slot with other security modules',
    () async {
      final controller = _shamirAdmissionController();
      final releaseOtherModule = Completer<void>();
      final otherModule = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'other-security-module',
          estimatedAdditionalPeakBytes: 1024,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () => releaseOtherModule.future,
      );
      await Future<void>.delayed(Duration.zero);

      var shamirStarted = false;
      final shamir = scheduleShamirSecurityWorkForTesting<int>(
        controller: controller,
        spec: buildShamirSplitWorkSpecForTesting(
          operationId: 'shamir-cross-module',
          saltedPassword: false,
          primaryUtf8Bytes: 32,
          saltUtf8Bytes: 0,
          shareCount: 5,
        ),
        cancellationToken: ToolboxSecurityWorkCancellationToken(),
        body: () {
          shamirStarted = true;
          return 7;
        },
      );

      expect(shamirStarted, isFalse);
      expect(controller.runningCount, 1);
      expect(controller.queuedCount, 1);
      releaseOtherModule.complete();
      await otherModule;
      expect(await shamir, 7);
      expect(shamirStarted, isTrue);
      _expectShamirAdmissionIdle(controller);
    },
  );
}

void
_registerQueuedSplitCancellationConstructsZeroRequestAndInvokesZeroWorker() {
  testWidgets(
    'queued split cancellation constructs zero request and invokes zero worker',
    (tester) async {
      final controller = _shamirAdmissionController();
      final blockerRelease = Completer<void>();
      final blocker = _blockShamirCpu(controller, blockerRelease);
      var materialized = 0;
      var workerInvocations = 0;
      await _pumpPage(
        tester,
        buildShamirToolPageForTesting(
          admissionController: controller,
          onSplitMaterialized: () => materialized += 1,
          splitWorker: _countingSplitWorker(() => workerInvocations += 1),
        ),
      );
      await _enter(
        tester,
        'crypto_shamir_secret_field',
        'correct horse battery staple',
      );
      await _tapAction(tester, settle: false);
      await tester.pump();

      expect(controller.queuedCount, 1);
      expect(materialized, 0);
      expect(workerInvocations, 0);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.queuedCount, 0);
      blockerRelease.complete();
      await blocker;
      await tester.pumpAndSettle();
      expect(materialized, 0);
      expect(workerInvocations, 0);
      _expectShamirAdmissionIdle(controller);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerViewFocusLossCancelsQueuedShamirBeforeMaterialization() {
  testWidgets('view-focus loss cancels queued Shamir before materialization', (
    tester,
  ) async {
    final controller = _shamirAdmissionController();
    final blockerRelease = Completer<void>();
    final blocker = _blockShamirCpu(controller, blockerRelease);
    var materialized = 0;
    var workerInvocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        admissionController: controller,
        onSplitMaterialized: () => materialized += 1,
        splitWorker: _countingSplitWorker(() => workerInvocations += 1),
      ),
    );
    await _enter(
      tester,
      'crypto_shamir_secret_field',
      'correct horse battery staple',
    );
    await _tapAction(tester, settle: false);
    await tester.pump();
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
    blockerRelease.complete();
    await blocker;
    await tester.pumpAndSettle();
    expect(materialized, 0);
    expect(workerInvocations, 0);
    _expectShamirAdmissionIdle(controller);
    tester.binding.handleViewFocusChanged(
      ui.ViewFocusEvent(
        viewId: tester.view.viewId,
        state: ui.ViewFocusState.focused,
        direction: ui.ViewFocusDirection.undefined,
      ),
    );
    await tester.pump();
    expect(tester.takeException(), isNull);
  });
}

void _registerDisposeCancelsQueuedShamirBeforeMaterialization() {
  testWidgets('dispose cancels queued Shamir before materialization', (
    tester,
  ) async {
    final controller = _shamirAdmissionController();
    final blockerRelease = Completer<void>();
    final blocker = _blockShamirCpu(controller, blockerRelease);
    var materialized = 0;
    var workerInvocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        admissionController: controller,
        onSplitMaterialized: () => materialized += 1,
        splitWorker: _countingSplitWorker(() => workerInvocations += 1),
      ),
    );
    await _enter(
      tester,
      'crypto_shamir_secret_field',
      'correct horse battery staple',
    );
    await _tapAction(tester, settle: false);
    await tester.pump();
    expect(controller.queuedCount, 1);

    await tester.pumpWidget(const SizedBox.shrink());
    await tester.pump();
    expect(controller.queuedCount, 0);
    blockerRelease.complete();
    await blocker;
    await tester.pumpAndSettle();
    expect(materialized, 0);
    expect(workerInvocations, 0);
    _expectShamirAdmissionIdle(controller);
    expect(tester.takeException(), isNull);
  });
}

void
_registerQueuedRecoverCancellationConstructsZeroShareListAndInvokesZeroWorker() {
  testWidgets(
    'queued recover cancellation constructs zero share list and invokes zero worker',
    (tester) async {
      const input = 'vss1:a:2:1:A:0000000000000000';
      final controller = _shamirAdmissionController();
      final blockerRelease = Completer<void>();
      final blocker = _blockShamirCpu(controller, blockerRelease);
      var materialized = 0;
      var workerInvocations = 0;
      await _pumpPage(
        tester,
        buildShamirToolPageForTesting(
          admissionController: controller,
          startInRecoverMode: true,
          onRecoverMaterialized: () => materialized += 1,
          recoverWorker: ({required List<String> shares}) async {
            workerInvocations += 1;
            return ToolboxCryptoShamirRecoverResult(
              threshold: 2,
              usedShares: 2,
              secretBytes: Uint8List.fromList(utf8.encode('unexpected')),
              setId: 'test',
            );
          },
        ),
      );
      await _enter(tester, 'crypto_shamir_shares_field', input);
      final enteredInput = tester
          .widget<TextField>(
            find.byKey(const ValueKey<String>('crypto_shamir_shares_field')),
          )
          .controller!
          .text;
      expect(
        parseShamirRecoveryInputResourceForTesting(enteredInput),
        hasLength(1),
      );
      await _tapAction(tester, settle: false);
      await tester.pump();

      expect(controller.queuedCount, 1);
      expect(materialized, 0);
      expect(workerInvocations, 0);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      expect(controller.queuedCount, 0);
      blockerRelease.complete();
      await blocker;
      await tester.pumpAndSettle();
      expect(materialized, 0);
      expect(workerInvocations, 0);
      _expectShamirAdmissionIdle(controller);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerRunningSplitCancellationReleasesCPUOnlyAfterLateSharesAreWiped() {
  testWidgets(
    'running split cancellation releases CPU only after late shares are wiped',
    (tester) async {
      final controller = _shamirAdmissionController();
      final workerStarted = Completer<void>();
      final workerResult = Completer<ToolboxCryptoShamirSplitResult>();
      ToolboxCryptoShamirSplitResult? produced;
      await _pumpPage(
        tester,
        buildShamirToolPageForTesting(
          admissionController: controller,
          splitWorker:
              ({
                required bool saltedPassword,
                required String secret,
                required CryptoNativeCredentialHandle? credential,
                required String salt,
                required int threshold,
                required int shareCount,
              }) {
                workerStarted.complete();
                return workerResult.future;
              },
        ),
      );
      await _enter(
        tester,
        'crypto_shamir_secret_field',
        'correct horse battery staple',
      );
      await _tapAction(tester, settle: false);
      for (var pump = 0; pump < 8 && !workerStarted.isCompleted; pump += 1) {
        await tester.pump();
      }
      expect(workerStarted.isCompleted, isTrue);
      expect(controller.runningCount, 1);

      var wipedBeforeSuccessor = false;
      var successorStarted = false;
      final successor = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'after-cancelled-shamir-split',
          estimatedAdditionalPeakBytes: 1024,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () {
          successorStarted = true;
          wipedBeforeSuccessor = produced!.shares.every(
            (share) => share.bytes.every((byte) => byte == 0),
          );
        },
      );
      expect(controller.queuedCount, 1);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      produced = ToolboxCryptoExtraService().splitShamirSecret(
        secretBytes: Uint8List.fromList(
          utf8.encode('correct horse battery staple'),
        ),
        threshold: 3,
        shareCount: 5,
        random: math.Random(83),
      );
      workerResult.complete(produced);
      for (var pump = 0; pump < 8 && !successorStarted; pump += 1) {
        await tester.pump();
      }
      expect(successorStarted, isTrue);
      await successor;
      await tester.pumpAndSettle();

      expect(wipedBeforeSuccessor, isTrue);
      _expectShamirAdmissionIdle(controller);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      _wipeSplit(produced);
      expect(tester.takeException(), isNull);
    },
  );
}

void
_registerRunningRecoverCancellationReleasesCPUOnlyAfterLateSecretIsWiped() {
  testWidgets(
    'running recover cancellation releases CPU only after late secret is wiped',
    (tester) async {
      const input = 'vss1:a:2:1:A:0000000000000000';
      final controller = _shamirAdmissionController();
      final workerStarted = Completer<void>();
      final workerResult = Completer<ToolboxCryptoShamirRecoverResult>();
      Uint8List? lateBytes;
      var materialized = false;
      expect(parseShamirRecoveryInputResourceForTesting(input), hasLength(1));
      await _pumpPage(
        tester,
        buildShamirToolPageForTesting(
          admissionController: controller,
          startInRecoverMode: true,
          onRecoverMaterialized: () => materialized = true,
          recoverWorker: ({required List<String> shares}) {
            workerStarted.complete();
            return workerResult.future;
          },
        ),
      );
      await _enter(tester, 'crypto_shamir_shares_field', input);
      final enteredRunningInput = tester
          .widget<TextField>(
            find.byKey(const ValueKey<String>('crypto_shamir_shares_field')),
          )
          .controller!
          .text;
      expect(
        parseShamirRecoveryInputResourceForTesting(enteredRunningInput),
        hasLength(1),
      );
      await _tapAction(tester, settle: false);
      for (var pump = 0; pump < 8 && !workerStarted.isCompleted; pump += 1) {
        await tester.pump();
      }
      expect(materialized, isTrue);
      expect(workerStarted.isCompleted, isTrue);
      expect(controller.runningCount, 1);

      var wipedBeforeSuccessor = false;
      var successorStarted = false;
      final successor = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'after-cancelled-shamir-recover',
          estimatedAdditionalPeakBytes: 1024,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () {
          successorStarted = true;
          wipedBeforeSuccessor = lateBytes!.every((byte) => byte == 0);
        },
      );
      expect(controller.queuedCount, 1);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
      await tester.pump();
      lateBytes = Uint8List.fromList(utf8.encode('late recover secret'));
      workerResult.complete(
        ToolboxCryptoShamirRecoverResult(
          threshold: 2,
          usedShares: 2,
          secretBytes: lateBytes,
          setId: 'test',
        ),
      );
      for (var pump = 0; pump < 8 && !successorStarted; pump += 1) {
        await tester.pump();
      }
      expect(successorStarted, isTrue);
      await successor;
      await tester.pumpAndSettle();

      expect(wipedBeforeSuccessor, isTrue);
      _expectShamirAdmissionIdle(controller);
      tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
      await tester.pump();
      expect(tester.takeException(), isNull);
    },
  );
}

void _registerTestingLimitsCanOnlyTightenProductionLimits() {
  test('testing limits can only tighten production limits', () {
    expect(
      () => buildShamirToolPageForTesting(
        secretUtf8Limit: ToolboxCryptoExtraService.maxShamirSecretBytes + 1,
      ),
      throwsArgumentError,
    );
    expect(
      () => buildShamirToolPageForTesting(
        shareLineLimit:
            ToolboxCryptoExtraService.maxShamirRecoveryInputLines + 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerSecretCap1PreservesInputAndNeverInvokesWorker() {
  testWidgets('secret cap+1 preserves input and never invokes worker', (
    tester,
  ) async {
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        secretUtf8Limit: 4,
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    await _enter(tester, 'crypto_shamir_secret_field', '\u00e9\u00e9a');
    await _tapAction(tester);

    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_secret_field', '\u00e9\u00e9a');
    expect(_action(tester).onPressed, isNotNull);
    expect(tester.takeException(), isNull);
  });
}

void _registerExactSecretRequiresRiskConfirmationBeforeWorker() {
  testWidgets('exact secret requires risk confirmation before worker', (
    tester,
  ) async {
    var invocations = 0;
    ToolboxCryptoShamirSplitResult? produced;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        secretUtf8Limit: 4,
        splitWorker:
            ({
              required bool saltedPassword,
              required String secret,
              required CryptoNativeCredentialHandle? credential,
              required String salt,
              required int threshold,
              required int shareCount,
            }) async {
              invocations += 1;
              produced = ToolboxCryptoExtraService().splitShamirSecret(
                secretBytes: utf8.encode(secret),
                threshold: threshold,
                shareCount: shareCount,
                random: math.Random(80),
              );
              return produced!;
            },
      ),
    );
    await _enter(tester, 'crypto_shamir_secret_field', '\u00e9\u00e9');
    await _tapAction(tester, settle: false);
    await tester.pumpAndSettle();
    expect(invocations, 0);
    expect(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_dialog')),
      findsOneWidget,
    );

    await tester.tap(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_continue')),
    );
    await tester.pumpAndSettle();
    expect(invocations, 1);
    expect(produced, isNotNull);
    for (final share in produced!.shares) {
      expect(share.bytes, everyElement(0));
    }
    expect(tester.takeException(), isNull);
  });
}

void _registerLowThresholdCancellationPreservesTheExplicitChoice() {
  testWidgets('low threshold cancellation preserves the explicit choice', (
    tester,
  ) async {
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    const secret = 'correct horse battery staple';
    await _enter(tester, 'crypto_shamir_secret_field', secret);
    await _enter(tester, 'crypto_shamir_threshold_field', '2');
    await _tapAction(tester, settle: false);
    await tester.pumpAndSettle();
    expect(invocations, 0);

    await tester.tap(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_edit')),
    );
    await tester.pumpAndSettle();
    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_secret_field', secret);
    _expectField(tester, 'crypto_shamir_threshold_field', '2');

    await _tapAction(tester, settle: false);
    await tester.pumpAndSettle();
    await tester.tap(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_continue')),
    );
    await tester.pumpAndSettle();
    expect(invocations, 1);
    expect(tester.takeException(), isNull);
  });
}

void _registerZeroLossToleranceShareCountRequiresConfirmation() {
  testWidgets('zero-loss-tolerance share count requires confirmation', (
    tester,
  ) async {
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    await _enter(
      tester,
      'crypto_shamir_secret_field',
      'correct horse battery staple',
    );
    await _enter(tester, 'crypto_shamir_threshold_field', '3');
    await _enter(tester, 'crypto_shamir_share_count_field', '3');
    await _tapAction(tester, settle: false);
    await tester.pumpAndSettle();
    expect(invocations, 0);
    expect(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_dialog')),
      findsOneWidget,
    );
    await tester.tap(
      find.byKey(const ValueKey<String>('crypto_shamir_risk_edit')),
    );
    await tester.pumpAndSettle();
    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_share_count_field', '3');
    expect(tester.takeException(), isNull);
  });
}

void _registerNumericHostilePasteIsNotDefaultedOrClamped() {
  testWidgets('numeric hostile paste is not defaulted or clamped', (
    tester,
  ) async {
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    await _enter(
      tester,
      'crypto_shamir_secret_field',
      'correct horse battery staple',
    );
    await _enter(tester, 'crypto_shamir_threshold_field', '999');
    await _tapAction(tester);
    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_threshold_field', '999');

    await _enter(tester, 'crypto_shamir_threshold_field', '3');
    await _enter(tester, 'crypto_shamir_share_count_field', '0000000000');
    await _tapAction(tester);
    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_share_count_field', '0000000000');
    expect(tester.takeException(), isNull);
  });
}

void _registerSaltedPasswordAndSaltPreflightBeforeWorker() {
  _registerShamirPublicSaltPreflightTest();
  _registerShamirCredentialCancellationTest();
  _registerShamirOpaqueCredentialTest();
  _registerShamirCredentialLimitTest();
}

void _registerShamirPublicSaltPreflightTest() {
  testWidgets('public salt preflight runs before native credential prompt', (
    tester,
  ) async {
    var invocations = 0;
    var prompts = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        startWithSaltedPassword: true,
        saltUtf8Limit: 16,
        credentialPrompt:
            ({
              required bool confirmation,
              required bool allowEmpty,
              required int minimumUnicodeScalars,
            }) async {
              prompts += 1;
              return const NativeCryptoCredentialResult.cancelled();
            },
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    expect(
      find.byKey(
        const ValueKey<String>('crypto_shamir_native_credential_notice'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_shamir_password_field')),
      findsNothing,
    );
    await _enter(tester, 'crypto_shamir_salt_field', 'sssssssssssssssss');
    await _tapAction(tester);
    expect(invocations, 0);
    expect(prompts, 0);
    _expectField(tester, 'crypto_shamir_salt_field', 'sssssssssssssssss');
    expect(tester.takeException(), isNull);
  });
}

void _registerShamirCredentialCancellationTest() {
  testWidgets('native credential cancellation invokes zero Shamir worker', (
    tester,
  ) async {
    var invocations = 0;
    bool? requestedConfirmation;
    bool? requestedAllowEmpty;
    int? requestedMinimumScalars;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        startWithSaltedPassword: true,
        credentialPrompt:
            ({
              required bool confirmation,
              required bool allowEmpty,
              required int minimumUnicodeScalars,
            }) async {
              requestedConfirmation = confirmation;
              requestedAllowEmpty = allowEmpty;
              requestedMinimumScalars = minimumUnicodeScalars;
              return const NativeCryptoCredentialResult.cancelled();
            },
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    await _enter(tester, 'crypto_shamir_salt_field', 'ssssssssssssssss');
    await _tapAction(tester);
    expect(invocations, 0);
    expect(requestedConfirmation, isFalse);
    expect(requestedAllowEmpty, isFalse);
    expect(requestedMinimumScalars, 1);
    expect(tester.takeException(), isNull);
  });
}

void _registerShamirOpaqueCredentialTest() {
  testWidgets('accepted native credential stays opaque and is disposed', (
    tester,
  ) async {
    final credential = createNativeTestCredential('Bounded-Passphrase-2026!');
    addTearDown(credential.dispose);
    CryptoNativeCredentialHandle? receivedCredential;
    int? activeHandleSeenByWorker;
    String? receivedSecret;
    String? receivedSalt;
    bool? receivedSaltedPassword;
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        startWithSaltedPassword: true,
        credentialPrompt: ({
          required bool confirmation,
          required bool allowEmpty,
          required int minimumUnicodeScalars,
        }) async => NativeCryptoCredentialResult.accepted(credential),
        splitWorker:
            ({
              required bool saltedPassword,
              required String secret,
              required CryptoNativeCredentialHandle? credential,
              required String salt,
              required int threshold,
              required int shareCount,
            }) async {
              invocations += 1;
              receivedCredential = credential;
              activeHandleSeenByWorker = credential?.handleForNativePlatformUse;
              receivedSecret = secret;
              receivedSalt = salt;
              receivedSaltedPassword = saltedPassword;
              return ToolboxCryptoExtraService().splitShamirSecret(
                secretBytes: utf8.encode('salted definition placeholder'),
                threshold: threshold,
                shareCount: shareCount,
                random: math.Random(91),
              );
            },
      ),
    );
    await _enter(tester, 'crypto_shamir_salt_field', 'ssssssssssssssss');
    await _tapAction(tester);
    expect(invocations, 1);
    expect(receivedCredential, same(credential));
    expect(activeHandleSeenByWorker, isNotNull);
    expect(receivedSecret, isEmpty);
    expect(receivedSalt, 'ssssssssssssssss');
    expect(receivedSaltedPassword, isTrue);
    expect(() => credential.handleForNativePlatformUse, throwsStateError);
    expect(tester.takeException(), isNull);
  });
}

void _registerShamirCredentialLimitTest() {
  testWidgets('page credential limit rejects and disposes before worker', (
    tester,
  ) async {
    final credential = createNativeTestCredential('1234567890123');
    addTearDown(credential.dispose);
    var invocations = 0;
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        startWithSaltedPassword: true,
        passwordUtf8Limit: 12,
        credentialPrompt: ({
          required bool confirmation,
          required bool allowEmpty,
          required int minimumUnicodeScalars,
        }) async => NativeCryptoCredentialResult.accepted(credential),
        splitWorker: _countingSplitWorker(() => invocations += 1),
      ),
    );
    await _enter(tester, 'crypto_shamir_salt_field', 'ssssssssssssssss');
    await _tapAction(tester);
    expect(invocations, 0);
    expect(() => credential.handleForNativePlatformUse, throwsStateError);
    expect(tester.takeException(), isNull);
  });
}

void _registerRecoveryBoundsEachLineAndTotalLineCountBeforeWorker() {
  testWidgets('recovery bounds each line and total line count before worker', (
    tester,
  ) async {
    var invocations = 0;
    Uint8List? resultBytes;
    const line = 'vss1:a:2:1:A:0000000000000000';
    expect(
      parseShamirRecoveryInputResourceForTesting(
        '$line\r\n$line',
        maximumLineCharacters: line.length,
        maximumLines: 2,
      ),
      <String>[line, line],
    );
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(
        startInRecoverMode: true,
        shareTextCharacterLimit: line.length,
        shareLineLimit: 2,
        recoverWorker: ({required List<String> shares}) async {
          invocations += 1;
          expect(shares, <String>[line, line]);
          resultBytes = Uint8List.fromList(utf8.encode('ok'));
          return ToolboxCryptoShamirRecoverResult(
            threshold: 2,
            usedShares: 2,
            secretBytes: resultBytes!,
            setId: 'test',
          );
        },
      ),
    );

    await _enter(tester, 'crypto_shamir_shares_field', '${line}a');
    await _tapAction(tester);
    expect(invocations, 0);
    _expectField(tester, 'crypto_shamir_shares_field', '${line}a');

    await _enter(tester, 'crypto_shamir_shares_field', '$line\n$line\n$line');
    await _tapAction(tester);
    expect(invocations, 0);

    await _enter(tester, 'crypto_shamir_shares_field', '$line\r\n$line');
    _expectField(tester, 'crypto_shamir_shares_field', '$line\r$line');
    await _tapAction(tester);
    expect(invocations, 1);
    expect(resultBytes, isNotNull);
    expect(find.text('ok'), findsNothing);
    final reveal = find.byKey(
      const ValueKey<String>('crypto_shamir_recover_reveal'),
    );
    await tester.ensureVisible(reveal);
    expect(tester.getSize(reveal).height, greaterThanOrEqualTo(48));
    tester.widget<OutlinedButton>(reveal).onPressed!();
    await tester.pump();
    expect(find.text('ok'), findsOneWidget);
    expect(tester.takeException(), isNull);

    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.inactive);
    await tester.pump();
    expect(resultBytes, everyElement(0));
    tester.binding.handleAppLifecycleStateChanged(AppLifecycleState.resumed);
    await tester.pump();
  });
}

void _registerShamirInputsDisableIMELearningAndSmartRewriting() {
  testWidgets('Shamir inputs disable IME learning and smart rewriting', (
    tester,
  ) async {
    await _pumpPage(tester, buildShamirToolPageForTesting());
    for (final key in <String>[
      'crypto_shamir_secret_field',
      'crypto_shamir_threshold_field',
      'crypto_shamir_share_count_field',
    ]) {
      _expectSecureInputFlags(tester, key);
    }

    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(startWithSaltedPassword: true),
    );
    _expectSecureInputFlags(tester, 'crypto_shamir_salt_field');
    expect(
      find.byKey(
        const ValueKey<String>('crypto_shamir_native_credential_notice'),
      ),
      findsOneWidget,
    );
    expect(
      find.byKey(const ValueKey<String>('crypto_shamir_password_field')),
      findsNothing,
    );

    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(startInRecoverMode: true),
    );
    _expectSecureInputFlags(tester, 'crypto_shamir_shares_field');
    expect(tester.takeException(), isNull);
  });
}

void _registerShamirControlsAndRiskActionsRemain48dpAt375dp() {
  testWidgets('Shamir controls and risk actions remain 48dp at 375dp', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    await _pumpPage(
      tester,
      buildShamirToolPageForTesting(splitWorker: _countingSplitWorker(() {})),
    );
    await _enter(tester, 'crypto_shamir_secret_field', 'short');
    final actionFinder = find.byKey(
      const ValueKey<String>('crypto_shamir_action_button'),
    );
    await tester.ensureVisible(actionFinder);
    expect(tester.getSize(actionFinder).height, greaterThanOrEqualTo(48));

    await tester.tap(actionFinder);
    await tester.pumpAndSettle();
    for (final key in <String>[
      'crypto_shamir_risk_edit',
      'crypto_shamir_risk_continue',
    ]) {
      final finder = find.byKey(ValueKey<String>(key));
      expect(tester.getSize(finder).height, greaterThanOrEqualTo(48));
      expect(tester.getRect(finder).left, greaterThanOrEqualTo(0));
      expect(tester.getRect(finder).right, lessThanOrEqualTo(375));
    }
    expect(tester.takeException(), isNull);
  });
}

List<String> _otherShares(ToolboxCryptoShamirSplitResult split) => <String>[
  split.shares[1].text,
  split.shares[2].text,
];

String _rewriteShare(
  List<String> original, {
  String? setId,
  String? threshold,
  String? index,
  String? payload,
}) {
  final activeSetId = setId ?? original[1];
  final activeThreshold = threshold ?? original[2];
  final activeIndex = index ?? original[3];
  final activePayload = payload ?? original[4];
  final prefix =
      'vss1:$activeSetId:$activeThreshold:$activeIndex:$activePayload';
  final fingerprint = crypto.sha256
      .convert(utf8.encode(prefix))
      .toString()
      .substring(0, 16);
  return '$prefix:$fingerprint';
}

String _tamperSharePayload(String shareText) {
  final parts = shareText.split(':');
  final bytes = base64Url.decode(parts[4]);
  bytes[0] ^= 0x01;
  final payload = base64UrlEncode(bytes);
  bytes.fillRange(0, bytes.length, 0);
  return _rewriteShare(parts, payload: payload);
}

void _wipeSplit(ToolboxCryptoShamirSplitResult split) {
  for (final share in split.shares) {
    share.bytes.fillRange(0, share.bytes.length, 0);
  }
}

ShamirSplitWorkerForTesting _countingSplitWorker(void Function() count) {
  return ({
    required bool saltedPassword,
    required String secret,
    required CryptoNativeCredentialHandle? credential,
    required String salt,
    required int threshold,
    required int shareCount,
  }) async {
    count();
    final sourceText = saltedPassword
        ? 'salted definition placeholder'
        : secret;
    return ToolboxCryptoExtraService().splitShamirSecret(
      secretBytes: utf8.encode(sourceText),
      threshold: threshold,
      shareCount: shareCount,
      random: math.Random(81),
    );
  };
}

ToolboxSecurityWorkAdmissionController _shamirAdmissionController({
  int transientBudgetBytes = 128 * 1024 * 1024,
  int cpuSlots = 1,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetBytes,
    memoryHardLaneCount: 1,
    totalCpuSlots: cpuSlots,
  );
}

Future<void> _blockShamirCpu(
  ToolboxSecurityWorkAdmissionController controller,
  Completer<void> release,
) {
  return controller.schedule<void>(
    spec: const ToolboxSecurityWorkSpec(
      operationId: 'shamir-test-cpu-blocker',
      estimatedAdditionalPeakBytes: 1024,
      memoryHardBytes: 0,
      cpuSlots: 1,
    ),
    body: () => release.future,
  );
}

void _expectShamirAdmissionIdle(
  ToolboxSecurityWorkAdmissionController controller,
) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}

Future<void> _pumpPage(WidgetTester tester, Widget page) async {
  await tester.pumpWidget(const SizedBox.shrink());
  await tester.pumpWidget(MaterialApp(home: page));
  await tester.pumpAndSettle();
}

Future<void> _enter(WidgetTester tester, String fieldKey, String value) async {
  final finder = find.byKey(ValueKey<String>(fieldKey));
  await tester.ensureVisible(finder);
  await tester.enterText(finder, value);
  await tester.pump();
}

Future<void> _tapAction(WidgetTester tester, {bool settle = true}) async {
  final finder = find.byKey(
    const ValueKey<String>('crypto_shamir_action_button'),
  );
  await tester.ensureVisible(finder);
  final onPressed = tester.widget<FilledButton>(finder).onPressed;
  expect(onPressed, isNotNull);
  onPressed!();
  if (settle) {
    await tester.pumpAndSettle();
  }
}

FilledButton _action(WidgetTester tester) => tester.widget<FilledButton>(
  find.byKey(const ValueKey<String>('crypto_shamir_action_button')),
);

void _expectField(WidgetTester tester, String key, String value) {
  final field = tester.widget<TextField>(find.byKey(ValueKey<String>(key)));
  expect(field.controller!.text, value);
}

void _expectSecureInputFlags(WidgetTester tester, String key) {
  final field = tester.widget<TextField>(find.byKey(ValueKey<String>(key)));
  expect(field.enableIMEPersonalizedLearning, isFalse, reason: key);
  expect(field.autocorrect, isFalse, reason: key);
  expect(field.enableSuggestions, isFalse, reason: key);
  expect(field.smartDashesType, SmartDashesType.disabled, reason: key);
  expect(field.smartQuotesType, SmartQuotesType.disabled, reason: key);
}
