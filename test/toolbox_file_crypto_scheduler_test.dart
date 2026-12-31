import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/file_crypto_stream/file_crypto_stream_decryption.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

const int _mib = 1024 * 1024;

void main() {
  test(
    'plaintext is wiped even if the first post-decrypt checkpoint expires',
    () async {
      const limit = Duration(seconds: 5);
      var elapsed = Duration.zero;
      final budget = ToolboxCryptoOperationBudget.forTesting(
        maximumElapsed: limit,
        maximumAsyncWait: limit,
        elapsed: () => elapsed,
      );
      final writes = <int>[];
      for (final expired in [false, true]) {
        final chunk = Uint8List.fromList([1, 2, 3]);
        if (expired) elapsed = limit;
        final result = consumeFileCryptoPlainChunk(chunk, budget, (
          bytes,
        ) async {
          writes.addAll(bytes);
        });
        if (expired) {
          await expectLater(
            result,
            throwsA(isA<ToolboxCryptoResourceException>()),
          );
        } else {
          await result;
        }
        expect(chunk, [0, 0, 0]);
        expect(writes, [1, 2, 3]);
      }
    },
  );

  _registerFixedTargetMiBParserAcceptsOnlyInclusiveBoundaryValues();

  _registerFixedTargetMiBParserRejectsMalformedAndOutOfRangeInput();

  _registerRandomCoverParserAcceptsOnlyTheInclusive0128Range();

  _registerRandomCoverParserRejectsAmbiguousAndOutOfRangeInput();

  _registerDerivedKeyMaterialParserUsesTheInclusiveBitRange();

  _registerPassphraseAndConfirmationAreBoundedBeforeEqualityOrRisks();

  _registerOnlyStableAuthenticationFailuresCountTowardDestructiveAttempts();

  _registerFileAdmissionPreservesFIFOAndTheSingleMemoryHardLane();

  _registerQueuedBoundaryCancellationPerformsZeroCopyAndZeroWorkerWork();

  _registerRunningCancellationRetainsItsPermitThroughResultCleanup();

  _registerOperationExceptionsReleaseEveryAdmissionResource();

  _registerExtremeKDFRemainsExactAndFitsTheMobileNativeReservation();

  _registerNativeStreamingReservationNeverScalesWithFullFileLength();

  _registerMemoryFallbackReservesSixSourceCopiesAndFailsClosed();
}

void _registerFixedTargetMiBParserAcceptsOnlyInclusiveBoundaryValues() {
  test('fixed-target MiB parser accepts only inclusive boundary values', () {
    expect(parseFileCryptoFixedTargetMiBForTesting('1'), _mib);
    expect(
      parseFileCryptoFixedTargetMiBForTesting('384'),
      ToolboxCryptoService.maxEnvelopeBytes,
    );
    expect(
      parseFileCryptoFixedTargetMiBForTesting(' \t384\r\n'),
      ToolboxCryptoService.maxEnvelopeBytes,
    );
  });
}

void _registerFixedTargetMiBParserRejectsMalformedAndOutOfRangeInput() {
  test('fixed-target MiB parser rejects malformed and out-of-range input', () {
    for (final input in <String>[
      '',
      '   ',
      '0',
      '-1',
      '+1',
      '385',
      '01',
      '1.0',
      '1e2',
      '1 2',
      '1_0',
      '1 MiB',
      '\u0661',
      '999999999999999999999999999999999999999999999999999999999999',
    ]) {
      expect(
        parseFileCryptoFixedTargetMiBForTesting(input),
        isNull,
        reason: 'input ${input.runes.toList()} must be rejected',
      );
    }
  });
}

void _registerRandomCoverParserAcceptsOnlyTheInclusive0128Range() {
  test('random-cover parser accepts only the inclusive 0..128 range', () {
    expect(parseFileCryptoMaximumCoverChunksForTesting('0'), 0);
    expect(
      parseFileCryptoMaximumCoverChunksForTesting('128'),
      ToolboxCryptoFileStreamService.maxRandomCoverChunks,
    );
    expect(parseFileCryptoMaximumCoverChunksForTesting(' \t8\r\n'), 8);
  });
}

void _registerRandomCoverParserRejectsAmbiguousAndOutOfRangeInput() {
  test('random-cover parser rejects ambiguous and out-of-range input', () {
    for (final input in <String>[
      '',
      '   ',
      '-1',
      '+1',
      '129',
      '00',
      '01',
      '1.0',
      '1e1',
      '1 2',
      '1_0',
      '\u0661',
      '999999999999999999999999999999999999999999999999999999999999',
    ]) {
      expect(
        parseFileCryptoMaximumCoverChunksForTesting(input),
        isNull,
        reason: 'input ${input.runes.toList()} must be rejected',
      );
    }
  });
}

void _registerDerivedKeyMaterialParserUsesTheInclusiveBitRange() {
  test(
    'derived-material parser accepts exact bit counts from 128 through 4096',
    () {
      expect(parseFileCryptoDerivedKeyMaterialBitsForTesting('128'), 128);
      expect(parseFileCryptoDerivedKeyMaterialBitsForTesting('129'), 129);
      expect(parseFileCryptoDerivedKeyMaterialBitsForTesting('4096'), 4096);
      for (final input in <String>[
        '',
        '0',
        '7',
        '127',
        '4097',
        '-8',
        '+8',
        '08',
        '8.0',
        '\u0668',
      ]) {
        expect(
          parseFileCryptoDerivedKeyMaterialBitsForTesting(input),
          isNull,
          reason: 'input ${input.runes.toList()} must be rejected',
        );
      }
    },
  );
}

void _registerPassphraseAndConfirmationAreBoundedBeforeEqualityOrRisks() {
  test('credential confirmation equality remains native-only', () {
    final first = createAutoDisposedNativeTestCredential('bounded credential');
    final matching = createAutoDisposedNativeTestCredential(
      'bounded credential',
    );
    final different = createAutoDisposedNativeTestCredential(
      'different credential',
    );

    expect(
      validateFileCryptoEncryptPassphrasesForTesting(first, matching),
      isTrue,
    );
    expect(
      validateFileCryptoEncryptPassphrasesForTesting(first, different),
      isFalse,
    );
  });
}

void _registerOnlyStableAuthenticationFailuresCountTowardDestructiveAttempts() {
  test(
    'only stable authentication failures count toward destructive attempts',
    () {
      expect(
        shouldCountFileCryptoDecryptFailureForTesting(
          const ToolboxSecurityWorkResourceLimitException(
            ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
          ),
        ),
        isFalse,
      );
      expect(
        shouldCountFileCryptoDecryptFailureForTesting(
          const ToolboxSecurityWorkCancelledException(),
        ),
        isFalse,
      );
      expect(
        shouldCountFileCryptoDecryptFailureForTesting(
          const ToolboxSecurityWorkDuplicateOperationException('duplicate'),
        ),
        isFalse,
      );
      expect(
        shouldCountFileCryptoDecryptFailureForTesting(
          const ToolboxCryptoResourceException(
            ToolboxCryptoResourceError.operationTimeBudgetExceeded,
          ),
        ),
        isFalse,
      );
      expect(
        shouldCountFileCryptoDecryptFailureForTesting(
          const ToolboxCryptoAuthenticationException(),
        ),
        isTrue,
      );
      for (final error in <Object>[
        const ToolboxCryptoException(
          'Passphrase mismatch or payload is damaged.',
        ),
        const ToolboxCryptoException('Crypto envelope is invalid.'),
        const ToolboxCryptoException('Signature is invalid.'),
        StateError('file changed while it was read'),
        ArgumentError('invalid worker request'),
      ]) {
        expect(
          shouldCountFileCryptoDecryptFailureForTesting(error),
          isFalse,
          reason: '${error.runtimeType} is not an authentication failure',
        );
      }
    },
  );
}

void _registerFileAdmissionPreservesFIFOAndTheSingleMemoryHardLane() {
  test(
    'file admission preserves FIFO and the single memory-hard lane',
    () async {
      final controller = _controller(cpuSlots: 2);
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      final secondStarted = Completer<void>();
      final releaseSecond = Completer<void>();
      final thirdStarted = Completer<void>();
      final starts = <String>[];

      final first = scheduleFileCryptoOperationForTesting<String>(
        controller: controller,
        spec: _nativeSpec('file-first'),
        operation: () async {
          starts.add('first');
          firstStarted.complete();
          await releaseFirst.future;
          return 'first';
        },
      );
      await firstStarted.future;
      final second = scheduleFileCryptoOperationForTesting<String>(
        controller: controller,
        spec: _nativeSpec('file-second'),
        operation: () async {
          starts.add('second');
          secondStarted.complete();
          await releaseSecond.future;
          return 'second';
        },
      );
      final third = scheduleFileCryptoOperationForTesting<String>(
        controller: controller,
        spec: _nativeSpec('file-third'),
        operation: () {
          starts.add('third');
          thirdStarted.complete();
          return 'third';
        },
      );

      await Future<void>.delayed(Duration.zero);
      expect(starts, <String>['first']);
      expect(controller.queuedCount, 2);
      expect(controller.memoryHardLanesInUse, 1);

      releaseFirst.complete();
      expect(await first, 'first');
      await secondStarted.future;
      expect(starts, <String>['first', 'second']);
      expect(thirdStarted.isCompleted, isFalse);

      releaseSecond.complete();
      expect(await second, 'second');
      await thirdStarted.future;
      expect(await third, 'third');
      expect(starts, <String>['first', 'second', 'third']);
      _expectIdle(controller);
    },
  );
}

void _registerQueuedBoundaryCancellationPerformsZeroCopyAndZeroWorkerWork() {
  test(
    'queued boundary cancellation performs zero copy and zero worker work',
    () async {
      final controller = _controller();
      final firstStarted = Completer<void>();
      final releaseFirst = Completer<void>();
      final cancellationToken = ToolboxSecurityWorkCancellationToken();
      var sourceCopyInvocations = 0;
      var requestInvocations = 0;
      var workerInvocations = 0;

      final first = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: _nativeSpec('file-running'),
        operation: () async {
          firstStarted.complete();
          await releaseFirst.future;
        },
      );
      await firstStarted.future;
      final queued = scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: _nativeSpec('file-cancelled-before-admission'),
        cancellationToken: cancellationToken,
        operation: () async {
          sourceCopyInvocations += 1;
          requestInvocations += 1;
          workerInvocations += 1;
        },
      );
      final queuedExpectation = expectLater(
        queued,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      expect(controller.queuedCount, 1);

      // Lifecycle/epoch boundaries synchronously cancel this same token.
      cancellationToken.cancel();
      expect(controller.queuedCount, 0);
      await queuedExpectation;
      expect(sourceCopyInvocations, 0);
      expect(requestInvocations, 0);
      expect(workerInvocations, 0);
      expect(controller.runningCount, 1);

      releaseFirst.complete();
      await first;
      _expectIdle(controller);
    },
  );
}

void _registerRunningCancellationRetainsItsPermitThroughResultCleanup() {
  test(
    'running cancellation retains its permit through result cleanup',
    () async {
      final controller = _controller();
      final cancellationToken = ToolboxSecurityWorkCancellationToken();
      final workerStarted = Completer<void>();
      final releaseWorker = Completer<void>();
      final cleanupStarted = Completer<void>();
      final releaseCleanup = Completer<void>();
      final successorStarted = Completer<void>();
      var cleanupInvocations = 0;

      final cancelled = scheduleFileCryptoOperationForTesting<String>(
        controller: controller,
        spec: _nativeSpec('file-cancelled-while-running'),
        cancellationToken: cancellationToken,
        operation: () async {
          workerStarted.complete();
          await releaseWorker.future;
          return 'temporary-sensitive-result';
        },
        disposeCancelledResult: (result) async {
          expect(result, 'temporary-sensitive-result');
          cleanupInvocations += 1;
          cleanupStarted.complete();
          await releaseCleanup.future;
        },
      );
      await workerStarted.future;
      cancellationToken.cancel();
      final successor = scheduleFileCryptoOperationForTesting<int>(
        controller: controller,
        spec: _nativeSpec('file-after-running-cancel'),
        operation: () {
          successorStarted.complete();
          return 7;
        },
      );
      final cancelledExpectation = expectLater(
        cancelled,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );

      releaseWorker.complete();
      await cleanupStarted.future;
      expect(cleanupInvocations, 1);
      expect(successorStarted.isCompleted, isFalse);
      expect(controller.runningCount, 1);
      expect(controller.memoryHardLanesInUse, 1);

      releaseCleanup.complete();
      await cancelledExpectation;
      await successorStarted.future;
      expect(await successor, 7);
      _expectIdle(controller);
    },
  );
}

void _registerOperationExceptionsReleaseEveryAdmissionResource() {
  test('operation exceptions release every admission resource', () async {
    final controller = _controller();
    final failure = scheduleFileCryptoOperationForTesting<void>(
      controller: controller,
      spec: _nativeSpec('file-worker-failure'),
      operation: () => throw StateError('worker failed'),
    );
    final successor = scheduleFileCryptoOperationForTesting<int>(
      controller: controller,
      spec: _nativeSpec('file-after-worker-failure'),
      operation: () => 9,
    );

    await expectLater(failure, throwsStateError);
    expect(await successor, 9);
    _expectIdle(controller);
  });
}

void _registerExtremeKDFRemainsExactAndFitsTheMobileNativeReservation() {
  test(
    'Extreme KDF remains exact and fits the mobile native reservation',
    () async {
      const selectedStrength = ToolboxCryptoStrength.extreme;
      final spec = buildFileCryptoWorkSpecForTesting(
        operationId: 'file-extreme-native',
        strength: selectedStrength,
        sourceLength: ToolboxCryptoService.maxPlainBytes,
        memoryFallback: false,
      );

      expect(spec.memoryHardBytes, 256 * _mib);
      expect(spec.estimatedAdditionalPeakBytes, 272 * _mib);
      final controller = _controller(transientBudgetBytes: 384 * _mib);
      final observedStrength = await scheduleFileCryptoOperationForTesting(
        controller: controller,
        spec: spec,
        operation: () => selectedStrength,
      );
      expect(observedStrength, ToolboxCryptoStrength.extreme);
      _expectIdle(controller);
    },
  );
}

void _registerNativeStreamingReservationNeverScalesWithFullFileLength() {
  test('native streaming reservation never scales with full file length', () {
    final small = buildFileCryptoWorkSpecForTesting(
      operationId: 'file-native-small',
      strength: ToolboxCryptoStrength.standard,
      sourceLength: 1,
      memoryFallback: false,
      residentOutputBytes: 2 * _mib,
      keyFileBytes: 1 * _mib,
    );
    final maximum = buildFileCryptoWorkSpecForTesting(
      operationId: 'file-native-maximum',
      strength: ToolboxCryptoStrength.standard,
      sourceLength: ToolboxCryptoService.maxPlainBytes,
      memoryFallback: false,
      residentOutputBytes: 2 * _mib,
      keyFileBytes: 1 * _mib,
    );

    expect(
      maximum.estimatedAdditionalPeakBytes,
      small.estimatedAdditionalPeakBytes,
    );
    expect(maximum.estimatedAdditionalPeakBytes, 85 * _mib);
  });
}

void _registerMemoryFallbackReservesSixSourceCopiesAndFailsClosed() {
  test('memory fallback reserves six source copies and fails closed', () {
    final bounded = buildFileCryptoWorkSpecForTesting(
      operationId: 'file-memory-bounded',
      strength: ToolboxCryptoStrength.standard,
      sourceLength: 8 * _mib,
      memoryFallback: true,
      residentOutputBytes: 2 * _mib,
      keyFileBytes: 1 * _mib,
    );
    expect(bounded.memoryHardBytes, 64 * _mib);
    expect(bounded.estimatedAdditionalPeakBytes, 133 * _mib);

    final controller = _controller(transientBudgetBytes: 320 * _mib);
    final oversized = buildFileCryptoWorkSpecForTesting(
      operationId: 'file-memory-too-large',
      strength: ToolboxCryptoStrength.standard,
      sourceLength: 48 * _mib,
      memoryFallback: true,
    );
    var copyInvocations = 0;
    var workerInvocations = 0;

    expect(
      () => scheduleFileCryptoOperationForTesting<void>(
        controller: controller,
        spec: oversized,
        operation: () {
          copyInvocations += 1;
          workerInvocations += 1;
        },
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
    );
    expect(copyInvocations, 0);
    expect(workerInvocations, 0);
    _expectIdle(controller);
  });
}

ToolboxSecurityWorkAdmissionController _controller({
  int transientBudgetBytes = 384 * _mib,
  int cpuSlots = 1,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientBudgetBytes,
    memoryHardLaneCount: 1,
    totalCpuSlots: cpuSlots,
  );
}

ToolboxSecurityWorkSpec _nativeSpec(String operationId) {
  return buildFileCryptoWorkSpecForTesting(
    operationId: operationId,
    strength: ToolboxCryptoStrength.standard,
    sourceLength: 1,
    memoryFallback: false,
  );
}

void _expectIdle(ToolboxSecurityWorkAdmissionController controller) {
  expect(controller.queuedCount, 0);
  expect(controller.runningCount, 0);
  expect(controller.transientBytesInUse, 0);
  expect(controller.memoryHardBytesInUse, 0);
  expect(controller.memoryHardLanesInUse, 0);
  expect(controller.cpuSlotsInUse, 0);
}
