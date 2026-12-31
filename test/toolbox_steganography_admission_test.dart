@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:image/image.dart' as img;

import 'support/native_credential_test_support.dart';
import 'support/steganography_ima_adpcm_wav_test_support.dart';
import 'support/steganography_wav_container_test_support.dart';

const int _mib = 1024 * 1024;

ToolboxSecurityWorkAdmissionController _controller({
  int transientMib = 384,
  int lanes = 1,
  int cpuSlots = 1,
}) {
  return ToolboxSecurityWorkAdmissionController(
    totalTransientBudgetBytes: transientMib * _mib,
    memoryHardLaneCount: lanes,
    totalCpuSlots: cpuSlots,
  );
}

ToolboxSecurityWorkSpec _laneSpec(String id, {int memoryMib = 64}) {
  return ToolboxSecurityWorkSpec(
    operationId: id,
    estimatedAdditionalPeakBytes: (memoryMib + 8) * _mib,
    memoryHardBytes: memoryMib * _mib,
    cpuSlots: 1,
  );
}

Uint8List _carrierPng() {
  final image = img.Image(width: 256, height: 256, numChannels: 4);
  for (var y = 0; y < image.height; y += 1) {
    for (var x = 0; x < image.width; x += 1) {
      image.setPixelRgba(
        x,
        y,
        (x * 13 + y * 3) & 0xff,
        (x * 7 + y * 11) & 0xff,
        (x * 5 + y * 17) & 0xff,
        255,
      );
    }
  }
  return Uint8List.fromList(img.encodePng(image));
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
  test('WAV admission accounts for decoded PCM before copying or decoding', () {
    final controller = _controller();
    ToolboxSecurityWorkSpec estimate(
      Uint8List source,
      StegoSecurityWorkStage stage,
    ) => buildStegoWorkSpecForTesting(
      operationId: 'wav-preflight',
      stage: stage,
      inputBytes: 0,
      carrierBytes: source.length,
      carrierSource: source,
    );
    final small = steganographyTestMakeImaAdpcmWav(
      channels: 1,
      sampleRate: 44100,
      sampleFrames: 505,
    ).bytes;
    final pcm = steganographyTestMakePcmWav(
      bitsPerSample: 16,
      sampleFrames: 6000,
    );
    // Only populate the descriptor. A full decode would allocate 413,696,044 bytes.
    const dataBytes = 100 * _mib;
    final large = Uint8List(60 + dataBytes)..setRange(0, 60, small);
    ByteData.sublistView(large)
      ..setUint32(4, large.length - 8, Endian.little)
      ..setUint32(48, 409600 * 505, Endian.little)
      ..setUint32(56, dataBytes, Endian.little);
    for (final stage in [
      StegoSecurityWorkStage.capacityCarrier,
      StegoSecurityWorkStage.transformCarrier,
    ]) {
      validateStegoPermanentFitForTesting(controller, [
        estimate(small, stage),
        estimate(pcm, stage),
      ]);
      final spec = estimate(large, stage);
      expect(
        spec.estimatedAdditionalPeakBytes,
        greaterThan(413696044 + 2 * large.length),
      );
      expect(
        () => validateStegoPermanentFitForTesting(controller, [spec]),
        throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
      );
    }
  });

  group('Stego staged KDF boundaries', () {
    _registerSingleWriteRevealRunsOneScryptInEachPreparedKDFStageOnly();

    _registerDualWriteUsesTwoPayloadAndTwoLocatorKDFStages();

    _registerTypedPayloadAuthenticationFailureSurvivesStegoWrapping();
  });

  group('Stego root admission and cancellation', () {
    _registerSingleLayerMobileExtremeRemainsInsideThe384MiBModel();

    _registerWebRetainedWorkspaceSumRejectsDualExtremeBeforeWorker();

    _registerRetainedPreparedPayloadsAreChargedToLaterKDFStages();

    _registerFingerprintCapacityAndHashUseCPUOnlyTransientAdmission();

    _register256MiBHashFailsBeforeCopyRequestOrWorker();

    _registerQueuedCPUOnlyCarrierWorkMakesNoPrePermitCopyRequestOrWorker();

    _registerRunningCPUOnlyCancelWipesOwnedInputBeforePermitRelease();

    _registerSharedMemoryHardLaneQueuesBehindAnotherCryptoModule();

    _registerQueuedCancelConstructsNoCopyRequestOrWorker();

    _registerRunningCancelHoldsPermitThroughLateResultWipe();

    _registerLargeCarrierLengthDescriptorRejectsWithWorkerZero();

    _registerOnlyStableAuthenticationFailuresEnterLocalThrottling();
  });
}

void _registerSingleWriteRevealRunsOneScryptInEachPreparedKDFStageOnly() {
  test(
    'single write/reveal runs one scrypt in each prepared KDF stage only',
    () {
      var scryptInvocations = 0;
      final service = ToolboxSteganographyService(
        cryptoService: ToolboxCryptoService(
          onArgon2idInvocation: () => scryptInvocations += 1,
        ),
      );
      final credential = createNativeTestCredential('single-stage-password');

      final payload = service.prepareTextPayload(
        text: 'single staged secret',
        encryption: ToolboxCryptoAlgorithm.aesGcm,
        credential: credential,
      );
      expect(scryptInvocations, 1);

      final writeLocator = service.deriveWriteLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        credential: credential,
        locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
        locatorStrength: ToolboxSteganographyLocatorStrength.standard,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
      );
      expect(scryptInvocations, 2);

      final embedded = service.embedPreparedSingle(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: _carrierPng(),
        payload: payload,
        locator: writeLocator,
        carrierProtectionMode:
            ToolboxSteganographyCarrierProtectionMode.deniable,
        allowCarrierOverwrite: true,
      );
      expect(scryptInvocations, 2, reason: 'carrier worker must not run KDF');

      final plan = service.inspectRevealLocator(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
      );
      expect(scryptInvocations, 2, reason: 'inspection must not run KDF');
      final coverLocator = service.deriveRevealLocator(
        plan: plan,
        credential: credential,
        hiddenLayer: false,
      );
      expect(scryptInvocations, 3);
      final hiddenLocator = service.deriveRevealLocator(
        plan: plan,
        credential: credential,
        hiddenLayer: true,
      );
      expect(scryptInvocations, 4);
      final prepared = service.extractPreparedReveal(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: embedded.bytes,
        plan: plan,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
      );
      expect(scryptInvocations, 4, reason: 'extract worker must not run KDF');
      final revealed = service.decryptPreparedText(
        prepared: prepared,
        credential: credential,
      );
      expect(revealed.text, 'single staged secret');
      expect(scryptInvocations, 5);

      payload.wipe();
      writeLocator.wipe();
      plan.wipe();
      coverLocator.wipe();
      hiddenLocator.wipe();
      prepared.wipe();
      embedded.bytes.fillRange(0, embedded.bytes.length, 0);
      credential.dispose();
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerDualWriteUsesTwoPayloadAndTwoLocatorKDFStages() {
  test('dual write uses two payload and two locator KDF stages', () {
    var scryptInvocations = 0;
    final service = ToolboxSteganographyService(
      cryptoService: ToolboxCryptoService(
        onArgon2idInvocation: () => scryptInvocations += 1,
      ),
    );
    final coverCredential = createNativeTestCredential('cover-stage-password');
    final hiddenCredential = createNativeTestCredential(
      'hidden-stage-password',
    );
    final coverPayload = service.prepareTextPayload(
      text: 'cover layer',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: coverCredential,
    );
    expect(scryptInvocations, 1);
    final hiddenPayload = service.prepareTextPayload(
      text: 'hidden layer',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: hiddenCredential,
    );
    expect(scryptInvocations, 2);
    final coverLocator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: coverCredential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    expect(scryptInvocations, 3);
    final hiddenLocator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: hiddenCredential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      coverLocator: coverLocator,
      hiddenLayer: true,
    );
    expect(scryptInvocations, 4);
    final embedded = service.embedPreparedDual(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: _carrierPng(),
      coverPayload: coverPayload,
      hiddenPayload: hiddenPayload,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    expect(
      scryptInvocations,
      4,
      reason: 'dual carrier worker must not run KDF',
    );

    coverPayload.wipe();
    hiddenPayload.wipe();
    coverLocator.wipe();
    hiddenLocator.wipe();
    embedded.bytes.fillRange(0, embedded.bytes.length, 0);
    coverCredential.dispose();
    hiddenCredential.dispose();
  }, timeout: const Timeout(Duration(minutes: 2)));
}

void _registerTypedPayloadAuthenticationFailureSurvivesStegoWrapping() {
  test('typed payload authentication failure survives Stego wrapping', () {
    final service = ToolboxSteganographyService();
    final correctCredential = createNativeTestCredential(
      'correct-auth-password',
    );
    final wrongCredential = createNativeTestCredential(
      'wrong-payload-password',
    );
    final payload = service.prepareTextPayload(
      text: 'authentication classification',
      encryption: ToolboxCryptoAlgorithm.aesGcm,
      credential: correctCredential,
    );
    final writeLocator = service.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: correctCredential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    final embedded = service.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: _carrierPng(),
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    final plan = service.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final coverLocator = service.deriveRevealLocator(
      plan: plan,
      credential: correctCredential,
      hiddenLayer: false,
    );
    final hiddenLocator = service.deriveRevealLocator(
      plan: plan,
      credential: correctCredential,
      hiddenLayer: true,
    );
    final prepared = service.extractPreparedReveal(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      plan: plan,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
    );

    expect(
      () => service.decryptPreparedText(
        prepared: prepared,
        credential: wrongCredential,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.authentication,
        ),
      ),
    );

    payload.wipe();
    writeLocator.wipe();
    plan.wipe();
    coverLocator.wipe();
    hiddenLocator.wipe();
    prepared.wipe();
    embedded.bytes.fillRange(0, embedded.bytes.length, 0);
    correctCredential.dispose();
    wrongCredential.dispose();
  }, timeout: const Timeout(Duration(minutes: 2)));
}

void _registerSingleLayerMobileExtremeRemainsInsideThe384MiBModel() {
  test('single-layer mobile Extreme remains inside the 384 MiB model', () {
    final spec = buildStegoWorkSpecForTesting(
      operationId: 'stego-mobile-extreme-single',
      stage: StegoSecurityWorkStage.payloadKdf,
      inputBytes: 4 * _mib,
      outputBytes: 6 * _mib,
      kdfMemoryBytes: ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
    );
    expect(spec.estimatedAdditionalPeakBytes, lessThan(384 * _mib));
    expect(
      () => validateStegoPermanentFitForTesting(
        _controller(),
        <ToolboxSecurityWorkSpec>[spec],
      ),
      returnsNormally,
    );
  });
}

void _registerWebRetainedWorkspaceSumRejectsDualExtremeBeforeWorker() {
  test('web retained-workspace sum rejects dual Extreme before worker', () {
    final controller = _controller(transientMib: 320);
    var workerStarts = 0;
    final impossibleLaterStage = buildStegoWorkSpecForTesting(
      operationId: 'stego-web-dual-extreme-stage-2',
      stage: StegoSecurityWorkStage.payloadKdf,
      inputBytes: 32,
      outputBytes: 4096,
      kdfMemoryBytes: ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
      retainedWebKdfBytes:
          ToolboxCryptoStrength.extreme.argon2WorkingMemoryBytes,
    );
    expect(() {
      validateStegoPermanentFitForTesting(controller, <ToolboxSecurityWorkSpec>[
        impossibleLaterStage,
      ]);
      workerStarts += 1;
    }, throwsA(isA<ToolboxSecurityWorkResourceLimitException>()));
    expect(workerStarts, 0);
    _expectIdle(controller);
  });
}

void _registerRetainedPreparedPayloadsAreChargedToLaterKDFStages() {
  test('retained prepared payloads are charged to later KDF stages', () {
    final controller = _controller(transientMib: 96);
    final withoutRetained = buildStegoWorkSpecForTesting(
      operationId: 'stego-locator-without-retained-payload',
      stage: StegoSecurityWorkStage.locatorKdf,
      inputBytes: 32,
      kdfMemoryBytes: ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    );
    final withRetained = buildStegoWorkSpecForTesting(
      operationId: 'stego-locator-with-retained-payload',
      stage: StegoSecurityWorkStage.locatorKdf,
      inputBytes: 32,
      kdfMemoryBytes: ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
      retainedPayloadBytes: 64 * _mib,
    );

    expect(
      withRetained.estimatedAdditionalPeakBytes -
          withoutRetained.estimatedAdditionalPeakBytes,
      64 * _mib,
    );
    expect(
      () => validateStegoPermanentFitForTesting(
        controller,
        <ToolboxSecurityWorkSpec>[withoutRetained],
      ),
      returnsNormally,
    );
    expect(
      () => validateStegoPermanentFitForTesting(
        controller,
        <ToolboxSecurityWorkSpec>[withRetained],
      ),
      throwsA(isA<ToolboxSecurityWorkResourceLimitException>()),
    );
    _expectIdle(controller);
  });
}

void _registerFingerprintCapacityAndHashUseCPUOnlyTransientAdmission() {
  test('fingerprint capacity and hash use CPU-only transient admission', () {
    final controller = _controller(lanes: 0);
    final fingerprint = buildStegoWorkSpecForTesting(
      operationId: 'stego-fingerprint-128m',
      stage: StegoSecurityWorkStage.fingerprintCarrier,
      inputBytes: 0,
      carrierBytes: 128 * _mib,
    );
    final capacity = buildStegoWorkSpecForTesting(
      operationId: 'stego-capacity-128m',
      stage: StegoSecurityWorkStage.capacityCarrier,
      inputBytes: 0,
      carrierBytes: 128 * _mib,
      decodedPixelBytes: ToolboxSteganographyService.maxImagePixels * 4,
    );
    final hash = buildStegoWorkSpecForTesting(
      operationId: 'stego-hash-128m',
      stage: StegoSecurityWorkStage.hashInput,
      inputBytes: 128 * _mib,
    );

    for (final spec in <ToolboxSecurityWorkSpec>[fingerprint, capacity, hash]) {
      expect(spec.memoryHardBytes, 0);
      expect(spec.cpuSlots, 1);
    }
    expect(
      fingerprint.estimatedAdditionalPeakBytes,
      lessThanOrEqualTo(384 * _mib),
    );
    expect(hash.estimatedAdditionalPeakBytes, lessThanOrEqualTo(384 * _mib));
    expect(
      capacity.estimatedAdditionalPeakBytes,
      256 * _mib +
          ToolboxSteganographyService.maxImagePixels * 4 * 3 +
          16 * _mib,
      reason:
          'two 128 MiB carrier copies + three decoded RGBA working sets + '
          '16 MiB reserve',
    );
    expect(capacity.estimatedAdditionalPeakBytes, greaterThan(384 * _mib));
    expect(
      () => validateStegoPermanentFitForTesting(
        controller,
        <ToolboxSecurityWorkSpec>[fingerprint, capacity, hash],
      ),
      throwsA(
        isA<ToolboxSecurityWorkResourceLimitException>().having(
          (error) => error.limit,
          'limit',
          ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
        ),
      ),
    );
    _expectIdle(controller);
  });
}

void _register256MiBHashFailsBeforeCopyRequestOrWorker() {
  test('256 MiB hash fails before copy request or worker', () {
    final controller = _controller();
    var copies = 0;
    var requests = 0;
    var workers = 0;
    final hash = buildStegoWorkSpecForTesting(
      operationId: 'stego-hash-256m',
      stage: StegoSecurityWorkStage.hashInput,
      inputBytes: 256 * _mib,
    );

    expect(() {
      validateStegoPermanentFitForTesting(controller, <ToolboxSecurityWorkSpec>[
        hash,
      ]);
      copies += 1;
      requests += 1;
      workers += 1;
    }, throwsA(isA<ToolboxSecurityWorkResourceLimitException>()));
    expect(copies, 0);
    expect(requests, 0);
    expect(workers, 0);
    _expectIdle(controller);
  });
}

void _registerQueuedCPUOnlyCarrierWorkMakesNoPrePermitCopyRequestOrWorker() {
  test(
    'queued CPU-only carrier work makes no pre-permit copy request or worker',
    () async {
      final controller = _controller(lanes: 0);
      final releaseBlocker = Completer<void>();
      final blockerStarted = Completer<void>();
      final cpuSpec = buildStegoWorkSpecForTesting(
        operationId: 'stego-cpu-only-target',
        stage: StegoSecurityWorkStage.fingerprintCarrier,
        inputBytes: 0,
        carrierBytes: _mib,
      );
      final blocker = controller.schedule<void>(
        spec: const ToolboxSecurityWorkSpec(
          operationId: 'stego-cpu-only-blocker',
          estimatedAdditionalPeakBytes: _mib,
          memoryHardBytes: 0,
          cpuSlots: 1,
        ),
        body: () async {
          blockerStarted.complete();
          await releaseBlocker.future;
        },
      );
      await blockerStarted.future;

      var copies = 0;
      var requests = 0;
      var workers = 0;
      final cancellation = ToolboxSecurityWorkCancellationToken();
      final queued = runStegoAdmittedStageForTesting<void>(
        controller: controller,
        spec: cpuSpec,
        cancellationToken: cancellation,
        body: () {
          copies += 1;
          requests += 1;
          workers += 1;
        },
      );
      cancellation.cancel();
      await expectLater(
        queued,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      expect(copies, 0);
      expect(requests, 0);
      expect(workers, 0);

      releaseBlocker.complete();
      await blocker;
      _expectIdle(controller);
    },
  );
}

void _registerRunningCPUOnlyCancelWipesOwnedInputBeforePermitRelease() {
  test(
    'running CPU-only cancel wipes owned input before permit release',
    () async {
      final controller = _controller(lanes: 0);
      final workerStarted = Completer<void>();
      final finishWorker = Completer<void>();
      final cancellation = ToolboxSecurityWorkCancellationToken();
      var ownedInputWiped = false;
      final cpuSpec = buildStegoWorkSpecForTesting(
        operationId: 'stego-cpu-only-running',
        stage: StegoSecurityWorkStage.hashInput,
        inputBytes: _mib,
      );
      final running = runStegoAdmittedStageForTesting<int>(
        controller: controller,
        spec: cpuSpec,
        cancellationToken: cancellation,
        body: () async {
          final ownedInput = Uint8List.fromList(<int>[9, 8, 7, 6]);
          workerStarted.complete();
          try {
            await finishWorker.future;
            return 1;
          } finally {
            ownedInput.fillRange(0, ownedInput.length, 0);
            ownedInputWiped = ownedInput.every((byte) => byte == 0);
          }
        },
      );
      await workerStarted.future;
      cancellation.cancel();

      var followerStarted = false;
      final follower = runStegoAdmittedStageForTesting<void>(
        controller: controller,
        spec: buildStegoWorkSpecForTesting(
          operationId: 'stego-cpu-only-follower',
          stage: StegoSecurityWorkStage.fingerprintCarrier,
          inputBytes: 0,
          carrierBytes: _mib,
        ),
        body: () {
          followerStarted = true;
        },
      );
      await Future<void>.delayed(Duration.zero);
      expect(followerStarted, isFalse);
      expect(controller.cpuSlotsInUse, 1);

      finishWorker.complete();
      await expectLater(
        running,
        throwsA(isA<ToolboxSecurityWorkCancelledException>()),
      );
      await follower;
      expect(ownedInputWiped, isTrue);
      expect(followerStarted, isTrue);
      _expectIdle(controller);
    },
  );
}

void _registerSharedMemoryHardLaneQueuesBehindAnotherCryptoModule() {
  test('shared memory-hard lane queues behind another crypto module', () async {
    final controller = _controller();
    final releaseFileCrypto = Completer<void>();
    final fileStarted = Completer<void>();
    final fileWork = controller.schedule<void>(
      spec: _laneSpec('file-crypto-shared-lane'),
      body: () async {
        fileStarted.complete();
        await releaseFileCrypto.future;
      },
    );
    await fileStarted.future;

    var stegoStarted = false;
    final stegoWork = runStegoAdmittedStageForTesting<void>(
      controller: controller,
      spec: _laneSpec('stego-shared-lane'),
      body: () {
        stegoStarted = true;
      },
    );
    await Future<void>.delayed(Duration.zero);
    expect(stegoStarted, isFalse);
    expect(controller.runningCount, 1);
    expect(controller.queuedCount, 1);

    releaseFileCrypto.complete();
    await Future.wait<void>(<Future<void>>[fileWork, stegoWork]);
    expect(stegoStarted, isTrue);
    _expectIdle(controller);
  });
}

void _registerQueuedCancelConstructsNoCopyRequestOrWorker() {
  test('queued cancel constructs no copy, request, or worker', () async {
    final controller = _controller();
    final releaseBlocker = Completer<void>();
    final blockerStarted = Completer<void>();
    final blocker = controller.schedule<void>(
      spec: _laneSpec('stego-queued-cancel-blocker'),
      body: () async {
        blockerStarted.complete();
        await releaseBlocker.future;
      },
    );
    await blockerStarted.future;

    var copies = 0;
    var requests = 0;
    var workers = 0;
    final cancellation = ToolboxSecurityWorkCancellationToken();
    final queued = runStegoAdmittedStageForTesting<void>(
      controller: controller,
      spec: _laneSpec('stego-queued-cancel-target'),
      cancellationToken: cancellation,
      body: () {
        copies += 1;
        requests += 1;
        workers += 1;
      },
    );
    cancellation.cancel();
    await expectLater(
      queued,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    expect(copies, 0);
    expect(requests, 0);
    expect(workers, 0);

    releaseBlocker.complete();
    await blocker;
    _expectIdle(controller);
  });
}

void _registerRunningCancelHoldsPermitThroughLateResultWipe() {
  test('running cancel holds permit through late-result wipe', () async {
    final controller = _controller();
    final workerStarted = Completer<void>();
    final finishWorker = Completer<Uint8List>();
    final cancellation = ToolboxSecurityWorkCancellationToken();
    var resultWasWiped = false;
    final running = runStegoAdmittedStageForTesting<Uint8List>(
      controller: controller,
      spec: _laneSpec('stego-running-cancel'),
      cancellationToken: cancellation,
      body: () {
        workerStarted.complete();
        return finishWorker.future;
      },
      disposeCancelledResult: (result) {
        result.fillRange(0, result.length, 0);
        resultWasWiped = result.every((byte) => byte == 0);
      },
    );
    await workerStarted.future;
    cancellation.cancel();

    var followerStarted = false;
    final follower = runStegoAdmittedStageForTesting<void>(
      controller: controller,
      spec: _laneSpec('stego-running-cancel-follower'),
      body: () {
        followerStarted = true;
      },
    );
    await Future<void>.delayed(Duration.zero);
    expect(followerStarted, isFalse);
    expect(controller.memoryHardLanesInUse, 1);

    finishWorker.complete(Uint8List.fromList(<int>[1, 2, 3, 4]));
    await expectLater(
      running,
      throwsA(isA<ToolboxSecurityWorkCancelledException>()),
    );
    await follower;
    expect(resultWasWiped, isTrue);
    expect(followerStarted, isTrue);
    _expectIdle(controller);
  });
}

void _registerLargeCarrierLengthDescriptorRejectsWithWorkerZero() {
  test('large carrier length descriptor rejects with worker zero', () {
    final controller = _controller();
    var carrierCopies = 0;
    var workers = 0;
    final spec = buildStegoWorkSpecForTesting(
      operationId: 'stego-128m-image-transform',
      stage: StegoSecurityWorkStage.transformCarrier,
      inputBytes: 4096,
      outputBytes: ToolboxSteganographyService.maxImageCarrierBytes,
      carrierBytes: ToolboxSteganographyService.maxImageCarrierBytes,
      decodedPixelBytes: ToolboxSteganographyService.maxImagePixels * 4,
    );
    expect(() {
      validateStegoPermanentFitForTesting(controller, <ToolboxSecurityWorkSpec>[
        spec,
      ]);
      carrierCopies += 1;
      workers += 1;
    }, throwsA(isA<ToolboxSecurityWorkResourceLimitException>()));
    expect(carrierCopies, 0);
    expect(workers, 0);
    _expectIdle(controller);
  });
}

void _registerOnlyStableAuthenticationFailuresEnterLocalThrottling() {
  test('only stable authentication failures enter local throttling', () {
    expect(
      shouldCountStegoDecodeFailureForTesting(
        const ToolboxSteganographyException(
          'Authentication failed.',
          code: ToolboxSteganographyErrorCode.authentication,
        ),
      ),
      isTrue,
    );
    expect(
      shouldCountStegoDecodeFailureForTesting(
        const ToolboxCryptoAuthenticationException(),
      ),
      isTrue,
    );
    for (final error in <Object>[
      const ToolboxSecurityWorkResourceLimitException(
        ToolboxSecurityWorkResourceLimit.transientMemoryBudget,
      ),
      const ToolboxSecurityWorkCancelledException(),
      const ToolboxSecurityWorkDuplicateOperationException('duplicate'),
      const ToolboxSteganographyException(
        'No payload.',
        code: ToolboxSteganographyErrorCode.noPayload,
      ),
      const ToolboxSteganographyException(
        'Invalid format.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      ),
      const FormatException('bad input'),
    ]) {
      expect(
        shouldCountStegoDecodeFailureForTesting(error),
        isFalse,
        reason: '$error must not trigger a destructive carrier lockout',
      );
    }
  });
}
