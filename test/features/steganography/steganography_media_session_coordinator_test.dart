import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/opaque_crypto_key.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testCapacityLifecycle();
  _testSuccessfulWrites();
  _testWriteFailureAndCancellation();
  _testProgressAndDeadlineFailure();
  _testCommitAndCleanupFailure();
  _testRevealLifecycle();
}

void _testCapacityLifecycle() {
  group('SteganographyMediaSessionCoordinator capacity', () {
    test(
      'returns capacity after progress validation and session close',
      () async {
        final backend = _FakeMediaBackend(writeReport: _embedReport());
        final progress = <SteganographyMediaProgress>[];

        final estimate = await SteganographyMediaSessionCoordinator()
            .estimateCapacity(
              request: _capacityRequest(),
              backend: backend,
              budget: _budget(),
              cancellation: SteganographyMediaCancellationController().token,
              onProgress: progress.add,
            );

        expect(estimate, same(backend.capacityEstimate));
        expect(progress, hasLength(3));
        expect(backend.receivedSource, same(_source));
        expect(
          backend.lastCapacitySession!.state,
          SteganographyMediaSessionState.closed,
        );
      },
    );

    test(
      'rejects inconsistent capacity identity, layout, and budget',
      () async {
        final invalidEstimates = <SteganographyCarrierCapacityEstimate>[
          _capacity(
            codecId: const SteganographyCarrierCodecId('wrong-capacity-codec'),
          ),
          _capacity(
            layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 15),
          ),
          _capacity(temporaryStorageBytes: 301),
        ];

        for (final invalidEstimate in invalidEstimates) {
          final backend = _FakeMediaBackend(
            writeReport: _embedReport(),
            capacityEstimate: invalidEstimate,
          );

          await expectLater(
            SteganographyMediaSessionCoordinator().estimateCapacity(
              request: _capacityRequest(),
              backend: backend,
              budget: _budget(),
              cancellation: SteganographyMediaCancellationController().token,
            ),
            throwsStateError,
          );
          expect(backend.lastCapacitySession!.closeTransitions, 1);
        }
      },
    );
  });
}

void _testSuccessfulWrites() {
  group('SteganographyMediaSessionCoordinator write success', () {
    test('commits embed only after the backend session closes', () async {
      final backend = _FakeMediaBackend(writeReport: _embedReport());
      late _FakeOutputPort outputPort;
      outputPort = _FakeOutputPort(
        onCommit: () {
          expect(
            backend.lastWriteSession!.state,
            SteganographyMediaSessionState.closed,
          );
        },
      );
      final progress = <SteganographyMediaProgress>[];

      final result = await SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
        onProgress: progress.add,
      );

      expect(result.output, 'committed-output');
      expect(result.report.operation, SteganographyMediaSessionOperation.embed);
      expect(outputPort.beginCalls, 1);
      expect(outputPort.transaction!.commitTransitions, 1);
      expect(outputPort.transaction!.rollbackTransitions, 0);
      expect(outputPort.transaction!.sink.writtenBytes, 120);
      expect(progress, hasLength(3));
      expect(backend.receivedSource, same(_source));
    });

    test('commits a sanitize report with its removed status', () async {
      final backend = _FakeMediaBackend(writeReport: _sanitizeReport());
      final outputPort = _FakeOutputPort();

      final result = await SteganographyMediaSessionCoordinator().sanitize(
        request: _sanitizeRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
      );

      expect(
        result.report.operation,
        SteganographyMediaSessionOperation.sanitize,
      );
      expect(result.report.removed, isTrue);
      expect(
        outputPort.lastRequest!.operation,
        SteganographyMediaSessionOperation.sanitize,
      );
      expect(
        outputPort.transaction!.state,
        SteganographyOutputTransactionState.committed,
      );
    });
  });
}

void _testWriteFailureAndCancellation() {
  group('SteganographyMediaSessionCoordinator write failure', () {
    _registerBackendFailureTest();
    _registerRunningCancellationTest();
    _registerPreCancellationTest();
    _registerInvalidWriteReportTest();
  });
}

void _registerBackendFailureTest() {
  test('rolls back and closes after backend failure', () async {
    final backend = _FakeMediaBackend(
      writeReport: _embedReport(),
      operationError: StateError('backend failed'),
    );
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
      ),
      throwsA(
        isA<StateError>().having(
          (error) => error.message,
          'message',
          'backend failed',
        ),
      ),
    );
    expect(outputPort.transaction!.commitTransitions, 0);
    expect(outputPort.transaction!.rollbackTransitions, 1);
    expect(backend.lastWriteSession!.closeTransitions, 1);
  });
}

void _registerRunningCancellationTest() {
  test('cancellation is idempotent and rolls back a running session', () async {
    final controller = SteganographyMediaCancellationController();
    final backend = _FakeMediaBackend(
      writeReport: _embedReport(),
      waitForCancellation: true,
    );
    final outputPort = _FakeOutputPort();
    final future = SteganographyMediaSessionCoordinator().embed(
      request: _embedRequest(),
      backend: backend,
      outputPort: outputPort,
      budget: _budget(),
      cancellation: controller.token,
    );
    await backend.opened.future;

    expect(controller.cancel(), isTrue);
    expect(controller.cancel(), isFalse);
    await expectLater(
      future,
      throwsA(isA<SteganographyMediaSessionCancelledException>()),
    );
    expect(backend.lastWriteSession!.cancelTransitions, 1);
    expect(backend.lastWriteSession!.closeTransitions, 1);
    expect(outputPort.transaction!.rollbackTransitions, 1);
    expect(outputPort.transaction!.commitTransitions, 0);
  });
}

void _registerPreCancellationTest() {
  test('pre-cancellation fails before opening temporary output', () async {
    final controller = SteganographyMediaCancellationController();
    controller.cancel();
    final backend = _FakeMediaBackend(writeReport: _embedReport());
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: controller.token,
      ),
      throwsA(isA<SteganographyMediaSessionCancelledException>()),
    );
    expect(outputPort.beginCalls, 0);
  });
}

void _registerInvalidWriteReportTest() {
  test('rejects an oversized or wrong-layout completion report', () async {
    final wrongCapacity = _capacity(
      layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 15),
    );
    final report = SteganographyMediaWriteReport.embed(
      codecId: _codecId,
      outputProfile: _profile,
      sourceBytes: 100,
      outputBytes: 201,
      detailCode: 'invalid-report',
      capacity: wrongCapacity,
    );
    final backend = _FakeMediaBackend(writeReport: report);
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
      ),
      throwsStateError,
    );
    expect(outputPort.transaction!.rollbackTransitions, 1);
  });
}

void _testProgressAndDeadlineFailure() {
  group('SteganographyMediaSessionCoordinator progress and deadline', () {
    _registerInvalidProgressTest();
    _registerProgressCallbackFailureTest();
    _registerActiveDeadlineTest();
    _registerExpiredBudgetTest();
  });
}

void _registerInvalidProgressTest() {
  test('invalid progress cancels and rolls back', () async {
    final backend = _FakeMediaBackend(
      writeReport: _embedReport(),
      progress: <SteganographyMediaProgress>[
        _progress(sequence: 2, completed: 1),
        _progress(sequence: 2, completed: 2),
      ],
      waitForCancellation: true,
    );
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
      ),
      throwsStateError,
    );
    expect(backend.lastWriteSession!.cancelTransitions, 1);
    expect(outputPort.transaction!.rollbackTransitions, 1);
  });
}

void _registerProgressCallbackFailureTest() {
  test('progress callback failure cancels and rolls back', () async {
    final backend = _FakeMediaBackend(
      writeReport: _embedReport(),
      waitForCancellation: true,
    );
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
        onProgress: (_) => throw StateError('progress consumer failed'),
      ),
      throwsA(
        isA<StateError>().having(
          (error) => error.message,
          'message',
          'progress consumer failed',
        ),
      ),
    );
    expect(backend.lastWriteSession!.cancelTransitions, 1);
    expect(outputPort.transaction!.rollbackTransitions, 1);
  });
}

void _registerActiveDeadlineTest() {
  test('active deadline cancels a backend that emits no progress', () async {
    final now = DateTime.now().microsecondsSinceEpoch;
    final backend = _FakeMediaBackend(
      writeReport: _embedReport(),
      progress: const <SteganographyMediaProgress>[],
      waitForCancellation: true,
    );
    final outputPort = _FakeOutputPort();

    await expectLater(
      SteganographyMediaSessionCoordinator().embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(deadlineEpochMicros: now + 50000),
        cancellation: SteganographyMediaCancellationController().token,
      ),
      throwsA(
        isA<SteganographyMediaSessionCancelledException>().having(
          (error) => error.detailCode,
          'detailCode',
          'media-session-deadline-expired',
        ),
      ),
    );
    expect(backend.lastWriteSession!.cancelTransitions, 1);
    expect(outputPort.transaction!.rollbackTransitions, 1);
  });
}

void _registerExpiredBudgetTest() {
  test('expired budget fails before a temporary output is opened', () async {
    final backend = _FakeMediaBackend(writeReport: _embedReport());
    final outputPort = _FakeOutputPort();
    final coordinator = SteganographyMediaSessionCoordinator(
      clockMicros: () => 1000,
    );

    await expectLater(
      coordinator.embed(
        request: _embedRequest(),
        backend: backend,
        outputPort: outputPort,
        budget: _budget(deadlineEpochMicros: 1000),
        cancellation: SteganographyMediaCancellationController().token,
      ),
      throwsA(isA<SteganographyMediaSessionCancelledException>()),
    );
    expect(outputPort.beginCalls, 0);
  });
}

void _testCommitAndCleanupFailure() {
  group('SteganographyMediaSessionCoordinator commit and cleanup', () {
    test('rolls back a failed commit', () async {
      final backend = _FakeMediaBackend(writeReport: _embedReport());
      final outputPort = _FakeOutputPort(failCommit: true);

      await expectLater(
        SteganographyMediaSessionCoordinator().embed(
          request: _embedRequest(),
          backend: backend,
          outputPort: outputPort,
          budget: _budget(),
          cancellation: SteganographyMediaCancellationController().token,
        ),
        throwsA(
          isA<StateError>().having(
            (error) => error.message,
            'message',
            'commit failed',
          ),
        ),
      );
      expect(outputPort.transaction!.commitAttempts, 1);
      expect(outputPort.transaction!.rollbackTransitions, 1);
    });

    test('reports rollback failure without hiding the primary error', () async {
      final backend = _FakeMediaBackend(
        writeReport: _embedReport(),
        operationError: StateError('primary backend failure'),
      );
      final outputPort = _FakeOutputPort(failRollback: true);

      await expectLater(
        SteganographyMediaSessionCoordinator().embed(
          request: _embedRequest(),
          backend: backend,
          outputPort: outputPort,
          budget: _budget(),
          cancellation: SteganographyMediaCancellationController().token,
        ),
        throwsA(
          isA<SteganographyMediaSessionCleanupException>()
              .having(
                (error) => (error.primaryError as StateError).message,
                'primaryError',
                'primary backend failure',
              )
              .having(
                (error) => (error.cleanupError as StateError).message,
                'cleanupError',
                'rollback failed',
              ),
        ),
      );
    });

    test('never commits when backend close fails', () async {
      final backend = _FakeMediaBackend(
        writeReport: _embedReport(),
        closeError: StateError('close failed'),
      );
      final outputPort = _FakeOutputPort();

      await expectLater(
        SteganographyMediaSessionCoordinator().embed(
          request: _embedRequest(),
          backend: backend,
          outputPort: outputPort,
          budget: _budget(),
          cancellation: SteganographyMediaCancellationController().token,
        ),
        throwsA(
          isA<SteganographyMediaSessionCleanupException>().having(
            (error) => (error.primaryError as StateError).message,
            'primaryError',
            'close failed',
          ),
        ),
      );
      expect(outputPort.transaction!.commitTransitions, 0);
      expect(outputPort.transaction!.rollbackTransitions, 1);
    });
  });
}

void _testRevealLifecycle() {
  group('SteganographyMediaSessionCoordinator reveal', () {
    test('returns prepared reveal only after closing its session', () async {
      final prepared = _preparedReveal();
      final backend = _FakeMediaBackend(
        writeReport: _embedReport(),
        revealOutcome: SteganographyCarrierRevealOutcome(
          codecId: _codecId,
          prepared: prepared,
          detailCode: 'test-reveal',
        ),
      );

      final outcome = await SteganographyMediaSessionCoordinator().reveal(
        request: _revealRequest(),
        backend: backend,
        budget: _budget(),
        cancellation: SteganographyMediaCancellationController().token,
      );

      expect(outcome.prepared, same(prepared));
      expect(
        backend.lastRevealSession!.state,
        SteganographyMediaSessionState.closed,
      );
      prepared.wipe();
    });

    test('wipes a reveal result from the wrong codec', () async {
      final prepared = _preparedReveal();
      final backend = _FakeMediaBackend(
        writeReport: _embedReport(),
        revealOutcome: SteganographyCarrierRevealOutcome(
          codecId: const SteganographyCarrierCodecId('wrong-codec'),
          prepared: prepared,
          detailCode: 'wrong-reveal',
        ),
      );

      await expectLater(
        SteganographyMediaSessionCoordinator().reveal(
          request: _revealRequest(),
          backend: backend,
          budget: _budget(),
          cancellation: SteganographyMediaCancellationController().token,
        ),
        throwsStateError,
      );
      expect(prepared.cryptoEnvelopeBytes, everyElement(0));
      expect(prepared.bindingSha256, everyElement(0));
    });
  });
}

const SteganographyCarrierCodecId _codecId = SteganographyCarrierCodecId(
  'streaming-video-test',
);
const _OpaqueMediaSource _source = _OpaqueMediaSource('opaque-source');

final SteganographyCarrierOutputProfile _profile =
    SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('streaming-mp4'),
      format: const SteganographyCarrierFormatId('mp4'),
      extension: 'mp4',
      encodingLabel: 'MP4/H.264/AAC',
      normalizesInput: true,
      lossy: true,
    );

SteganographyMediaSessionBudget _budget({int? deadlineEpochMicros}) {
  return SteganographyMediaSessionBudget(
    maxSourceBytes: 200,
    maxOutputBytes: 200,
    maxTemporaryBytes: 300,
    maxDecodedFrameBytes: 4096,
    maxInFlightFrames: 2,
    maxStructureEntries: 32,
    deadlineEpochMicros: deadlineEpochMicros,
  );
}

SteganographyCarrierProbeMatch _probe() {
  return SteganographyCarrierProbeMatch(
    codecId: _codecId,
    inspectedBytes: 32,
    inspectedStructureEntries: 8,
    metadata: SteganographyCarrierMetadata(
      mediaKind: ToolboxSteganographyMediaKind.video,
      detectedFormat: const SteganographyCarrierFormatId('mp4'),
      sourceBytes: 100,
    ),
    capabilities: SteganographyCarrierCapabilities(
      codecId: _codecId,
      mediaKind: ToolboxSteganographyMediaKind.video,
      operations:
          <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
            for (final operation in SteganographyCarrierOperation.values)
              operation: const SteganographyCarrierOperationSupport.supported(),
          },
      maxPayloadLayers: 2,
      signalDomain: const SteganographyCarrierSignalDomainId('video-qim'),
      robustness: SteganographyCarrierRobustness.definedTransformationMatrix,
      outputProfile: _profile,
    ),
  );
}

SteganographyCarrierEmbedRequest<_OpaqueMediaSource> _embedRequest() {
  return SteganographyCarrierEmbedRequest<_OpaqueMediaSource>.single(
    source: _source,
    probe: _probe(),
    payload: ToolboxSteganographyPreparedPayload.internal(
      payloadKind: ToolboxSteganographyPayloadKind.text,
      blockBytes: Uint8List(16),
      bindingSha256: Uint8List(32),
    ),
    locator: _locator(),
    protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    allowCarrierOverwrite: true,
  );
}

SteganographyCarrierCapacityRequest<_OpaqueMediaSource> _capacityRequest() {
  return SteganographyCarrierCapacityRequest<_OpaqueMediaSource>(
    source: _source,
    probe: _probe(),
    layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 16),
  );
}

SteganographyCarrierRevealRequest<_OpaqueMediaSource> _revealRequest() {
  return SteganographyCarrierRevealRequest<_OpaqueMediaSource>(
    source: _source,
    probe: _probe(),
    plan: _plan(),
    locator: _locator(reveal: true),
  );
}

SteganographyCarrierSanitizeRequest<_OpaqueMediaSource> _sanitizeRequest() {
  return SteganographyCarrierSanitizeRequest<_OpaqueMediaSource>(
    source: _source,
    probe: _probe(),
    plan: _plan(),
    locator: _locator(reveal: true),
  );
}

ToolboxSteganographyLocatorReadPlan _plan() {
  return ToolboxSteganographyLocatorReadPlan.internal(
    mediaKind: ToolboxSteganographyMediaKind.video,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    headerConfidence: ToolboxSteganographyHeaderConfidence.guarded,
    coverSalt: Uint8List(16),
    carrierSha256: Uint8List(32),
    revealDeadlineEpochMicros: 999999999999999,
    revealScanBytesConsumed: 0,
    revealPositionProbesConsumed: 0,
    revealCandidateRegionsConsumed: 0,
    bindingSha256: Uint8List(32),
  );
}

ToolboxSteganographyPreparedLocator _locator({bool reveal = false}) {
  return ToolboxSteganographyPreparedLocator.internal(
    mediaKind: ToolboxSteganographyMediaKind.video,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    coverSalt: Uint8List(16),
    derivationSalt: Uint8List(16),
    locatorKey: _TestKeyHandle(),
    keyProtection: CryptoNativeMemoryProtection.locked,
    workspaceProtection: CryptoNativeMemoryProtection.locked,
    hiddenLayer: false,
    revealDeadlineEpochMicros: reveal ? 999999999999999 : null,
    revealScanBytesConsumed: 0,
    revealPositionProbesConsumed: 0,
    revealCandidateRegionsConsumed: 0,
    bindingSha256: Uint8List(32),
  );
}

SteganographyCarrierCapacityEstimate _capacity({
  SteganographyCarrierPayloadLayout? layout,
  SteganographyCarrierCodecId codecId = _codecId,
  int temporaryStorageBytes = 300,
}) {
  return SteganographyCarrierCapacityEstimate(
    codecId: codecId,
    layout:
        layout ?? SteganographyCarrierPayloadLayout.single(primaryBytes: 16),
    primaryCapacityBytes: 1024,
    quality: SteganographyCarrierQualityEstimate(
      impact: SteganographyCarrierQualityImpact.transcoded,
      requiresReencode: true,
      disclosureCode: 'streaming-video-transcode',
    ),
    resources: SteganographyCarrierResourceEstimate(
      fullDecodeRequired: true,
      fullEncodeRequired: true,
      temporaryStorageBytes: temporaryStorageBytes,
    ),
  );
}

SteganographyMediaWriteReport _embedReport() {
  return SteganographyMediaWriteReport.embed(
    codecId: _codecId,
    outputProfile: _profile,
    sourceBytes: 100,
    outputBytes: 120,
    detailCode: 'streaming-embed-complete',
    capacity: _capacity(),
  );
}

SteganographyMediaWriteReport _sanitizeReport() {
  return SteganographyMediaWriteReport.sanitize(
    codecId: _codecId,
    outputProfile: _profile,
    sourceBytes: 100,
    outputBytes: 100,
    detailCode: 'streaming-sanitize-complete',
    removed: true,
  );
}

List<SteganographyMediaProgress> _normalProgress() {
  return <SteganographyMediaProgress>[
    _progress(sequence: 0, completed: 1),
    SteganographyMediaProgress(
      sequence: 1,
      phase: SteganographyMediaProgressPhase.encoding,
      completedUnits: 1,
      totalUnits: 2,
      processedBytes: 80,
      estimatedTotalBytes: 100,
      detailCode: 'encoding',
    ),
    SteganographyMediaProgress(
      sequence: 2,
      phase: SteganographyMediaProgressPhase.finalizing,
      completedUnits: 2,
      totalUnits: 2,
      processedBytes: 100,
      estimatedTotalBytes: 100,
      detailCode: 'finalizing',
    ),
  ];
}

SteganographyMediaProgress _progress({
  required int sequence,
  required int completed,
}) {
  return SteganographyMediaProgress(
    sequence: sequence,
    phase: SteganographyMediaProgressPhase.decoding,
    completedUnits: completed,
    totalUnits: 2,
    processedBytes: completed * 20,
    estimatedTotalBytes: 100,
    detailCode: 'decoding',
  );
}

ToolboxSteganographyPreparedReveal _preparedReveal() {
  return ToolboxSteganographyPreparedReveal.internal(
    payloadVersion: 1,
    payloadKind: ToolboxSteganographyPayloadKind.text,
    cryptoEnvelopeBytes: Uint8List.fromList(<int>[1, 2, 3]),
    fileName: null,
    mediaType: null,
    payloadBytes: 3,
    carrierDetail: 'streaming carrier',
    bindingSha256: Uint8List.fromList(List<int>.filled(32, 7)),
  );
}

final class _OpaqueMediaSource {
  const _OpaqueMediaSource(this.id);

  final String id;
}

final class _FakeSink {
  int writtenBytes = 0;
}

final class _FakeOutputPort
    implements SteganographyTransactionalOutputPort<_FakeSink, String> {
  _FakeOutputPort({
    this.failCommit = false,
    this.failRollback = false,
    this.onCommit,
  });

  final bool failCommit;
  final bool failRollback;
  final void Function()? onCommit;
  int beginCalls = 0;
  SteganographyOutputTransactionRequest? lastRequest;
  _FakeOutputTransaction? transaction;

  @override
  Future<SteganographyOutputTransaction<_FakeSink, String>> begin(
    SteganographyOutputTransactionRequest request,
  ) async {
    beginCalls += 1;
    lastRequest = request;
    final created = _FakeOutputTransaction(
      failCommit: failCommit,
      failRollback: failRollback,
      onCommit: onCommit,
    );
    transaction = created;
    return created;
  }
}

final class _FakeOutputTransaction
    implements SteganographyOutputTransaction<_FakeSink, String> {
  _FakeOutputTransaction({
    required this.failCommit,
    required this.failRollback,
    required this.onCommit,
  });

  final bool failCommit;
  final bool failRollback;
  final void Function()? onCommit;
  final _FakeSink sink = _FakeSink();
  int commitAttempts = 0;
  int commitTransitions = 0;
  int rollbackTransitions = 0;

  @override
  SteganographyOutputTransactionState state =
      SteganographyOutputTransactionState.open;

  @override
  late final SteganographyWritableOutput<_FakeSink> writable =
      SteganographyWritableOutput<_FakeSink>(sink);

  @override
  Future<String> commit() async {
    commitAttempts += 1;
    if (state == SteganographyOutputTransactionState.committed) {
      return 'committed-output';
    }
    if (state != SteganographyOutputTransactionState.open) {
      throw StateError('transaction is not open');
    }
    state = SteganographyOutputTransactionState.committing;
    onCommit?.call();
    if (failCommit) {
      state = SteganographyOutputTransactionState.open;
      throw StateError('commit failed');
    }
    state = SteganographyOutputTransactionState.committed;
    commitTransitions += 1;
    return 'committed-output';
  }

  @override
  Future<void> rollback() async {
    if (state == SteganographyOutputTransactionState.rolledBack ||
        state == SteganographyOutputTransactionState.committed) {
      return;
    }
    if (failRollback) {
      throw StateError('rollback failed');
    }
    state = SteganographyOutputTransactionState.rollingBack;
    state = SteganographyOutputTransactionState.rolledBack;
    rollbackTransitions += 1;
  }
}

final class _FakeMediaBackend
    implements
        SteganographyMediaSessionCapacityEstimator<_OpaqueMediaSource>,
        SteganographyMediaSessionEmbedder<_OpaqueMediaSource, _FakeSink>,
        SteganographyMediaSessionSanitizer<_OpaqueMediaSource, _FakeSink>,
        SteganographyMediaSessionRevealer<_OpaqueMediaSource> {
  _FakeMediaBackend({
    required this.writeReport,
    SteganographyCarrierCapacityEstimate? capacityEstimate,
    this.revealOutcome,
    this.operationError,
    this.closeError,
    List<SteganographyMediaProgress>? progress,
    this.waitForCancellation = false,
  }) : capacityEstimate = capacityEstimate ?? _capacity(),
       progress = progress ?? _normalProgress();

  @override
  SteganographyCarrierCodecId get codecId => _codecId;

  final SteganographyMediaWriteReport writeReport;
  final SteganographyCarrierCapacityEstimate capacityEstimate;
  final SteganographyCarrierRevealOutcome? revealOutcome;
  final Object? operationError;
  final Object? closeError;
  final List<SteganographyMediaProgress> progress;
  final bool waitForCancellation;
  final Completer<void> opened = Completer<void>();
  _OpaqueMediaSource? receivedSource;
  _FakeSession<SteganographyCarrierCapacityEstimate>? lastCapacitySession;
  _FakeSession<SteganographyMediaWriteReport>? lastWriteSession;
  _FakeSession<SteganographyCarrierRevealOutcome>? lastRevealSession;

  @override
  Future<
    SteganographyMediaOperationSession<SteganographyCarrierCapacityEstimate>
  >
  openCapacity(
    SteganographyCarrierCapacityRequest<_OpaqueMediaSource> request, {
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    receivedSource = request.source;
    final session = _FakeSession<SteganographyCarrierCapacityEstimate>(
      result: capacityEstimate,
      operationError: operationError,
      closeError: closeError,
      progressEvents: progress,
      waitForCancellation: waitForCancellation,
    );
    lastCapacitySession = session;
    _markOpened();
    return session;
  }

  @override
  Future<SteganographyMediaOperationSession<SteganographyMediaWriteReport>>
  openEmbed(
    SteganographyCarrierEmbedRequest<_OpaqueMediaSource> request, {
    required SteganographyWritableOutput<_FakeSink> output,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    receivedSource = request.source;
    output.sink.writtenBytes = writeReport.outputBytes;
    return _openWriteSession();
  }

  @override
  Future<SteganographyMediaOperationSession<SteganographyMediaWriteReport>>
  openSanitize(
    SteganographyCarrierSanitizeRequest<_OpaqueMediaSource> request, {
    required SteganographyWritableOutput<_FakeSink> output,
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    receivedSource = request.source;
    output.sink.writtenBytes = writeReport.outputBytes;
    return _openWriteSession();
  }

  @override
  Future<SteganographyMediaOperationSession<SteganographyCarrierRevealOutcome>>
  openReveal(
    SteganographyCarrierRevealRequest<_OpaqueMediaSource> request, {
    required SteganographyMediaSessionBudget budget,
    required SteganographyMediaCancellationToken cancellation,
  }) async {
    receivedSource = request.source;
    final session = _FakeSession<SteganographyCarrierRevealOutcome>(
      result: revealOutcome!,
      operationError: operationError,
      closeError: closeError,
      progressEvents: progress,
      waitForCancellation: waitForCancellation,
    );
    lastRevealSession = session;
    _markOpened();
    return session;
  }

  SteganographyMediaOperationSession<SteganographyMediaWriteReport>
  _openWriteSession() {
    final session = _FakeSession<SteganographyMediaWriteReport>(
      result: writeReport,
      operationError: operationError,
      closeError: closeError,
      progressEvents: progress,
      waitForCancellation: waitForCancellation,
    );
    lastWriteSession = session;
    _markOpened();
    return session;
  }

  void _markOpened() {
    if (!opened.isCompleted) {
      opened.complete();
    }
  }
}

final class _FakeSession<TResult>
    implements SteganographyMediaOperationSession<TResult> {
  _FakeSession({
    required this.result,
    required this.operationError,
    required this.closeError,
    required this.progressEvents,
    required this.waitForCancellation,
  }) {
    Timer.run(_start);
  }

  final TResult result;
  final Object? operationError;
  final Object? closeError;
  final List<SteganographyMediaProgress> progressEvents;
  final bool waitForCancellation;
  final StreamController<SteganographyMediaProgress> _progressController =
      StreamController<SteganographyMediaProgress>(sync: true);
  final Completer<TResult> _completion = Completer<TResult>();
  int cancelCalls = 0;
  int cancelTransitions = 0;
  int closeCalls = 0;
  int closeTransitions = 0;

  @override
  SteganographyMediaSessionState state = SteganographyMediaSessionState.running;

  @override
  Stream<SteganographyMediaProgress> get progress => _progressController.stream;

  @override
  Future<TResult> get completion => _completion.future;

  void _start() {
    if (state != SteganographyMediaSessionState.running) {
      return;
    }
    for (final event in progressEvents) {
      _progressController.add(event);
      if (state != SteganographyMediaSessionState.running) {
        return;
      }
    }
    if (waitForCancellation) {
      return;
    }
    final error = operationError;
    if (error != null) {
      state = SteganographyMediaSessionState.failed;
      _completion.completeError(error, StackTrace.current);
    } else {
      state = SteganographyMediaSessionState.succeeded;
      _completion.complete(result);
    }
    unawaited(_progressController.close());
  }

  @override
  Future<void> cancel() async {
    cancelCalls += 1;
    if (state != SteganographyMediaSessionState.running &&
        state != SteganographyMediaSessionState.cancelling) {
      return;
    }
    if (state == SteganographyMediaSessionState.running) {
      state = SteganographyMediaSessionState.cancelling;
      cancelTransitions += 1;
    }
    state = SteganographyMediaSessionState.cancelled;
    if (!_completion.isCompleted) {
      _completion.completeError(
        const SteganographyMediaSessionCancelledException(),
        StackTrace.current,
      );
    }
    if (!_progressController.isClosed) {
      await _progressController.close();
    }
  }

  @override
  Future<void> close() async {
    closeCalls += 1;
    final error = closeError;
    if (error != null) {
      throw error;
    }
    if (state == SteganographyMediaSessionState.closed) {
      return;
    }
    if (!_progressController.isClosed) {
      await _progressController.close();
    }
    state = SteganographyMediaSessionState.closed;
    closeTransitions += 1;
  }
}

final class _TestKeyHandle implements CryptoNativeKeyHandle {
  @override
  int get handleForNativePlatformUse => 1;

  @override
  int get length => 32;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeKeyHandle duplicate() => _TestKeyHandle();

  @override
  void dispose() {}
}
