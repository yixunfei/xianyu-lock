import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testSessionBudget();
  _testProgressContracts();
  _testCancellationContract();
  _testTransactionAndReportContracts();
}

void _testSessionBudget() {
  group('SteganographyMediaSessionBudget', () {
    test('enforces streaming and temporary-output ceilings', () {
      expect(
        () => SteganographyMediaSessionBudget(
          maxSourceBytes: 1024,
          maxOutputBytes: 2048,
          maxTemporaryBytes: 1024,
          maxDecodedFrameBytes: 4096,
          maxInFlightFrames: 2,
          maxStructureEntries: 64,
        ),
        throwsArgumentError,
      );

      final budget = _budget(maxSourceBytes: 100);
      expect(
        () => budget.validateProbe(_probe(sourceBytes: 101)),
        throwsStateError,
      );
    });

    test('fails a deadline checkpoint without starting media work', () {
      final budget = _budget(deadlineEpochMicros: 100);

      expect(
        () => budget.checkDeadline(nowEpochMicros: 100),
        throwsA(
          isA<SteganographyMediaSessionCancelledException>().having(
            (error) => error.detailCode,
            'detailCode',
            'media-session-deadline-expired',
          ),
        ),
      );
    });
  });
}

void _testProgressContracts() {
  group('SteganographyMediaProgress', () {
    test('reports determinate fractions and accepts monotonic phases', () {
      final validator = SteganographyMediaProgressValidator();
      final first = _progress(
        sequence: 0,
        phase: SteganographyMediaProgressPhase.decoding,
        completedUnits: 1,
        totalUnits: null,
        processedBytes: 10,
      );
      final second = _progress(
        sequence: 1,
        phase: SteganographyMediaProgressPhase.decoding,
        completedUnits: 2,
        totalUnits: 4,
        processedBytes: 20,
      );
      final third = _progress(
        sequence: 2,
        phase: SteganographyMediaProgressPhase.encoding,
        completedUnits: 1,
        totalUnits: 4,
        processedBytes: 30,
      );

      validator.add(first);
      validator.add(second);
      validator.add(third);
      expect(first.fraction, isNull);
      expect(second.fraction, 0.5);
      expect(validator.last, same(third));
    });

    test('rejects sequence, phase, byte, and stable-total regressions', () {
      final validator = SteganographyMediaProgressValidator()
        ..add(
          _progress(
            sequence: 4,
            phase: SteganographyMediaProgressPhase.transforming,
            completedUnits: 3,
            totalUnits: 8,
            processedBytes: 40,
          ),
        );

      for (final invalid in <SteganographyMediaProgress>[
        _progress(
          sequence: 4,
          phase: SteganographyMediaProgressPhase.transforming,
          completedUnits: 4,
          totalUnits: 8,
          processedBytes: 50,
        ),
        _progress(
          sequence: 5,
          phase: SteganographyMediaProgressPhase.decoding,
          completedUnits: 4,
          totalUnits: 8,
          processedBytes: 50,
        ),
        _progress(
          sequence: 5,
          phase: SteganographyMediaProgressPhase.transforming,
          completedUnits: 4,
          totalUnits: 8,
          processedBytes: 39,
        ),
        _progress(
          sequence: 5,
          phase: SteganographyMediaProgressPhase.transforming,
          completedUnits: 4,
          totalUnits: 9,
          processedBytes: 50,
        ),
      ]) {
        expect(() => validator.add(invalid), throwsStateError);
      }
    });
  });
}

void _testCancellationContract() {
  test('media cancellation is synchronous, detachable, and idempotent', () {
    final controller = SteganographyMediaCancellationController();
    var retainedCalls = 0;
    var detachedCalls = 0;
    controller.token.addListener(() => retainedCalls += 1);
    final detach = controller.token.addListener(() => detachedCalls += 1);
    detach();
    detach();

    expect(controller.cancel(), isTrue);
    expect(controller.cancel(), isFalse);
    expect(retainedCalls, 1);
    expect(detachedCalls, 0);
    expect(controller.token.isCancellationRequested, isTrue);
    expect(
      controller.token.throwIfCancellationRequested,
      throwsA(isA<SteganographyMediaSessionCancelledException>()),
    );
    var lateCalls = 0;
    controller.token.addListener(() => lateCalls += 1)();
    expect(lateCalls, 1);
  });
}

void _testTransactionAndReportContracts() {
  group('media transaction and report contracts', () {
    test('allows output transactions only for write operations', () {
      for (final operation in <SteganographyMediaSessionOperation>[
        SteganographyMediaSessionOperation.capacity,
        SteganographyMediaSessionOperation.reveal,
      ]) {
        expect(
          () => SteganographyOutputTransactionRequest(
            operation: operation,
            codecId: _codecId,
            outputProfile: _profile,
            maximumOutputBytes: 100,
            maximumTemporaryBytes: 100,
          ),
          throwsArgumentError,
        );
      }
      expect(
        () => SteganographyOutputTransactionRequest(
          operation: SteganographyMediaSessionOperation.embed,
          codecId: _codecId,
          outputProfile: _profile,
          maximumOutputBytes: 101,
          maximumTemporaryBytes: 100,
        ),
        throwsArgumentError,
      );
    });

    test('binds embed reports to codec capacity and sanitize status', () {
      final capacity = _capacity();
      final embed = SteganographyMediaWriteReport.embed(
        codecId: _codecId,
        outputProfile: _profile,
        sourceBytes: 100,
        outputBytes: 110,
        detailCode: 'test-embed',
        capacity: capacity,
      );
      final sanitize = SteganographyMediaWriteReport.sanitize(
        codecId: _codecId,
        outputProfile: _profile,
        sourceBytes: 100,
        outputBytes: 100,
        detailCode: 'test-sanitize',
        removed: true,
      );

      expect(embed.capacity, same(capacity));
      expect(embed.removed, isNull);
      expect(sanitize.capacity, isNull);
      expect(sanitize.removed, isTrue);
      expect(
        () => SteganographyMediaWriteReport.embed(
          codecId: const SteganographyCarrierCodecId('wrong-codec'),
          outputProfile: _profile,
          sourceBytes: 100,
          outputBytes: 110,
          detailCode: 'bad-embed',
          capacity: capacity,
        ),
        throwsArgumentError,
      );
    });
  });
}

const SteganographyCarrierCodecId _codecId = SteganographyCarrierCodecId(
  'streaming-test',
);

final SteganographyCarrierOutputProfile _profile =
    SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('streaming-output'),
      format: const SteganographyCarrierFormatId('mp4'),
      extension: 'mp4',
      encodingLabel: 'MP4/H.264/AAC',
      normalizesInput: true,
      lossy: true,
    );

SteganographyMediaSessionBudget _budget({
  int maxSourceBytes = 1024,
  int? deadlineEpochMicros,
}) {
  return SteganographyMediaSessionBudget(
    maxSourceBytes: maxSourceBytes,
    maxOutputBytes: 2048,
    maxTemporaryBytes: 4096,
    maxDecodedFrameBytes: 1920 * 1080 * 2,
    maxInFlightFrames: 3,
    maxStructureEntries: 128,
    deadlineEpochMicros: deadlineEpochMicros,
  );
}

SteganographyMediaProgress _progress({
  required int sequence,
  required SteganographyMediaProgressPhase phase,
  required int completedUnits,
  required int? totalUnits,
  required int processedBytes,
}) {
  return SteganographyMediaProgress(
    sequence: sequence,
    phase: phase,
    completedUnits: completedUnits,
    totalUnits: totalUnits,
    processedBytes: processedBytes,
    estimatedTotalBytes: 100,
    detailCode: 'test-progress',
  );
}

SteganographyCarrierProbeMatch _probe({required int sourceBytes}) {
  return SteganographyCarrierProbeMatch(
    codecId: _codecId,
    inspectedBytes: 64,
    inspectedStructureEntries: 8,
    metadata: SteganographyCarrierMetadata(
      mediaKind: ToolboxSteganographyMediaKind.video,
      detectedFormat: const SteganographyCarrierFormatId('mp4'),
      sourceBytes: sourceBytes,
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
      signalDomain: const SteganographyCarrierSignalDomainId('test-transform'),
      robustness: SteganographyCarrierRobustness.definedTransformationMatrix,
      outputProfile: _profile,
    ),
  );
}

SteganographyCarrierCapacityEstimate _capacity() {
  final layout = SteganographyCarrierPayloadLayout.single(primaryBytes: 16);
  return SteganographyCarrierCapacityEstimate(
    codecId: _codecId,
    layout: layout,
    primaryCapacityBytes: 1024,
    quality: SteganographyCarrierQualityEstimate(
      impact: SteganographyCarrierQualityImpact.transcoded,
      requiresReencode: true,
      disclosureCode: 'test-transcode',
    ),
    resources: SteganographyCarrierResourceEstimate(
      fullDecodeRequired: true,
      fullEncodeRequired: true,
      temporaryStorageBytes: 4096,
    ),
  );
}
