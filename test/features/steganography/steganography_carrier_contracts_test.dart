import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testIdentityAndCapabilityContracts();
  _testProbeContracts();
  _testCapacityContracts();
}

void _testIdentityAndCapabilityContracts() {
  group('carrier identity and capability contracts', () {
    test('keep identifiers typed, open, and value comparable', () {
      const first = SteganographyCarrierCodecId('future-jpeg-dct-v1');
      const same = SteganographyCarrierCodecId('future-jpeg-dct-v1');
      const format = SteganographyCarrierFormatId('future-jpeg-dct-v1');

      expect(first, same);
      expect(first.hashCode, same.hashCode);
      expect(first, isNot(format));
      expect(first.toString(), 'future-jpeg-dct-v1');
    });

    test('requires an explicit immutable decision for every operation', () {
      final input = _supportedOperations();
      final capabilities = _capabilities(operations: input);
      input[SteganographyCarrierOperation.embed] =
          const SteganographyCarrierOperationSupport.unavailable(
            SteganographyCarrierUnavailableReason.policyDisabled,
          );

      expect(
        capabilities.supports(SteganographyCarrierOperation.embed),
        isTrue,
      );
      expect(() => capabilities.operations.clear(), throwsUnsupportedError);
      expect(
        () => _capabilities(
          operations:
              <
                SteganographyCarrierOperation,
                SteganographyCarrierOperationSupport
              >{
                SteganographyCarrierOperation.capacity:
                    const SteganographyCarrierOperationSupport.supported(),
              },
        ),
        throwsArgumentError,
      );
    });

    test('write support requires a declared output profile', () {
      expect(
        () => SteganographyCarrierCapabilities(
          codecId: SteganographyCarrierCodecId.rasterLsbV1,
          mediaKind: ToolboxSteganographyMediaKind.image,
          operations: _supportedOperations(),
          maxPayloadLayers: 2,
          signalDomain: SteganographyCarrierSignalDomainId.rasterSampleLsb,
          robustness: SteganographyCarrierRobustness.fragile,
        ),
        throwsArgumentError,
      );
    });
  });
}

void _testProbeContracts() {
  group('carrier probe contracts', () {
    test('bind a match to one codec and media kind', () {
      final match = _imageMatch();

      expect(match.codecId, SteganographyCarrierCodecId.rasterLsbV1);
      expect(match.metadata.detectedFormat.value, 'png');
      expect(match.capabilities.maxPayloadLayers, 2);
      expect(
        () => SteganographyCarrierProbeMatch(
          codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
          inspectedBytes: 32,
          inspectedStructureEntries: 1,
          metadata: match.metadata,
          capabilities: match.capabilities,
        ),
        throwsArgumentError,
      );
    });

    test('represent no-match and bounded rejection without backend text', () {
      final noMatch = SteganographyCarrierProbeNoMatch(
        codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
        inspectedBytes: 12,
        inspectedStructureEntries: 1,
      );
      final rejection = SteganographyCarrierProbeRejection(
        codecId: SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1,
        inspectedBytes: 64,
        inspectedStructureEntries: 4,
        reason: SteganographyCarrierUnavailableReason.missingRequiredStructure,
        detectedFormat: const SteganographyCarrierFormatId('mp4'),
        detailCode: 'missing-free-padding',
      );

      expect(noMatch.inspectedBytes, 12);
      expect(rejection.detailCode, 'missing-free-padding');
      expect(
        () => SteganographyCarrierProbeNoMatch(
          codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
          inspectedBytes: -1,
          inspectedStructureEntries: 0,
        ),
        throwsArgumentError,
      );
    });

    test('enforces positive probe resource ceilings', () {
      expect(
        () => SteganographyCarrierProbeBudget(
          maxBytesToInspect: 0,
          maxStructureEntries: 10,
          maxExpandedBytes: 1024,
        ),
        throwsArgumentError,
      );
    });
  });
}

void _testCapacityContracts() {
  group('carrier capacity contracts', () {
    test('evaluates dual-layer capacity per slot rather than by total', () {
      final layout = SteganographyCarrierPayloadLayout.dual(
        coverBytes: 6,
        hiddenBytes: 6,
      );
      final estimate = _capacity(
        layout: layout,
        primaryCapacityBytes: 10,
        hiddenCapacityBytes: 5,
      );

      expect(estimate.totalCapacityBytes, 15);
      expect(layout.totalBytes, 12);
      expect(estimate.fits, isFalse);
    });

    test('requires hidden capacity only for dual-layer layouts', () {
      final single = SteganographyCarrierPayloadLayout.single(primaryBytes: 8);
      expect(
        () => _capacity(
          layout: single,
          primaryCapacityBytes: 10,
          hiddenCapacityBytes: 2,
        ),
        throwsArgumentError,
      );
      expect(_capacity(layout: single, primaryCapacityBytes: 10).fits, isTrue);
    });

    test(
      'keeps probe and capacity ports independently implementable',
      () async {
        final probe = _StringProbe(_imageMatch());
        final estimator = _StringCapacityEstimator();
        final request = SteganographyCarrierProbeRequest<String>(
          source: 'opaque-source',
          expectedMediaKind: ToolboxSteganographyMediaKind.image,
          budget: SteganographyCarrierProbeBudget(
            maxBytesToInspect: 1024,
            maxStructureEntries: 32,
            maxExpandedBytes: 4 * 1024 * 1024,
          ),
        );
        final result = await probe.probe(request);
        final match = result as SteganographyCarrierProbeMatch;
        final layout = SteganographyCarrierPayloadLayout.single(
          primaryBytes: 8,
        );
        final estimate = await estimator.estimateCapacity(
          SteganographyCarrierCapacityRequest<String>(
            source: request.source,
            probe: match,
            layout: layout,
          ),
        );

        expect(estimate.fits, isTrue);
        expect(
          probe,
          isNot(isA<SteganographyCarrierEmbedder<Object?, Object?>>()),
        );
        expect(estimator, isNot(isA<SteganographyCarrierRevealer<Object?>>()));
      },
    );

    test('rejects a request when the probed operation is unavailable', () {
      final operations = _supportedOperations();
      operations[SteganographyCarrierOperation.capacity] =
          const SteganographyCarrierOperationSupport.unavailable(
            SteganographyCarrierUnavailableReason.platformUnavailable,
            detailCode: 'decoder-unavailable',
          );
      final match = _imageMatch(operations: operations);

      expect(
        () => SteganographyCarrierCapacityRequest<String>(
          source: 'opaque-source',
          probe: match,
          layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 8),
        ),
        throwsArgumentError,
      );
    });
  });
}

Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
_supportedOperations() {
  return <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
    for (final operation in SteganographyCarrierOperation.values)
      operation: const SteganographyCarrierOperationSupport.supported(),
  };
}

SteganographyCarrierOutputProfile _pngOutputProfile() {
  return SteganographyCarrierOutputProfile(
    id: const SteganographyCarrierOutputProfileId('png-lsb-v1'),
    format: const SteganographyCarrierFormatId('png'),
    extension: 'png',
    encodingLabel: 'PNG/RGBA8',
    normalizesInput: true,
    lossy: false,
  );
}

SteganographyCarrierCapabilities _capabilities({
  Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>?
  operations,
}) {
  return SteganographyCarrierCapabilities(
    codecId: SteganographyCarrierCodecId.rasterLsbV1,
    mediaKind: ToolboxSteganographyMediaKind.image,
    operations: operations ?? _supportedOperations(),
    maxPayloadLayers: 2,
    signalDomain: SteganographyCarrierSignalDomainId.rasterSampleLsb,
    robustness: SteganographyCarrierRobustness.fragile,
    outputProfile: _pngOutputProfile(),
  );
}

SteganographyCarrierProbeMatch _imageMatch({
  Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>?
  operations,
}) {
  return SteganographyCarrierProbeMatch(
    codecId: SteganographyCarrierCodecId.rasterLsbV1,
    inspectedBytes: 32,
    inspectedStructureEntries: 1,
    metadata: SteganographyCarrierMetadata(
      mediaKind: ToolboxSteganographyMediaKind.image,
      detectedFormat: const SteganographyCarrierFormatId('png'),
      sourceBytes: 4096,
      width: 64,
      height: 64,
    ),
    capabilities: _capabilities(operations: operations),
  );
}

SteganographyCarrierCapacityEstimate _capacity({
  required SteganographyCarrierPayloadLayout layout,
  required int primaryCapacityBytes,
  int? hiddenCapacityBytes,
}) {
  return SteganographyCarrierCapacityEstimate(
    codecId: SteganographyCarrierCodecId.rasterLsbV1,
    layout: layout,
    primaryCapacityBytes: primaryCapacityBytes,
    hiddenCapacityBytes: hiddenCapacityBytes,
    quality: SteganographyCarrierQualityEstimate(
      impact: SteganographyCarrierQualityImpact.sampleDomain,
      requiresReencode: true,
      disclosureCode: 'experimental-statistical-detectability',
    ),
    resources: SteganographyCarrierResourceEstimate(
      fullDecodeRequired: true,
      fullEncodeRequired: true,
      peakMemoryBytes: 16 * 1024,
    ),
  );
}

final class _StringProbe implements SteganographyCarrierProbe<String> {
  const _StringProbe(this.result);

  final SteganographyCarrierProbeMatch result;

  @override
  SteganographyCarrierCodecId get codecId => result.codecId;

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<String> request,
  ) async {
    return result;
  }
}

final class _StringCapacityEstimator
    implements SteganographyCarrierCapacityEstimator<String> {
  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyCarrierCodecId.rasterLsbV1;

  @override
  Future<SteganographyCarrierCapacityEstimate> estimateCapacity(
    SteganographyCarrierCapacityRequest<String> request,
  ) async {
    return _capacity(
      layout: request.layout,
      primaryCapacityBytes: 32,
      hiddenCapacityBytes: request.layout.dualLayer ? 32 : null,
    );
  }
}
