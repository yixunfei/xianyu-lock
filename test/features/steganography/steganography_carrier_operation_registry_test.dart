import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/opaque_crypto_key.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _testRegistrationValidation();
  _testRoutingAndCapacityIdentity();
  _testOperationResultIdentity();
}

void _testRegistrationValidation() {
  group('SteganographyCarrierOperationRegistry registration', () {
    test('rejects duplicate codec ids including the same backend object', () {
      final backend = _backend(_FakeOperations(_codecA, _profileA));

      expect(
        () => SteganographyCarrierOperationRegistry<String, String>(
          <SteganographyCarrierOperationBackend<String, String>>[
            backend,
            backend,
          ],
        ),
        throwsArgumentError,
      );
    });

    test('rejects inconsistent operation port codec ids', () {
      final first = _FakeOperations(_codecA, _profileA);
      final second = _FakeOperations(_codecB, _profileA);

      expect(
        () => SteganographyCarrierOperationBackend<String, String>(
          capacityEstimator: first,
          embedder: second,
          revealer: first,
          sanitizer: first,
          mediaKinds: const <ToolboxSteganographyMediaKind>{
            ToolboxSteganographyMediaKind.audio,
          },
        ),
        throwsArgumentError,
      );
    });
  });
}

void _testRoutingAndCapacityIdentity() {
  group('SteganographyCarrierOperationRegistry routing', () {
    test('sorts ids and rejects a probe with the wrong media kind', () async {
      final registry = SteganographyCarrierOperationRegistry<String, String>(
        <SteganographyCarrierOperationBackend<String, String>>[
          _backend(_FakeOperations(_codecB, _profileB)),
          _backend(_FakeOperations(_codecA, _profileA)),
        ],
      );
      expect(registry.codecIds, <SteganographyCarrierCodecId>[
        _codecA,
        _codecB,
      ]);

      final request = SteganographyCarrierCapacityRequest<String>(
        source: 'source',
        probe: _probe(
          _codecA,
          _profileA,
          mediaKind: ToolboxSteganographyMediaKind.video,
        ),
        layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 1),
      );
      await expectLater(registry.estimateCapacity(request), throwsStateError);
    });

    test('fails closed when capacity backend changes codec identity', () async {
      final operations = _FakeOperations(
        _codecA,
        _profileA,
        resultCodecId: _codecB,
      );
      final registry = _registry(operations);
      final request = SteganographyCarrierCapacityRequest<String>(
        source: 'source',
        probe: _probe(_codecA, _profileA),
        layout: SteganographyCarrierPayloadLayout.single(primaryBytes: 1),
      );

      await expectLater(registry.estimateCapacity(request), throwsStateError);
    });
  });
}

void _testOperationResultIdentity() {
  group('SteganographyCarrierOperationRegistry result validation', () {
    test('rejects an embed report with a different output profile', () async {
      final registry = _registry(
        _FakeOperations(_codecA, _profileA, resultProfile: _profileB),
      );

      await expectLater(
        registry.embed(_embedRequest(_probe(_codecA, _profileA))),
        throwsStateError,
      );
    });

    test('wipes reveal output when backend changes codec identity', () async {
      final operations = _FakeOperations(
        _codecA,
        _profileA,
        resultCodecId: _codecB,
      );
      final registry = _registry(operations);

      await expectLater(
        registry.reveal(_revealRequest(_probe(_codecA, _profileA))),
        throwsStateError,
      );
      expect(operations.lastPrepared!.cryptoEnvelopeBytes, everyElement(0));
      expect(operations.lastPrepared!.bindingSha256, everyElement(0));
    });

    test('rejects sanitize output with a different codec identity', () async {
      final registry = _registry(
        _FakeOperations(_codecA, _profileA, resultCodecId: _codecB),
      );

      await expectLater(
        registry.sanitize(_sanitizeRequest(_probe(_codecA, _profileA))),
        throwsStateError,
      );
    });
  });
}

const SteganographyCarrierCodecId _codecA = SteganographyCarrierCodecId(
  'operation-a',
);
const SteganographyCarrierCodecId _codecB = SteganographyCarrierCodecId(
  'operation-b',
);

final SteganographyCarrierOutputProfile _profileA =
    SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('output-a'),
      format: const SteganographyCarrierFormatId('test'),
      extension: 'bin',
      encodingLabel: 'test output A',
      normalizesInput: false,
      lossy: false,
    );
final SteganographyCarrierOutputProfile _profileB =
    SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('output-b'),
      format: const SteganographyCarrierFormatId('test'),
      extension: 'dat',
      encodingLabel: 'test output B',
      normalizesInput: false,
      lossy: false,
    );

SteganographyCarrierOperationRegistry<String, String> _registry(
  _FakeOperations operations,
) {
  return SteganographyCarrierOperationRegistry<String, String>(
    <SteganographyCarrierOperationBackend<String, String>>[
      _backend(operations),
    ],
  );
}

SteganographyCarrierOperationBackend<String, String> _backend(
  _FakeOperations operations,
) {
  return SteganographyCarrierOperationBackend<String, String>(
    capacityEstimator: operations,
    embedder: operations,
    revealer: operations,
    sanitizer: operations,
    mediaKinds: const <ToolboxSteganographyMediaKind>{
      ToolboxSteganographyMediaKind.audio,
    },
  );
}

SteganographyCarrierProbeMatch _probe(
  SteganographyCarrierCodecId codecId,
  SteganographyCarrierOutputProfile profile, {
  ToolboxSteganographyMediaKind mediaKind = ToolboxSteganographyMediaKind.audio,
}) {
  return SteganographyCarrierProbeMatch(
    codecId: codecId,
    inspectedBytes: 6,
    inspectedStructureEntries: 1,
    metadata: SteganographyCarrierMetadata(
      mediaKind: mediaKind,
      detectedFormat: const SteganographyCarrierFormatId('test'),
      sourceBytes: 6,
    ),
    capabilities: SteganographyCarrierCapabilities(
      codecId: codecId,
      mediaKind: mediaKind,
      operations:
          <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
            for (final operation in SteganographyCarrierOperation.values)
              operation: const SteganographyCarrierOperationSupport.supported(),
          },
      maxPayloadLayers: 2,
      signalDomain: const SteganographyCarrierSignalDomainId('test-signal'),
      robustness: SteganographyCarrierRobustness.fragile,
      outputProfile: profile,
    ),
  );
}

SteganographyCarrierEmbedRequest<String> _embedRequest(
  SteganographyCarrierProbeMatch probe,
) {
  return SteganographyCarrierEmbedRequest<String>.single(
    source: 'source',
    probe: probe,
    payload: _payload(),
    locator: _locator(),
    protectionMode: ToolboxSteganographyCarrierProtectionMode.guarded,
    allowCarrierOverwrite: true,
  );
}

SteganographyCarrierRevealRequest<String> _revealRequest(
  SteganographyCarrierProbeMatch probe,
) {
  return SteganographyCarrierRevealRequest<String>(
    source: 'source',
    probe: probe,
    plan: _plan(),
    locator: _locator(),
  );
}

SteganographyCarrierSanitizeRequest<String> _sanitizeRequest(
  SteganographyCarrierProbeMatch probe,
) {
  return SteganographyCarrierSanitizeRequest<String>(
    source: 'source',
    probe: probe,
    plan: _plan(),
    locator: _locator(),
  );
}

ToolboxSteganographyPreparedPayload _payload() {
  return ToolboxSteganographyPreparedPayload.internal(
    payloadKind: ToolboxSteganographyPayloadKind.text,
    blockBytes: Uint8List.fromList(<int>[1]),
    bindingSha256: Uint8List(32),
  );
}

ToolboxSteganographyLocatorReadPlan _plan() {
  return ToolboxSteganographyLocatorReadPlan.internal(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    headerConfidence: ToolboxSteganographyHeaderConfidence.guarded,
    coverSalt: Uint8List(16),
    carrierSha256: Uint8List(32),
    revealDeadlineEpochMicros: 1,
    revealScanBytesConsumed: 0,
    revealPositionProbesConsumed: 0,
    revealCandidateRegionsConsumed: 0,
    bindingSha256: Uint8List(32),
  );
}

ToolboxSteganographyPreparedLocator _locator() {
  return ToolboxSteganographyPreparedLocator.internal(
    mediaKind: ToolboxSteganographyMediaKind.audio,
    locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
    locatorStrength: ToolboxSteganographyLocatorStrength.standard,
    coverSalt: Uint8List(16),
    derivationSalt: Uint8List(16),
    locatorKey: _TestKeyHandle(),
    keyProtection: CryptoNativeMemoryProtection.locked,
    workspaceProtection: CryptoNativeMemoryProtection.locked,
    hiddenLayer: false,
    revealDeadlineEpochMicros: 1,
    revealScanBytesConsumed: 0,
    revealPositionProbesConsumed: 0,
    revealCandidateRegionsConsumed: 0,
    bindingSha256: Uint8List(32),
  );
}

SteganographyCarrierCapacityEstimate _capacity(
  SteganographyCarrierCodecId codecId,
  SteganographyCarrierPayloadLayout layout,
) {
  return SteganographyCarrierCapacityEstimate(
    codecId: codecId,
    layout: layout,
    primaryCapacityBytes: 32,
    hiddenCapacityBytes: layout.dualLayer ? 32 : null,
    quality: SteganographyCarrierQualityEstimate(
      impact: SteganographyCarrierQualityImpact.carrierStructureOnly,
      requiresReencode: false,
      disclosureCode: 'test-quality',
    ),
    resources: SteganographyCarrierResourceEstimate(
      fullDecodeRequired: false,
      fullEncodeRequired: false,
    ),
  );
}

final class _FakeOperations
    implements
        SteganographyCarrierCapacityEstimator<String>,
        SteganographyCarrierEmbedder<String, String>,
        SteganographyCarrierRevealer<String>,
        SteganographyCarrierSanitizer<String, String> {
  _FakeOperations(
    this.codecId,
    this.profile, {
    SteganographyCarrierCodecId? resultCodecId,
    SteganographyCarrierOutputProfile? resultProfile,
  }) : resultCodecId = resultCodecId ?? codecId,
       resultProfile = resultProfile ?? profile;

  @override
  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierOutputProfile profile;
  final SteganographyCarrierCodecId resultCodecId;
  final SteganographyCarrierOutputProfile resultProfile;
  ToolboxSteganographyPreparedReveal? lastPrepared;

  @override
  Future<SteganographyCarrierCapacityEstimate> estimateCapacity(
    SteganographyCarrierCapacityRequest<String> request,
  ) async => _capacity(resultCodecId, request.layout);

  @override
  Future<SteganographyCarrierEmbedOutcome<String>> embed(
    SteganographyCarrierEmbedRequest<String> request,
  ) async {
    final capacity = _capacity(resultCodecId, request.layout);
    return SteganographyCarrierEmbedOutcome<String>(
      output: 'output',
      report: SteganographyCarrierProcessingReport(
        codecId: resultCodecId,
        outputProfile: resultProfile,
        capacity: capacity,
        sourceBytes: 6,
        outputBytes: 6,
        detailCode: 'test-embed',
      ),
    );
  }

  @override
  Future<SteganographyCarrierRevealOutcome> reveal(
    SteganographyCarrierRevealRequest<String> request,
  ) async {
    final prepared = ToolboxSteganographyPreparedReveal.internal(
      payloadVersion: 1,
      payloadKind: ToolboxSteganographyPayloadKind.text,
      cryptoEnvelopeBytes: Uint8List.fromList(<int>[9, 8, 7]),
      fileName: null,
      mediaType: null,
      payloadBytes: 3,
      carrierDetail: 'test carrier',
      bindingSha256: Uint8List.fromList(List<int>.filled(32, 5)),
    );
    lastPrepared = prepared;
    return SteganographyCarrierRevealOutcome(
      codecId: resultCodecId,
      prepared: prepared,
      detailCode: 'test-reveal',
    );
  }

  @override
  Future<SteganographyCarrierSanitizeOutcome<String>> sanitize(
    SteganographyCarrierSanitizeRequest<String> request,
  ) async {
    return SteganographyCarrierSanitizeOutcome<String>(
      output: 'output',
      removed: true,
      codecId: resultCodecId,
      outputProfile: resultProfile,
      sourceBytes: 6,
      outputBytes: 6,
      detailCode: 'test-sanitize',
    );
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
