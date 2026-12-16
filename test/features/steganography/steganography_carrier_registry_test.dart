import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import '../../toolbox_steganography_service/support.dart';

void main() {
  _testRegistryOrderingAndFailureBoundaries();
  _testRegistryValidationAndBudgetBoundaries();
  _testCurrentRasterAndWavRouting();
  _testCurrentIsoBmffCapabilities();
}

void _testRegistryOrderingAndFailureBoundaries() {
  group('SteganographyCarrierCodecRegistry', () {
    test(
      'uses extension only for order and accepts a later content match',
      () async {
        final calls = <SteganographyCarrierCodecId>[];
        const hintedId = SteganographyCarrierCodecId('hinted-audio');
        const contentId = SteganographyCarrierCodecId('content-audio');
        final registry = SteganographyCarrierCodecRegistry<String>(
          <SteganographyCarrierProbeRegistration<String>>[
            _registration(
              _RecordingProbe(
                codecId: contentId,
                result: _audioMatch(contentId),
                calls: calls,
              ),
              hints: const <String>{'bin'},
            ),
            _registration(
              _RecordingProbe(
                codecId: hintedId,
                result: SteganographyCarrierProbeNoMatch(
                  codecId: hintedId,
                  inspectedBytes: 4,
                  inspectedStructureEntries: 0,
                ),
                calls: calls,
              ),
              hints: const <String>{'wav'},
            ),
          ],
        );

        final result = await registry.probe(
          _request('content', extensionHint: '.WAV'),
        );

        expect(result, isA<SteganographyCarrierRoutingMatch>());
        expect(
          (result as SteganographyCarrierRoutingMatch).match.codecId,
          contentId,
        );
        expect(calls, <SteganographyCarrierCodecId>[hintedId, contentId]);
      },
    );

    test('stops after a recognized rejection', () async {
      final calls = <SteganographyCarrierCodecId>[];
      const rejectingId = SteganographyCarrierCodecId('rejecting-audio');
      const fallbackId = SteganographyCarrierCodecId('fallback-audio');
      final registry = SteganographyCarrierCodecRegistry<String>(
        <SteganographyCarrierProbeRegistration<String>>[
          _registration(
            _RecordingProbe(
              codecId: rejectingId,
              result: SteganographyCarrierProbeRejection(
                codecId: rejectingId,
                inspectedBytes: 8,
                inspectedStructureEntries: 1,
                reason:
                    SteganographyCarrierUnavailableReason.unsupportedVariant,
                detailCode: 'recognized-but-invalid',
              ),
              calls: calls,
            ),
            priority: 1,
          ),
          _registration(
            _RecordingProbe(
              codecId: fallbackId,
              result: _audioMatch(fallbackId),
              calls: calls,
            ),
            priority: 2,
          ),
        ],
      );

      final result = await registry.probe(_request('content'));

      expect(result, isA<SteganographyCarrierRoutingRejection>());
      expect(calls, <SteganographyCarrierCodecId>[rejectingId]);
    });
  });
}

void _testRegistryValidationAndBudgetBoundaries() {
  group('SteganographyCarrierCodecRegistry', () {
    test('rejects duplicate codec ids and over-budget probe reports', () async {
      const codecId = SteganographyCarrierCodecId('duplicate-audio');
      final probe = _RecordingProbe(
        codecId: codecId,
        result: SteganographyCarrierProbeNoMatch(
          codecId: codecId,
          inspectedBytes: 64,
          inspectedStructureEntries: 0,
        ),
        calls: <SteganographyCarrierCodecId>[],
      );
      expect(
        () => SteganographyCarrierCodecRegistry<String>(
          <SteganographyCarrierProbeRegistration<String>>[
            _registration(probe),
            _registration(probe),
          ],
        ),
        throwsArgumentError,
      );
      final registry = SteganographyCarrierCodecRegistry<String>(
        <SteganographyCarrierProbeRegistration<String>>[_registration(probe)],
      );
      final result = await registry.probe(
        _request('content', maxBytesToInspect: 16),
      );
      expect(result, isA<SteganographyCarrierRoutingRejection>());
      expect(
        (result as SteganographyCarrierRoutingRejection).reason,
        SteganographyCarrierUnavailableReason.resourceLimit,
      );
    });

    test('rejects a probe that completes after its deadline', () async {
      const codecId = SteganographyCarrierCodecId('slow-audio');
      var clockReads = 0;
      final registry = SteganographyCarrierCodecRegistry<String>(
        <SteganographyCarrierProbeRegistration<String>>[
          _registration(
            _RecordingProbe(
              codecId: codecId,
              result: _audioMatch(codecId),
              calls: <SteganographyCarrierCodecId>[],
            ),
          ),
        ],
        clockMicros: () => clockReads++ == 0 ? 1000 : 2000,
      );

      final result = await registry.probe(
        _request('content', deadlineEpochMicros: 1500),
      );

      expect(result, isA<SteganographyCarrierRoutingRejection>());
      final rejection = result as SteganographyCarrierRoutingRejection;
      expect(rejection.attemptedCodecIds, <SteganographyCarrierCodecId>[
        codecId,
      ]);
      expect(rejection.inspectedBytes, 8);
      expect(rejection.inspectedStructureEntries, 1);
      expect(
        rejection.reason,
        SteganographyCarrierUnavailableReason.resourceLimit,
      );
      expect(rejection.detailCode, 'carrier-probe-budget-exceeded');
    });
  });
}

void _testCurrentRasterAndWavRouting() {
  group('current raster and WAV registrations', () {
    test('detects PNG content despite a forged WAV extension', () async {
      final carrier = steganographyTestMakePngCarrier(width: 64, height: 48);

      final result = await ToolboxSteganographyService.probeCarrierCapabilities(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier,
        extensionHint: 'wav',
      );

      final match = (result as SteganographyCarrierRoutingMatch).match;
      expect(match.codecId, SteganographyCarrierCodecId.rasterLsbV1);
      expect(match.metadata.detectedFormat.value, 'png');
      expect(match.metadata.width, 64);
      expect(match.metadata.height, 48);
      expect(match.capabilities.outputProfile!.extension, 'png');
    });

    test('routes JPEG content to DCT codec without raster fallback', () async {
      final carrier = steganographyTestMakeJpegCarrier();

      final result = await ToolboxSteganographyService.probeCarrierCapabilities(
        mediaKind: ToolboxSteganographyMediaKind.image,
        carrierBytes: carrier,
        extensionHint: 'png',
      );

      final routing = result as SteganographyCarrierRoutingMatch;
      final match = routing.match;
      expect(match.codecId, SteganographyCarrierCodecId.jpegDctMatrixV1);
      expect(match.metadata.detectedFormat.value, 'jpeg');
      expect(match.capabilities.maxPayloadLayers, 1);
      expect(
        match.capabilities.signalDomain,
        SteganographyCarrierSignalDomainId.quantizedDct,
      );
      expect(match.capabilities.outputProfile!.extension, 'jpg');
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.sanitize),
        isFalse,
      );
      expect(routing.attemptedCodecIds, <SteganographyCarrierCodecId>[
        SteganographyCarrierCodecId.rasterLsbV1,
        SteganographyCarrierCodecId.jpegDctMatrixV1,
      ]);
    });

    test('falls through a hinted ISO probe to PCM WAV content', () async {
      final carrier = steganographyTestMakeWavCarrier(samples: 4096);

      final result = await ToolboxSteganographyService.probeCarrierCapabilities(
        mediaKind: ToolboxSteganographyMediaKind.audio,
        carrierBytes: carrier,
        extensionHint: 'mp4',
      );

      final routing = result as SteganographyCarrierRoutingMatch;
      expect(routing.attemptedCodecIds, <SteganographyCarrierCodecId>[
        SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1,
        SteganographyCarrierCodecId.pcmWavLsbV1,
      ]);
      expect(routing.match.metadata.channelCount, 1);
      expect(routing.match.metadata.sampleRate, 44100);
      expect(routing.match.metadata.bitsPerSample, 16);
      expect(
        routing.match.capabilities.signalDomain,
        SteganographyCarrierSignalDomainId.pcmSampleLsb,
      );
    });

    test('does not reinterpret an audio carrier as video', () async {
      final carrier = steganographyTestMakeWavCarrier(samples: 1024);

      final result = await ToolboxSteganographyService.probeCarrierCapabilities(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: carrier,
        extensionHint: 'mp4',
      );

      expect(result, isA<SteganographyCarrierRoutingNoMatch>());
    });
  });
}

void _testCurrentIsoBmffCapabilities() {
  group('current ISO BMFF registrations', () {
    test('reports the video free-padding backend from content', () async {
      final carrier = steganographyTestMakeMp4Carrier(freePaddingBytes: 4096);

      final result = await ToolboxSteganographyService.probeCarrierCapabilities(
        mediaKind: ToolboxSteganographyMediaKind.video,
        carrierBytes: carrier,
        extensionHint: 'wav',
      );

      final match = (result as SteganographyCarrierRoutingMatch).match;
      expect(match.codecId, SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1);
      expect(
        match.capabilities.supports(SteganographyCarrierOperation.embed),
        isTrue,
      );
      expect(match.capabilities.outputProfile!.extension, 'mp4');
    });

    test(
      'matches the container but marks operations unavailable without padding',
      () async {
        final carrier = steganographyTestMakeMp4Carrier();

        final result =
            await ToolboxSteganographyService.probeCarrierCapabilities(
              mediaKind: ToolboxSteganographyMediaKind.audio,
              carrierBytes: carrier,
              extensionHint: 'm4a',
            );

        final match = (result as SteganographyCarrierRoutingMatch).match;
        final support = match.capabilities.supportFor(
          SteganographyCarrierOperation.embed,
        );
        expect(support.isSupported, isFalse);
        expect(
          support.reason,
          SteganographyCarrierUnavailableReason.missingRequiredStructure,
        );
        expect(support.detailCode, 'missing-free-padding');
      },
    );

    test(
      'rejects recognized malformed ISO BMFF without codec fallback',
      () async {
        final carrier = steganographyTestMakeMp4Carrier(includeMoov: false);

        final result =
            await ToolboxSteganographyService.probeCarrierCapabilities(
              mediaKind: ToolboxSteganographyMediaKind.video,
              carrierBytes: carrier,
            );

        expect(result, isA<SteganographyCarrierRoutingRejection>());
        final rejection = result as SteganographyCarrierRoutingRejection;
        expect(
          rejection.reason,
          SteganographyCarrierUnavailableReason.unsupportedVariant,
        );
        expect(rejection.attemptedCodecIds, hasLength(1));
      },
    );
  });
}

SteganographyCarrierProbeRegistration<String> _registration(
  SteganographyCarrierProbe<String> probe, {
  Set<String> hints = const <String>{},
  int priority = 100,
}) {
  return SteganographyCarrierProbeRegistration<String>(
    probe: probe,
    mediaKinds: const <ToolboxSteganographyMediaKind>{
      ToolboxSteganographyMediaKind.audio,
    },
    extensionHints: hints,
    priority: priority,
  );
}

SteganographyCarrierProbeRequest<String> _request(
  String source, {
  String? extensionHint,
  int maxBytesToInspect = 1024,
  int? deadlineEpochMicros,
}) {
  return SteganographyCarrierProbeRequest<String>(
    source: source,
    expectedMediaKind: ToolboxSteganographyMediaKind.audio,
    extensionHint: extensionHint,
    budget: SteganographyCarrierProbeBudget(
      maxBytesToInspect: maxBytesToInspect,
      maxStructureEntries: 32,
      maxExpandedBytes: 4096,
      deadlineEpochMicros: deadlineEpochMicros,
    ),
  );
}

SteganographyCarrierProbeMatch _audioMatch(
  SteganographyCarrierCodecId codecId,
) {
  return SteganographyCarrierProbeMatch(
    codecId: codecId,
    inspectedBytes: 8,
    inspectedStructureEntries: 1,
    metadata: SteganographyCarrierMetadata(
      mediaKind: ToolboxSteganographyMediaKind.audio,
      detectedFormat: const SteganographyCarrierFormatId('test-audio'),
      sourceBytes: 8,
    ),
    capabilities: SteganographyCarrierCapabilities(
      codecId: codecId,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      operations:
          <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
            for (final operation in SteganographyCarrierOperation.values)
              operation: const SteganographyCarrierOperationSupport.supported(),
          },
      maxPayloadLayers: 1,
      signalDomain: const SteganographyCarrierSignalDomainId('test-signal'),
      robustness: SteganographyCarrierRobustness.fragile,
      outputProfile: SteganographyCarrierOutputProfile(
        id: const SteganographyCarrierOutputProfileId('test-output'),
        format: const SteganographyCarrierFormatId('test-audio'),
        extension: 'bin',
        encodingLabel: 'test audio',
        normalizesInput: false,
        lossy: false,
      ),
    ),
  );
}

final class _RecordingProbe implements SteganographyCarrierProbe<String> {
  const _RecordingProbe({
    required this.codecId,
    required this.result,
    required this.calls,
  });

  @override
  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierProbeResult result;
  final List<SteganographyCarrierCodecId> calls;

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<String> request,
  ) async {
    calls.add(codecId);
    return result;
  }
}
