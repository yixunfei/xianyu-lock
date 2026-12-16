import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../services/crypto_native/crypto_native_jpeg_probe.dart';

import '../../application/steganography_carrier_ports.dart';
import '../../application/steganography_carrier_registry.dart';
import '../../domain/steganography_carrier_models.dart';
import '../../domain/steganography_limits.dart';
import '../../domain/steganography_models.dart';
import '../../domain/steganography_wav_models.dart';
import '../image_carrier_inspector.dart';
import '../iso_bmff_carrier.dart';
import '../jpeg_coefficient_carrier.dart';
import '../media_format_detector.dart';
import '../wav_input_inspector.dart';
import '../wav_output_policy.dart';
import '../wav_pcm16_normalizer.dart';

/// Current bounded-byte carrier registrations. Later file-session codecs use
/// the same application registry with another source type.
abstract final class SteganographyCurrentCarrierRegistry {
  static final SteganographyCarrierCodecRegistry<Uint8List> _registry =
      SteganographyCarrierCodecRegistry<Uint8List>(
        <SteganographyCarrierProbeRegistration<Uint8List>>[
          SteganographyCarrierProbeRegistration<Uint8List>(
            probe: const SteganographyJpegDctCarrierProbe(),
            mediaKinds: const <ToolboxSteganographyMediaKind>{
              ToolboxSteganographyMediaKind.image,
            },
            extensionHints: const <String>{'jpg', 'jpeg'},
            priority: 50,
          ),
          SteganographyCarrierProbeRegistration<Uint8List>(
            probe: SteganographyRasterLsbCarrierProbe(),
            mediaKinds: const <ToolboxSteganographyMediaKind>{
              ToolboxSteganographyMediaKind.image,
            },
            extensionHints: const <String>{'png', 'webp', 'gif'},
          ),
          SteganographyCarrierProbeRegistration<Uint8List>(
            probe: const SteganographyPcmWavCarrierProbe(),
            mediaKinds: const <ToolboxSteganographyMediaKind>{
              ToolboxSteganographyMediaKind.audio,
            },
            extensionHints: const <String>{'wav', 'wave'},
          ),
          SteganographyCarrierProbeRegistration<Uint8List>(
            probe: const SteganographyIsoBmffFreeCarrierProbe.audio(),
            mediaKinds: const <ToolboxSteganographyMediaKind>{
              ToolboxSteganographyMediaKind.audio,
            },
            extensionHints: const <String>{
              'm4a',
              'm4b',
              'm4r',
              'mp4',
              'f4a',
              '3gp',
              '3g2',
              'mov',
            },
          ),
          SteganographyCarrierProbeRegistration<Uint8List>(
            probe: const SteganographyIsoBmffFreeCarrierProbe.video(),
            mediaKinds: const <ToolboxSteganographyMediaKind>{
              ToolboxSteganographyMediaKind.video,
            },
            extensionHints: const <String>{
              'mp4',
              'm4v',
              'f4v',
              '3gp',
              '3g2',
              'mov',
            },
          ),
        ],
      );

  static List<SteganographyCarrierCodecId> get codecIds => _registry.codecIds;

  static Future<SteganographyCarrierRoutingResult> probe({
    required Uint8List carrierBytes,
    required ToolboxSteganographyMediaKind mediaKind,
    String? extensionHint,
    SteganographyCarrierProbeBudget? budget,
  }) {
    return _registry.probe(
      SteganographyCarrierProbeRequest<Uint8List>(
        source: carrierBytes,
        expectedMediaKind: mediaKind,
        extensionHint: extensionHint,
        budget: budget ?? _defaultBudget(mediaKind),
      ),
    );
  }

  static SteganographyCarrierProbeBudget _defaultBudget(
    ToolboxSteganographyMediaKind mediaKind,
  ) {
    final carrierLimit = mediaKind == ToolboxSteganographyMediaKind.image
        ? SteganographyLimits.maxImageCarrierBytes
        : SteganographyLimits.maxTailCarrierBytes;
    return SteganographyCarrierProbeBudget(
      maxBytesToInspect: carrierLimit + 64,
      maxStructureEntries: SteganographyLimits.maxImageStructureEntryCount,
      maxExpandedBytes: SteganographyLimits.maxTailCarrierBytes,
    );
  }
}

final class SteganographyRasterLsbCarrierProbe
    implements SteganographyCarrierProbe<Uint8List> {
  SteganographyRasterLsbCarrierProbe({
    SteganographyImageCarrierInspector? inspector,
  }) : _inspector = inspector ?? SteganographyImageCarrierInspector();

  final SteganographyImageCarrierInspector _inspector;

  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyCarrierCodecId.rasterLsbV1;

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<Uint8List> request,
  ) async {
    final bytes = request.source;
    if (const SteganographyJpegCoefficientCarrier().matches(bytes)) {
      return _noMatch(codecId, bytes);
    }
    late final String extension;
    try {
      extension = _inspector.sourceExtension(bytes);
    } on ToolboxSteganographyException {
      return _noMatch(codecId, bytes);
    }
    if (!_canInspectWholeSource(
      bytes,
      request.budget,
      requiredStructureEntries: SteganographyLimits.maxImageStructureEntryCount,
    )) {
      return _resourceRejection(codecId, bytes, extension);
    }
    try {
      final info = _inspector.validateDecodableDimensions(
        bytes,
        failureMessage: 'Image carrier is invalid.',
      );
      final dimensions = _inspector.normalizedDimensions(
        bytes,
        info,
        failureMessage: 'Image carrier is invalid.',
      );
      final expandedBytes = dimensions.width * dimensions.height * 4;
      if (expandedBytes > request.budget.maxExpandedBytes) {
        return _resourceRejection(codecId, bytes, extension);
      }
      return SteganographyCarrierProbeMatch(
        codecId: codecId,
        inspectedBytes: bytes.length,
        inspectedStructureEntries:
            SteganographyLimits.maxImageStructureEntryCount,
        metadata: SteganographyCarrierMetadata(
          mediaKind: ToolboxSteganographyMediaKind.image,
          detectedFormat: SteganographyCarrierFormatId(extension),
          sourceBytes: bytes.length,
          width: dimensions.width,
          height: dimensions.height,
        ),
        capabilities: _rasterCapabilities(),
      );
    } on ToolboxSteganographyException catch (error) {
      return _exceptionRejection(codecId, bytes, extension, error);
    }
  }
}

final class SteganographyJpegDctCarrierProbe
    implements SteganographyCarrierProbe<Uint8List> {
  const SteganographyJpegDctCarrierProbe();

  static const SteganographyJpegCoefficientCarrier _carrier =
      SteganographyJpegCoefficientCarrier();

  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyCarrierCodecId.jpegDctMatrixV1;

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<Uint8List> request,
  ) async {
    final bytes = request.source;
    if (!_carrier.matches(bytes)) {
      return _noMatch(codecId, bytes);
    }
    if (!_canInspectWholeSource(bytes, request.budget)) {
      return _resourceRejection(codecId, bytes, 'jpeg');
    }
    try {
      final probe = _carrier.probe(bytes);
      if (probe.markerCount > request.budget.maxStructureEntries ||
          probe.estimatedCoefficientBytes > request.budget.maxExpandedBytes) {
        return _resourceRejection(codecId, bytes, 'jpeg');
      }
      final capacity = _carrier.capacity(bytes);
      return SteganographyCarrierProbeMatch(
        codecId: codecId,
        inspectedBytes: bytes.length,
        inspectedStructureEntries: probe.markerCount,
        metadata: SteganographyCarrierMetadata(
          mediaKind: ToolboxSteganographyMediaKind.image,
          detectedFormat: const SteganographyCarrierFormatId('jpeg'),
          sourceBytes: bytes.length,
          width: probe.width,
          height: probe.height,
        ),
        capabilities: _jpegCapabilities(capacity),
      );
    } on ToolboxSteganographyException catch (error) {
      return _exceptionRejection(codecId, bytes, 'jpeg', error);
    }
  }
}

final class SteganographyPcmWavCarrierProbe
    implements SteganographyCarrierProbe<Uint8List> {
  const SteganographyPcmWavCarrierProbe();

  static const SteganographyWavInputInspector _inspector =
      SteganographyWavInputInspector();
  static final SteganographyWavPcm16Normalizer _normalizer =
      SteganographyWavPcm16Normalizer();

  @override
  SteganographyCarrierCodecId get codecId =>
      SteganographyCarrierCodecId.pcmWavLsbV1;

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<Uint8List> request,
  ) async {
    final bytes = request.source;
    if (!SteganographyMediaFormatDetector.looksLikeWav(bytes)) {
      return _noMatch(codecId, bytes);
    }
    if (!_canInspectWholeSource(bytes, request.budget)) {
      return _resourceRejection(codecId, bytes, 'wav');
    }
    try {
      final descriptor = _inspector.inspect(
        bytes,
        maxChunkScanCount: request.budget.maxStructureEntries,
        maxDecodedBytes: request.budget.maxExpandedBytes,
      );
      final normalizesInput = descriptor.codecId != SteganographyWavCodecId.pcm;
      if (normalizesInput && !_normalizer.canNormalize(descriptor.codecId)) {
        return _wavDecoderUnavailable(codecId, bytes, descriptor);
      }
      if (normalizesInput &&
          (request.budget.maxExpandedBytes <=
                  SteganographyWavPcm16Normalizer.pcm16HeaderBytes ||
              descriptor.decodedPcm16Bytes >
                  request.budget.maxExpandedBytes -
                      SteganographyWavPcm16Normalizer.pcm16HeaderBytes)) {
        return _resourceRejection(codecId, bytes, 'wav');
      }
      return SteganographyCarrierProbeMatch(
        codecId: codecId,
        inspectedBytes: bytes.length,
        inspectedStructureEntries: descriptor.chunkCount,
        metadata: SteganographyCarrierMetadata(
          mediaKind: ToolboxSteganographyMediaKind.audio,
          detectedFormat: const SteganographyCarrierFormatId('wav'),
          sourceBytes: bytes.length,
          durationMicros:
              (descriptor.decodedFrames * Duration.microsecondsPerSecond) ~/
              descriptor.sampleRate,
          channelCount: descriptor.channels,
          sampleRate: descriptor.sampleRate,
          bitsPerSample: descriptor.bitsPerSample,
          audioCodec: SteganographyCarrierFormatId(descriptor.codecId.value),
        ),
        capabilities: _wavCapabilities(descriptor),
      );
    } on ToolboxSteganographyException catch (error) {
      return _exceptionRejection(codecId, bytes, 'wav', error);
    }
  }
}

SteganographyCarrierProbeRejection _wavDecoderUnavailable(
  SteganographyCarrierCodecId codecId,
  Uint8List bytes,
  SteganographyWavInputDescriptor descriptor,
) {
  return SteganographyCarrierProbeRejection(
    codecId: codecId,
    inspectedBytes: bytes.length,
    inspectedStructureEntries: descriptor.chunkCount,
    reason: SteganographyCarrierUnavailableReason.policyDisabled,
    detectedFormat: const SteganographyCarrierFormatId('wav'),
    detailCode: '${descriptor.codecId.value}-decoder-unavailable',
  );
}

final class SteganographyIsoBmffFreeCarrierProbe
    implements SteganographyCarrierProbe<Uint8List> {
  const SteganographyIsoBmffFreeCarrierProbe.audio()
    : mediaKind = ToolboxSteganographyMediaKind.audio;

  const SteganographyIsoBmffFreeCarrierProbe.video()
    : mediaKind = ToolboxSteganographyMediaKind.video;

  static const int _minimumFreeDataBytes = 1024;

  final ToolboxSteganographyMediaKind mediaKind;
  static const SteganographyIsoBmffCarrierParser _parser =
      SteganographyIsoBmffCarrierParser();

  @override
  SteganographyCarrierCodecId get codecId {
    return mediaKind == ToolboxSteganographyMediaKind.audio
        ? SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1
        : SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1;
  }

  @override
  Future<SteganographyCarrierProbeResult> probe(
    SteganographyCarrierProbeRequest<Uint8List> request,
  ) async {
    final bytes = request.source;
    if (!SteganographyMediaFormatDetector.looksLikeIsoBmff(bytes)) {
      return _noMatch(codecId, bytes);
    }
    if (!_canInspectWholeSource(bytes, request.budget)) {
      return _resourceRejection(codecId, bytes, 'iso-bmff');
    }
    try {
      final carrier = _parser.parse(
        bytes,
        mediaKind: mediaKind,
        maxStructureEntries: request.budget.maxStructureEntries,
      );
      final hasWritablePadding = _parser
          .writableFreeRegions(carrier, minimumDataBytes: _minimumFreeDataBytes)
          .isNotEmpty;
      return SteganographyCarrierProbeMatch(
        codecId: codecId,
        inspectedBytes: bytes.length,
        inspectedStructureEntries: carrier.structureEntriesScanned,
        metadata: SteganographyCarrierMetadata(
          mediaKind: mediaKind,
          detectedFormat: const SteganographyCarrierFormatId('iso-bmff'),
          sourceBytes: bytes.length,
        ),
        capabilities: _isoBmffCapabilities(
          carrier,
          mediaKind,
          hasWritablePadding,
        ),
      );
    } on ToolboxSteganographyException catch (error) {
      return _exceptionRejection(codecId, bytes, 'iso-bmff', error);
    }
  }
}

SteganographyCarrierCapabilities _rasterCapabilities() {
  return SteganographyCarrierCapabilities(
    codecId: SteganographyCarrierCodecId.rasterLsbV1,
    mediaKind: ToolboxSteganographyMediaKind.image,
    operations: _allOperationsSupported(),
    maxPayloadLayers: 2,
    signalDomain: SteganographyCarrierSignalDomainId.rasterSampleLsb,
    robustness: SteganographyCarrierRobustness.fragile,
    outputProfile: SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('png-lsb-v1'),
      format: const SteganographyCarrierFormatId('png'),
      extension: 'png',
      encodingLabel: 'PNG/RGBA8',
      normalizesInput: true,
      lossy: false,
    ),
  );
}

SteganographyCarrierCapabilities _jpegCapabilities(
  CryptoNativeJpegProtocolFacts facts,
) {
  final usable = facts.locatorSupported && facts.payloadCapacityBytes >= 26;
  return SteganographyCarrierCapabilities(
    codecId: SteganographyCarrierCodecId.jpegDctMatrixV1,
    mediaKind: ToolboxSteganographyMediaKind.image,
    operations:
        <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
          SteganographyCarrierOperation.capacity:
              const SteganographyCarrierOperationSupport.supported(),
          SteganographyCarrierOperation.embed: usable
              ? const SteganographyCarrierOperationSupport.supported()
              : const SteganographyCarrierOperationSupport.unavailable(
                  SteganographyCarrierUnavailableReason
                      .missingRequiredStructure,
                  detailCode: 'jpeg-insufficient-stable-coefficients',
                ),
          SteganographyCarrierOperation.reveal: usable
              ? const SteganographyCarrierOperationSupport.supported()
              : const SteganographyCarrierOperationSupport.unavailable(
                  SteganographyCarrierUnavailableReason
                      .missingRequiredStructure,
                  detailCode: 'jpeg-insufficient-stable-coefficients',
                ),
          SteganographyCarrierOperation.sanitize:
              const SteganographyCarrierOperationSupport.unavailable(
                SteganographyCarrierUnavailableReason.policyDisabled,
                detailCode: 'jpeg-coefficient-sanitize-unavailable',
              ),
        },
    maxPayloadLayers: 1,
    signalDomain: SteganographyCarrierSignalDomainId.quantizedDct,
    robustness: SteganographyCarrierRobustness.definedFormatRoundTrip,
    outputProfile: SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('jpeg-dct-matrix-v1'),
      format: const SteganographyCarrierFormatId('jpeg'),
      extension: 'jpg',
      encodingLabel: 'JPEG quantized DCT matrix coding',
      normalizesInput: false,
      lossy: true,
    ),
    maximumPayloadBytes: usable ? facts.payloadCapacityBytes : null,
  );
}

SteganographyCarrierCapabilities _wavCapabilities(
  SteganographyWavInputDescriptor descriptor,
) {
  final outputPolicy = SteganographyWavOutputPolicy.fromDescriptor(descriptor);
  return SteganographyCarrierCapabilities(
    codecId: SteganographyCarrierCodecId.pcmWavLsbV1,
    mediaKind: ToolboxSteganographyMediaKind.audio,
    operations: outputPolicy.normalizesInput
        ? _wavNormalizationOperations()
        : _allOperationsSupported(),
    maxPayloadLayers: 2,
    signalDomain: SteganographyCarrierSignalDomainId.pcmSampleLsb,
    robustness: SteganographyCarrierRobustness.fragile,
    outputProfile: SteganographyCarrierOutputProfile(
      id: const SteganographyCarrierOutputProfileId('wav-pcm-lsb-v1'),
      format: const SteganographyCarrierFormatId('wav'),
      extension: 'wav',
      encodingLabel: outputPolicy.encodingLabel,
      normalizesInput: outputPolicy.normalizesInput,
      lossy: outputPolicy.lossy,
    ),
  );
}

Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
_wavNormalizationOperations() {
  return <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
    SteganographyCarrierOperation.capacity:
        const SteganographyCarrierOperationSupport.supported(),
    SteganographyCarrierOperation.embed:
        const SteganographyCarrierOperationSupport.supported(),
    SteganographyCarrierOperation.reveal:
        const SteganographyCarrierOperationSupport.unavailable(
          SteganographyCarrierUnavailableReason.policyDisabled,
          detailCode: 'wav-normalized-output-required-for-reveal',
        ),
    SteganographyCarrierOperation.sanitize:
        const SteganographyCarrierOperationSupport.unavailable(
          SteganographyCarrierUnavailableReason.policyDisabled,
          detailCode: 'wav-normalized-output-required-for-sanitize',
        ),
  };
}

SteganographyCarrierCapabilities _isoBmffCapabilities(
  SteganographyIsoBmffCarrier carrier,
  ToolboxSteganographyMediaKind mediaKind,
  bool hasWritablePadding,
) {
  final codecId = mediaKind == ToolboxSteganographyMediaKind.audio
      ? SteganographyCarrierCodecId.isoBmffAudioFreeLsbV1
      : SteganographyCarrierCodecId.isoBmffVideoFreeLsbV1;
  final extension = mediaKind == ToolboxSteganographyMediaKind.audio
      ? carrier.defaultAudioExtension
      : carrier.defaultVideoExtension;
  return SteganographyCarrierCapabilities(
    codecId: codecId,
    mediaKind: mediaKind,
    operations: hasWritablePadding
        ? _allOperationsSupported()
        : _allOperationsUnavailable(
            SteganographyCarrierUnavailableReason.missingRequiredStructure,
            'missing-free-padding',
          ),
    maxPayloadLayers: 2,
    signalDomain: SteganographyCarrierSignalDomainId.containerPaddingLsb,
    robustness: SteganographyCarrierRobustness.fragile,
    outputProfile: SteganographyCarrierOutputProfile(
      id: SteganographyCarrierOutputProfileId(
        'iso-bmff-${mediaKind.name}-free-lsb-v1',
      ),
      format: const SteganographyCarrierFormatId('iso-bmff'),
      extension: extension,
      encodingLabel: carrier.displayLabel,
      normalizesInput: false,
      lossy: false,
    ),
  );
}

Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
_allOperationsSupported() {
  return <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
    for (final operation in SteganographyCarrierOperation.values)
      operation: const SteganographyCarrierOperationSupport.supported(),
  };
}

Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
_allOperationsUnavailable(
  SteganographyCarrierUnavailableReason reason,
  String detailCode,
) {
  return <SteganographyCarrierOperation, SteganographyCarrierOperationSupport>{
    for (final operation in SteganographyCarrierOperation.values)
      operation: SteganographyCarrierOperationSupport.unavailable(
        reason,
        detailCode: detailCode,
      ),
  };
}

SteganographyCarrierProbeNoMatch _noMatch(
  SteganographyCarrierCodecId codecId,
  Uint8List bytes,
) {
  return SteganographyCarrierProbeNoMatch(
    codecId: codecId,
    inspectedBytes: math.min(bytes.length, 16),
    inspectedStructureEntries: 0,
  );
}

SteganographyCarrierProbeRejection _resourceRejection(
  SteganographyCarrierCodecId codecId,
  Uint8List bytes,
  String format,
) {
  return SteganographyCarrierProbeRejection(
    codecId: codecId,
    inspectedBytes: math.min(bytes.length, 16),
    inspectedStructureEntries: 0,
    reason: SteganographyCarrierUnavailableReason.resourceLimit,
    detectedFormat: SteganographyCarrierFormatId(format),
    detailCode: 'carrier-probe-resource-limit',
  );
}

SteganographyCarrierProbeRejection _exceptionRejection(
  SteganographyCarrierCodecId codecId,
  Uint8List bytes,
  String format,
  ToolboxSteganographyException error,
) {
  final resourceLimit =
      error.code == ToolboxSteganographyErrorCode.resourceLimit;
  return SteganographyCarrierProbeRejection(
    codecId: codecId,
    inspectedBytes: bytes.length,
    inspectedStructureEntries: 0,
    reason: resourceLimit
        ? SteganographyCarrierUnavailableReason.resourceLimit
        : SteganographyCarrierUnavailableReason.unsupportedVariant,
    detectedFormat: SteganographyCarrierFormatId(format),
    detailCode: resourceLimit
        ? 'carrier-probe-resource-limit'
        : 'carrier-variant-rejected',
  );
}

bool _canInspectWholeSource(
  Uint8List bytes,
  SteganographyCarrierProbeBudget budget, {
  int requiredStructureEntries = 1,
}) {
  return bytes.length <= budget.maxBytesToInspect &&
      requiredStructureEntries <= budget.maxStructureEntries &&
      (budget.deadlineEpochMicros == null ||
          DateTime.now().microsecondsSinceEpoch < budget.deadlineEpochMicros!);
}
