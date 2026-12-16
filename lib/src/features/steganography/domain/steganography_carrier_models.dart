import 'steganography_models.dart';

/// Stable, non-localized identifier shared by carrier capability contracts.
sealed class SteganographyCarrierIdentifier {
  const SteganographyCarrierIdentifier(this.value)
    : assert(value.length > 0 && value.length <= 96);

  final String value;

  @override
  bool operator ==(Object other) {
    return identical(this, other) ||
        (other.runtimeType == runtimeType &&
            other is SteganographyCarrierIdentifier &&
            other.value == value);
  }

  @override
  int get hashCode => Object.hash(runtimeType, value);

  @override
  String toString() => value;
}

/// Open identifier for one carrier implementation/profile.
///
/// Values route implementations; they are not written to the current carrier
/// wire format unless a future format specification explicitly says so.
final class SteganographyCarrierCodecId extends SteganographyCarrierIdentifier {
  const SteganographyCarrierCodecId(super.value);

  static const rasterLsbV1 = SteganographyCarrierCodecId('raster-lsb-v1');
  static const jpegDctMatrixV1 = SteganographyCarrierCodecId(
    'jpeg-dct-matrix-v1',
  );
  static const pcmWavLsbV1 = SteganographyCarrierCodecId('pcm-wav-lsb-v1');
  static const isoBmffAudioFreeLsbV1 = SteganographyCarrierCodecId(
    'iso-bmff-audio-free-lsb-v1',
  );
  static const isoBmffVideoFreeLsbV1 = SteganographyCarrierCodecId(
    'iso-bmff-video-free-lsb-v1',
  );
  static const robustMp4LumaQimV1 = SteganographyCarrierCodecId(
    'robust-mp4-luma-qim-v1',
  );
}

/// Canonical format detected from bounded carrier content, never an extension
/// supplied by the caller.
final class SteganographyCarrierFormatId
    extends SteganographyCarrierIdentifier {
  const SteganographyCarrierFormatId(super.value);
}

/// Output behavior profile advertised by a codec.
final class SteganographyCarrierOutputProfileId
    extends SteganographyCarrierIdentifier {
  const SteganographyCarrierOutputProfileId(super.value);
}

/// Domain in which the carrier is changed. It remains open so a new codec does
/// not require editing a central enum merely to describe its signal domain.
final class SteganographyCarrierSignalDomainId
    extends SteganographyCarrierIdentifier {
  const SteganographyCarrierSignalDomainId(super.value);

  static const rasterSampleLsb = SteganographyCarrierSignalDomainId(
    'raster-sample-lsb',
  );
  static const quantizedDct = SteganographyCarrierSignalDomainId(
    'quantized-dct',
  );
  static const pcmSampleLsb = SteganographyCarrierSignalDomainId(
    'pcm-sample-lsb',
  );
  static const containerPaddingLsb = SteganographyCarrierSignalDomainId(
    'container-padding-lsb',
  );
  static const videoLumaMidbandQim = SteganographyCarrierSignalDomainId(
    'video-luma-midband-qim',
  );
}

enum SteganographyCarrierOperation { capacity, embed, reveal, sanitize }

enum SteganographyCarrierUnavailableReason {
  unsupportedFormat,
  unsupportedVariant,
  incompatibleMediaKind,
  missingRequiredStructure,
  resourceLimit,
  platformUnavailable,
  policyDisabled,
}

/// One explicit operation decision. [detailCode] is stable and non-localized;
/// UI layers map it to approved copy rather than displaying backend text.
final class SteganographyCarrierOperationSupport {
  const SteganographyCarrierOperationSupport.supported()
    : isSupported = true,
      reason = null,
      detailCode = null;

  const SteganographyCarrierOperationSupport.unavailable(
    this.reason, {
    this.detailCode,
  }) : isSupported = false;

  final bool isSupported;
  final SteganographyCarrierUnavailableReason? reason;
  final String? detailCode;
}

enum SteganographyCarrierRobustness {
  /// The payload is expected to fail after re-encoding or signal processing.
  fragile,

  /// The codec promises only a same-format round trip defined by its profile.
  definedFormatRoundTrip,

  /// The codec has a separately documented and tested transformation matrix.
  definedTransformationMatrix,
}

/// Output format and normalization behavior reported before a write begins.
final class SteganographyCarrierOutputProfile {
  SteganographyCarrierOutputProfile({
    required this.id,
    required this.format,
    required this.extension,
    required this.encodingLabel,
    required this.normalizesInput,
    required this.lossy,
  }) {
    if (extension.isEmpty ||
        extension.length > 16 ||
        extension.startsWith('.') ||
        encodingLabel.isEmpty) {
      throw ArgumentError('Carrier output profile is invalid.');
    }
  }

  final SteganographyCarrierOutputProfileId id;
  final SteganographyCarrierFormatId format;
  final String extension;
  final String encodingLabel;
  final bool normalizesInput;
  final bool lossy;
}

/// Source facts obtained from bounded content parsing.
final class SteganographyCarrierMetadata {
  SteganographyCarrierMetadata({
    required this.mediaKind,
    required this.detectedFormat,
    required this.sourceBytes,
    this.width,
    this.height,
    this.durationMicros,
    this.channelCount,
    this.sampleRate,
    this.bitsPerSample,
    this.videoCodec,
    this.audioCodec,
  }) {
    _requireNonNegative(sourceBytes, 'sourceBytes');
    _requireOptionalPositive(width, 'width');
    _requireOptionalPositive(height, 'height');
    _requireOptionalNonNegative(durationMicros, 'durationMicros');
    _requireOptionalPositive(channelCount, 'channelCount');
    _requireOptionalPositive(sampleRate, 'sampleRate');
    _requireOptionalPositive(bitsPerSample, 'bitsPerSample');
  }

  final ToolboxSteganographyMediaKind mediaKind;
  final SteganographyCarrierFormatId detectedFormat;
  final int sourceBytes;
  final int? width;
  final int? height;
  final int? durationMicros;
  final int? channelCount;
  final int? sampleRate;
  final int? bitsPerSample;
  final SteganographyCarrierFormatId? videoCodec;
  final SteganographyCarrierFormatId? audioCodec;
}

/// Immutable source-specific capability report returned by a successful probe.
final class SteganographyCarrierCapabilities {
  factory SteganographyCarrierCapabilities({
    required SteganographyCarrierCodecId codecId,
    required ToolboxSteganographyMediaKind mediaKind,
    required Map<
      SteganographyCarrierOperation,
      SteganographyCarrierOperationSupport
    >
    operations,
    required int maxPayloadLayers,
    required SteganographyCarrierSignalDomainId signalDomain,
    required SteganographyCarrierRobustness robustness,
    SteganographyCarrierOutputProfile? outputProfile,
    int? maximumPayloadBytes,
  }) {
    if (operations.length != SteganographyCarrierOperation.values.length ||
        !operations.keys.toSet().containsAll(
          SteganographyCarrierOperation.values,
        )) {
      throw ArgumentError(
        'Every carrier operation requires an explicit support decision.',
      );
    }
    if (maxPayloadLayers < 1 || maxPayloadLayers > 2) {
      throw ArgumentError.value(maxPayloadLayers, 'maxPayloadLayers');
    }
    if (maximumPayloadBytes != null && maximumPayloadBytes <= 0) {
      throw ArgumentError.value(maximumPayloadBytes, 'maximumPayloadBytes');
    }
    final writeSupported =
        operations[SteganographyCarrierOperation.embed]!.isSupported ||
        operations[SteganographyCarrierOperation.sanitize]!.isSupported;
    if (writeSupported && outputProfile == null) {
      throw ArgumentError(
        'A write-capable carrier requires an output profile.',
      );
    }
    return SteganographyCarrierCapabilities._(
      codecId: codecId,
      mediaKind: mediaKind,
      operations: Map.unmodifiable(operations),
      maxPayloadLayers: maxPayloadLayers,
      signalDomain: signalDomain,
      robustness: robustness,
      outputProfile: outputProfile,
      maximumPayloadBytes: maximumPayloadBytes,
    );
  }

  const SteganographyCarrierCapabilities._({
    required this.codecId,
    required this.mediaKind,
    required this.operations,
    required this.maxPayloadLayers,
    required this.signalDomain,
    required this.robustness,
    required this.outputProfile,
    required this.maximumPayloadBytes,
  });

  final SteganographyCarrierCodecId codecId;
  final ToolboxSteganographyMediaKind mediaKind;
  final Map<SteganographyCarrierOperation, SteganographyCarrierOperationSupport>
  operations;
  final int maxPayloadLayers;
  final SteganographyCarrierSignalDomainId signalDomain;
  final SteganographyCarrierRobustness robustness;
  final SteganographyCarrierOutputProfile? outputProfile;
  final int? maximumPayloadBytes;

  SteganographyCarrierOperationSupport supportFor(
    SteganographyCarrierOperation operation,
  ) => operations[operation]!;

  bool supports(SteganographyCarrierOperation operation) {
    return supportFor(operation).isSupported;
  }
}

/// Hard limits supplied to an untrusted carrier probe.
final class SteganographyCarrierProbeBudget {
  SteganographyCarrierProbeBudget({
    required this.maxBytesToInspect,
    required this.maxStructureEntries,
    required this.maxExpandedBytes,
    this.deadlineEpochMicros,
  }) {
    _requirePositive(maxBytesToInspect, 'maxBytesToInspect');
    _requirePositive(maxStructureEntries, 'maxStructureEntries');
    _requirePositive(maxExpandedBytes, 'maxExpandedBytes');
    _requireOptionalPositive(deadlineEpochMicros, 'deadlineEpochMicros');
  }

  final int maxBytesToInspect;
  final int maxStructureEntries;
  final int maxExpandedBytes;
  final int? deadlineEpochMicros;
}

sealed class SteganographyCarrierProbeResult {
  const SteganographyCarrierProbeResult({
    required this.codecId,
    required this.inspectedBytes,
    required this.inspectedStructureEntries,
  });

  final SteganographyCarrierCodecId codecId;
  final int inspectedBytes;
  final int inspectedStructureEntries;
}

final class SteganographyCarrierProbeMatch
    extends SteganographyCarrierProbeResult {
  SteganographyCarrierProbeMatch({
    required super.codecId,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
    required this.metadata,
    required this.capabilities,
  }) {
    _validateInspectionCounts(inspectedBytes, inspectedStructureEntries);
    if (capabilities.codecId != codecId ||
        capabilities.mediaKind != metadata.mediaKind) {
      throw ArgumentError('Carrier probe match is internally inconsistent.');
    }
  }

  final SteganographyCarrierMetadata metadata;
  final SteganographyCarrierCapabilities capabilities;
}

final class SteganographyCarrierProbeNoMatch
    extends SteganographyCarrierProbeResult {
  SteganographyCarrierProbeNoMatch({
    required super.codecId,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
  }) {
    _validateInspectionCounts(inspectedBytes, inspectedStructureEntries);
  }
}

final class SteganographyCarrierProbeRejection
    extends SteganographyCarrierProbeResult {
  SteganographyCarrierProbeRejection({
    required super.codecId,
    required super.inspectedBytes,
    required super.inspectedStructureEntries,
    required this.reason,
    this.detectedFormat,
    this.detailCode,
  }) {
    _validateInspectionCounts(inspectedBytes, inspectedStructureEntries);
  }

  final SteganographyCarrierUnavailableReason reason;
  final SteganographyCarrierFormatId? detectedFormat;
  final String? detailCode;
}

/// Required encrypted block bytes for one or two independently authenticated
/// layers. Capacity is evaluated per layer, not only by the combined total.
final class SteganographyCarrierPayloadLayout {
  factory SteganographyCarrierPayloadLayout.single({
    required int primaryBytes,
  }) {
    _requirePositive(primaryBytes, 'primaryBytes');
    return SteganographyCarrierPayloadLayout._(
      primaryBytes: primaryBytes,
      hiddenBytes: null,
    );
  }

  factory SteganographyCarrierPayloadLayout.dual({
    required int coverBytes,
    required int hiddenBytes,
  }) {
    _requirePositive(coverBytes, 'coverBytes');
    _requirePositive(hiddenBytes, 'hiddenBytes');
    return SteganographyCarrierPayloadLayout._(
      primaryBytes: coverBytes,
      hiddenBytes: hiddenBytes,
    );
  }

  const SteganographyCarrierPayloadLayout._({
    required this.primaryBytes,
    required this.hiddenBytes,
  });

  final int primaryBytes;
  final int? hiddenBytes;

  bool get dualLayer => hiddenBytes != null;
  int get totalBytes => primaryBytes + (hiddenBytes ?? 0);

  @override
  bool operator ==(Object other) {
    return other is SteganographyCarrierPayloadLayout &&
        other.primaryBytes == primaryBytes &&
        other.hiddenBytes == hiddenBytes;
  }

  @override
  int get hashCode => Object.hash(primaryBytes, hiddenBytes);
}

enum SteganographyCarrierQualityImpact {
  carrierStructureOnly,
  sampleDomain,
  transformDomain,
  transcoded,
}

final class SteganographyCarrierQualityEstimate {
  SteganographyCarrierQualityEstimate({
    required this.impact,
    required this.requiresReencode,
    required this.disclosureCode,
    this.maximumMutationRatio,
  }) {
    if (disclosureCode.isEmpty ||
        (maximumMutationRatio != null &&
            (maximumMutationRatio! < 0 || maximumMutationRatio! > 1))) {
      throw ArgumentError('Carrier quality estimate is invalid.');
    }
  }

  final SteganographyCarrierQualityImpact impact;
  final bool requiresReencode;
  final String disclosureCode;
  final double? maximumMutationRatio;
}

final class SteganographyCarrierResourceEstimate {
  SteganographyCarrierResourceEstimate({
    required this.fullDecodeRequired,
    required this.fullEncodeRequired,
    this.peakMemoryBytes,
    this.temporaryStorageBytes,
  }) {
    _requireOptionalNonNegative(peakMemoryBytes, 'peakMemoryBytes');
    _requireOptionalNonNegative(temporaryStorageBytes, 'temporaryStorageBytes');
  }

  final bool fullDecodeRequired;
  final bool fullEncodeRequired;
  final int? peakMemoryBytes;
  final int? temporaryStorageBytes;
}

final class SteganographyCarrierCapacityEstimate {
  SteganographyCarrierCapacityEstimate({
    required this.codecId,
    required this.layout,
    required this.primaryCapacityBytes,
    required this.quality,
    required this.resources,
    this.hiddenCapacityBytes,
    this.minimumCarrierBytes,
    this.minimumPixels,
  }) {
    _requireNonNegative(primaryCapacityBytes, 'primaryCapacityBytes');
    _requireOptionalNonNegative(hiddenCapacityBytes, 'hiddenCapacityBytes');
    _requireOptionalNonNegative(minimumCarrierBytes, 'minimumCarrierBytes');
    _requireOptionalNonNegative(minimumPixels, 'minimumPixels');
    if (layout.dualLayer != (hiddenCapacityBytes != null)) {
      throw ArgumentError(
        'Dual-layer capacity requires an explicit hidden-layer capacity.',
      );
    }
  }

  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierPayloadLayout layout;
  final int primaryCapacityBytes;
  final int? hiddenCapacityBytes;
  final int? minimumCarrierBytes;
  final int? minimumPixels;
  final SteganographyCarrierQualityEstimate quality;
  final SteganographyCarrierResourceEstimate resources;

  int get totalCapacityBytes {
    return primaryCapacityBytes + (hiddenCapacityBytes ?? 0);
  }

  bool get fits {
    if (layout.primaryBytes > primaryCapacityBytes) {
      return false;
    }
    final hiddenRequired = layout.hiddenBytes;
    return hiddenRequired == null || hiddenRequired <= hiddenCapacityBytes!;
  }
}

final class SteganographyCarrierProcessingReport {
  SteganographyCarrierProcessingReport({
    required this.codecId,
    required this.outputProfile,
    required this.capacity,
    required this.sourceBytes,
    required this.outputBytes,
    required this.detailCode,
  }) {
    _requireNonNegative(sourceBytes, 'sourceBytes');
    _requireNonNegative(outputBytes, 'outputBytes');
    if (capacity.codecId != codecId || detailCode.isEmpty) {
      throw ArgumentError('Carrier processing report is inconsistent.');
    }
  }

  final SteganographyCarrierCodecId codecId;
  final SteganographyCarrierOutputProfile outputProfile;
  final SteganographyCarrierCapacityEstimate capacity;
  final int sourceBytes;
  final int outputBytes;
  final String detailCode;
}

void _validateInspectionCounts(int bytes, int entries) {
  _requireNonNegative(bytes, 'inspectedBytes');
  _requireNonNegative(entries, 'inspectedStructureEntries');
}

void _requirePositive(int value, String name) {
  if (value <= 0) {
    throw ArgumentError.value(value, name);
  }
}

void _requireNonNegative(int value, String name) {
  if (value < 0) {
    throw ArgumentError.value(value, name);
  }
}

void _requireOptionalPositive(int? value, String name) {
  if (value != null) {
    _requirePositive(value, name);
  }
}

void _requireOptionalNonNegative(int? value, String name) {
  if (value != null) {
    _requireNonNegative(value, name);
  }
}
