import 'steganography_service_engine.dart';
import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_prepared_locator_operations.dart';

extension SteganographyLocatorInspectionOperations
    on SteganographyServiceEngine {
  /// Reads only the public locator descriptor. No credential or KDF is used.
  ToolboxSteganographyLocatorReadPlan inspectRevealLocator({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
  }) {
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    final revealDeadlineEpochMicros = newRevealDeadlineEpochMicros();
    final revealBudget = newMediaRevealBudget(
      carrierBytes.length,
      mediaKind: mediaKind,
      deadlineEpochMicros: revealDeadlineEpochMicros,
    );
    final inspection = switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => inspectImageLocatorSalt(
        carrierBytes,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.audio => inspectAudioLocatorSalt(
        carrierBytes,
        revealBudget: revealBudget,
      ),
      ToolboxSteganographyMediaKind.video => inspectVideoLocatorSalt(
        carrierBytes,
        revealBudget: revealBudget,
      ),
    };
    revealBudget.chargeScanBytes(carrierBytes.length);
    final carrierSha256 = Uint8List.fromList(
      sha256.convert(carrierBytes).bytes,
    );
    revealBudget.checkpoint();
    final binding = locatorPlanBinding(
      mediaKind: mediaKind,
      locatorAlgorithm: inspection.algorithm,
      locatorStrength: inspection.strength,
      headerConfidence: inspection.confidence,
      coverSalt: inspection.salt,
      carrierSha256: carrierSha256,
      revealDeadlineEpochMicros: revealDeadlineEpochMicros,
      revealScanBytesConsumed: revealBudget.scanBytesConsumed,
      revealPositionProbesConsumed: revealBudget.positionProbesConsumed,
      revealCandidateRegionsConsumed: revealBudget.candidateRegionsConsumed,
    );
    return ToolboxSteganographyLocatorReadPlan.internal(
      mediaKind: mediaKind,
      locatorAlgorithm: inspection.algorithm,
      locatorStrength: inspection.strength,
      headerConfidence: inspection.confidence,
      coverSalt: inspection.salt,
      carrierSha256: carrierSha256,
      revealDeadlineEpochMicros: revealDeadlineEpochMicros,
      revealScanBytesConsumed: revealBudget.scanBytesConsumed,
      revealPositionProbesConsumed: revealBudget.positionProbesConsumed,
      revealCandidateRegionsConsumed: revealBudget.candidateRegionsConsumed,
      bindingSha256: binding,
    );
  }

  SteganographyLocatorHeaderInspection inspectImageLocatorSalt(
    Uint8List carrierBytes, {
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      revealBudget.chargeScanBytes(carrierBytes.length);
      final header = jpegCoefficientCarrier.extractLocator(carrierBytes);
      revealBudget.chargePositionProbes(
        SteganographyJpegCoefficientCarrier.locatorPositionCount,
      );
      if (revealBudget.candidateRegionsConsumed == 0) {
        revealBudget.chargeCandidateRegion();
      }
      return requireLocatorInspection(locatorHeaderCodec.inspectImage(header));
    }
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage: 'Unsupported image format or no hidden payload found.',
      applyOrientation: false,
      revealBudget: revealBudget,
    );
    try {
      final positions = imagePolicyPositions(
        image,
        headerLength: imagePolicyHeaderLength,
      );
      final header = readLsbBytesAtPositions(
        image,
        byteCount: imagePolicyHeaderLength,
        positions: positions,
        revealBudget: revealBudget,
      );
      revealBudget.checkpoint();
      return requireLocatorInspection(locatorHeaderCodec.inspectImage(header));
    } finally {
      wipeCarrierImage('image.inspect', image);
    }
  }

  SteganographyLocatorHeaderInspection inspectAudioLocatorSalt(
    Uint8List carrierBytes, {
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    revealBudget.chargeScanBytes(carrierBytes.length);
    final carrier = parseAudioCarrier(carrierBytes);
    revealBudget.checkpoint();
    final wav = carrier.wav;
    if (wav != null) {
      final header = readWavBytesAtSamples(
        carrierBytes,
        wav,
        byteCount: mediaPolicyHeaderLength,
        samples: wavPolicySamples(wav),
        revealBudget: revealBudget,
      );
      return requireLocatorInspection(
        locatorHeaderCodec.inspectMedia(
          header,
          mediaKind: ToolboxSteganographyMediaKind.audio,
        ),
      );
    }
    return inspectIsoBmffLocatorSalt(
      carrierBytes,
      carrier.isoBmff!,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      revealBudget: revealBudget,
      chargeCarrierScan: false,
    );
  }

  SteganographyLocatorHeaderInspection inspectVideoLocatorSalt(
    Uint8List carrierBytes, {
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    revealBudget.chargeScanBytes(carrierBytes.length);
    final carrier = parseVideoCarrier(carrierBytes);
    revealBudget.checkpoint();
    return inspectIsoBmffLocatorSalt(
      carrierBytes,
      carrier,
      mediaKind: ToolboxSteganographyMediaKind.video,
      revealBudget: revealBudget,
      chargeCarrierScan: false,
    );
  }

  SteganographyLocatorHeaderInspection inspectIsoBmffLocatorSalt(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffCarrierInfo carrier, {
    required ToolboxSteganographyMediaKind mediaKind,
    required SteganographyMediaRevealBudget revealBudget,
    bool chargeCarrierScan = true,
  }) {
    if (chargeCarrierScan) {
      revealBudget.chargeScanBytes(carrierBytes.length);
    }
    final dense = probeDenseTerminalRegion(
      carrierBytes,
      carrier,
      revealBudget: revealBudget,
    );
    if (dense != null) {
      try {
        final header = isoBmffDenseEngine.readLocatorHeader(
          carrierBytes: carrierBytes,
          region: dense.region,
          carrierDigest: dense.digest,
          policyHeaderBytes: mediaPolicyHeaderLength,
          protocol: mediaLsbProtocol,
        );
        return requireLocatorInspection(
          locatorHeaderCodec.inspectMedia(header, mediaKind: mediaKind),
        );
      } finally {
        wipeSensitiveBytes(dense.digest);
      }
    }
    final region = largestWritableMp4FreeRegion(carrier);
    revealBudget.checkpoint();
    final positions = mp4FreePolicyPositions(carrierBytes, region);
    final header = readLsbBytesAtByteOffsets(
      carrierBytes,
      byteCount: mediaPolicyHeaderLength,
      offsets: absoluteMp4FreeOffsets(region, positions),
      revealBudget: revealBudget,
    );
    return requireLocatorInspection(
      locatorHeaderCodec.inspectMedia(header, mediaKind: mediaKind),
    );
  }

  SteganographyLocatorHeaderInspection requireLocatorInspection(
    SteganographyLocatorHeaderInspection? inspection,
  ) {
    if (inspection == null || inspection.salt.length != locatorSaltLength) {
      throw const ToolboxSteganographyException(
        'No hidden media payload found.',
        code: ToolboxSteganographyErrorCode.noPayload,
      );
    }
    return inspection;
  }
}
