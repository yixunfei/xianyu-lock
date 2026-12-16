import 'package:image/image.dart' as img;

import 'steganography_service_engine.dart';

extension SteganographyCarrierSupportOperations on SteganographyServiceEngine {
  img.Image decodeCarrierImage(
    Uint8List carrierBytes, {
    required String failureMessage,
    bool applyOrientation = true,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return imageCarrierInspector.decodeCarrierImage(
      carrierBytes,
      failureMessage: failureMessage,
      applyOrientation: applyOrientation,
      revealBudget: revealBudget,
    );
  }

  void wipeCarrierImage(String label, img.Image? image) {
    imageCarrierBufferWiper.wipe(
      image,
      onBufferWiped: onSensitiveBytesWiped == null
          ? null
          : (bytes) => onSensitiveBytesWiped!(label, bytes),
    );
  }

  void validateImageCarrierForPreview(Uint8List carrierBytes) {
    imageCarrierInspector.validateForPreview(carrierBytes);
  }

  /// Returns a byte-only view of the unified image picker normalization.
  Uint8List normalizeImageCarrierForPicker(
    Uint8List carrierBytes, {
    bool preserveExistingPayload = false,
  }) {
    return normalizeImageCarrierForPickerResult(
      carrierBytes,
      preserveExistingPayload: preserveExistingPayload,
    ).bytes;
  }

  /// Canonicalizes bounded vendor trailers and all non-canonical orientation
  /// metadata before a carrier enters preview, capacity, or write stages.
  SteganographyImageCarrierNormalizationResult
  normalizeImageCarrierForPickerResult(
    Uint8List carrierBytes, {
    bool preserveExistingPayload = false,
  }) {
    return imageCarrierInspector.normalizeImageCarrierForPicker(
      carrierBytes,
      preserveExistingPayload: preserveExistingPayload,
    );
  }

  /// Estimates the bounded decoded RGBA reservation for an image carrier
  /// without allocating a pixel buffer. The same header policy is used by
  /// normalization, preview, capacity, and embed/reveal admission stages.
  int estimateImageDecodedPixelBytes(Uint8List carrierBytes) {
    return imageCarrierInspector.decodedPixelBytesForCarrier(
      carrierBytes,
      failureMessage: 'Image carrier is invalid.',
    );
  }

  /// Reads intrinsic dimensions from the carrier header for *any* image format
  /// the decoder supports (not just PNG) and rejects oversized geometry before
  /// the pixel buffer is allocated, preventing decompression-bomb OOM.
  img.DecodeInfo validateDecodableCarrierDimensions(
    Uint8List bytes, {
    required String failureMessage,
  }) {
    return imageCarrierInspector.validateDecodableDimensions(
      bytes,
      failureMessage: failureMessage,
    );
  }

  ({int width, int height}) normalizedCarrierDimensions(
    Uint8List bytes,
    img.DecodeInfo info, {
    required String failureMessage,
  }) {
    return imageCarrierInspector.normalizedDimensions(
      bytes,
      info,
      failureMessage: failureMessage,
    );
  }

  String stegoImageSourceExtension(Uint8List bytes) {
    return imageCarrierInspector.sourceExtension(bytes);
  }

  void validateTailCarrierSize(Uint8List carrierBytes) {
    if (carrierBytes.length > maxTailCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Source media is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }

  SteganographyServiceWavCarrierInfo parseWavCarrier(Uint8List carrierBytes) {
    return wavCarrierAdapter.parse(carrierBytes);
  }

  SteganographyWavWriteInput prepareWavWriteInput(Uint8List carrierBytes) {
    return wavWriteInputAdapter.prepare(carrierBytes);
  }

  SteganographyServiceAudioCarrier parseAudioCarrier(Uint8List carrierBytes) {
    validateTailCarrierSize(carrierBytes);
    if (SteganographyMediaFormatDetector.looksLikeWav(carrierBytes)) {
      return SteganographyServiceAudioCarrier.wav(
        parseWavCarrier(carrierBytes),
      );
    }
    if (SteganographyMediaFormatDetector.looksLikeIsoBmff(carrierBytes)) {
      return SteganographyServiceAudioCarrier.isoBmff(
        parseIsoBmffCarrier(
          carrierBytes,
          mediaKind: ToolboxSteganographyMediaKind.audio,
        ),
      );
    }
    if (SteganographyMediaFormatDetector.looksLikeCompressedAudio(
      carrierBytes,
    )) {
      throw const ToolboxSteganographyException(
        unsupportedCompressedAudioMessage,
      );
    }
    throw const ToolboxSteganographyException(unsupportedAudioFormatMessage);
  }

  SteganographyServiceIsoBmffCarrierInfo parseVideoCarrier(
    Uint8List carrierBytes,
  ) {
    validateTailCarrierSize(carrierBytes);
    if (SteganographyMediaFormatDetector.looksLikeIsoBmff(carrierBytes)) {
      return parseIsoBmffCarrier(
        carrierBytes,
        mediaKind: ToolboxSteganographyMediaKind.video,
      );
    }
    if (SteganographyMediaFormatDetector.looksLikeComplexVideoContainer(
      carrierBytes,
    )) {
      throw const ToolboxSteganographyException(unsupportedComplexVideoMessage);
    }
    throw const ToolboxSteganographyException(unsupportedVideoFormatMessage);
  }

  String isoBmffCarrierLabel(SteganographyServiceIsoBmffCarrierInfo carrier) {
    return carrier.displayLabel;
  }

  String defaultIsoBmffAudioExtension(
    SteganographyServiceIsoBmffCarrierInfo carrier,
  ) {
    return carrier.defaultAudioExtension;
  }

  String defaultIsoBmffVideoExtension(
    SteganographyServiceIsoBmffCarrierInfo carrier,
  ) {
    return carrier.defaultVideoExtension;
  }

  SteganographyServiceWavStegoProfile wavStegoProfile(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return wavLsbEngine.createProfile(
      carrierBytes,
      wav,
      revealBudget: revealBudget,
    );
  }

  int wavBlockCapacity(
    SteganographyServiceWavStegoProfile profile, {
    required Iterable<int> policySamples,
  }) {
    return wavLsbEngine.blockCapacity(profile, policySamples: policySamples);
  }

  int minimumWavSamples(int requiredBytes) {
    return wavLsbEngine.minimumSamples(requiredBytes);
  }

  int minimumWavCarrierBytes(
    SteganographyServiceWavCarrierInfo wav,
    int requiredBytes,
  ) {
    return wavLsbEngine.minimumCarrierBytes(wav, requiredBytes);
  }

  int wavSlotCapacity(
    SteganographyServiceWavStegoProfile profile,
    int slot, {
    required Iterable<int> policySamples,
  }) {
    return wavLsbEngine.slotCapacity(
      profile,
      slot,
      policySamples: policySamples,
    );
  }

  int minimumDualWavSamples({
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    return wavLsbEngine.minimumDualSamples(
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
    );
  }

  int minimumDualWavCarrierBytes(
    SteganographyServiceWavCarrierInfo wav, {
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    return wavLsbEngine.minimumDualCarrierBytes(
      wav,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
    );
  }

  Iterable<int> wavPolicySamples(SteganographyServiceWavCarrierInfo wav) {
    return wavLsbEngine.policySamples(
      wav,
      roundMaterialFactory: prfSuite.publicPolicyRoundMaterial,
    );
  }

  void writeWavBytesAtSamples(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav,
    Uint8List bytes,
    Iterable<int> samples, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    wavLsbEngine.writeBytesAtSamples(
      carrierBytes,
      wav,
      bytes,
      samples,
      revealBudget: revealBudget,
    );
  }

  Uint8List readWavBytesAtSamples(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav, {
    required int byteCount,
    required Iterable<int> samples,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return wavLsbEngine.readBytesAtSamples(
      carrierBytes,
      wav,
      byteCount: byteCount,
      samples: samples,
      revealBudget: revealBudget,
    );
  }

  Uint8List wavCarrierDigest(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return wavLsbEngine.carrierDigest(
      carrierBytes,
      wav,
      revealBudget: revealBudget,
    );
  }

  SteganographyServiceIsoBmffCarrierInfo parseIsoBmffCarrier(
    Uint8List carrierBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
  }) {
    return isoBmffCarrierParser.parse(carrierBytes, mediaKind: mediaKind);
  }

  SteganographyServiceIsoBmffFreeRegion largestWritableMp4FreeRegion(
    SteganographyServiceIsoBmffCarrierInfo mp4,
  ) {
    return isoBmffLsbEngine.largestWritableRegion(mp4);
  }

  int mp4FreeBoxBlockCapacity(SteganographyServiceIsoBmffFreeRegion region) {
    return isoBmffLsbEngine.blockCapacity(region);
  }

  int mp4FreeBoxSlotCapacity(
    SteganographyServiceIsoBmffFreeRegion region,
    int slot, {
    required Iterable<int> policyPositions,
  }) {
    return isoBmffLsbEngine.slotCapacity(
      region,
      slot,
      policyPositions: policyPositions,
    );
  }

  Iterable<int> mp4FreePolicyPositions(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffFreeRegion region,
  ) {
    return isoBmffLsbEngine.policyPositions(
      carrierBytes,
      region,
      roundMaterialFactory: prfSuite.publicPolicyRoundMaterial,
    );
  }

  Uint8List mp4FreeCarrierDigest(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffFreeRegion region, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return isoBmffLsbEngine.carrierDigest(
      carrierBytes,
      region,
      revealBudget: revealBudget,
    );
  }

  ({SteganographyServiceIsoBmffFreeRegion region, Uint8List digest})?
  probeDenseTerminalRegion(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffCarrierInfo carrier, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final terminal = carrier.boxes.lastOrNull;
    if (terminal == null ||
        terminal.type != 'free' ||
        terminal.end != carrierBytes.length) {
      return null;
    }
    final region = SteganographyIsoBmffFreeRegion(
      offset: terminal.offset,
      dataOffset: terminal.dataOffset,
      dataLength: terminal.dataLength,
    );
    final digest = isoBmffDenseEngine.probeTerminalRegion(
      carrierBytes,
      region,
      revealBudget: revealBudget,
    );
    return digest == null ? null : (region: region, digest: digest);
  }

  Iterable<int> absoluteMp4FreeOffsets(
    SteganographyServiceIsoBmffFreeRegion region,
    Iterable<int> relativePositions,
  ) {
    return isoBmffLsbEngine.absoluteOffsets(region, relativePositions);
  }

  void writeLsbBytesAtByteOffsets(
    Uint8List carrierBytes,
    Uint8List bytes,
    Iterable<int> offsets, {
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    isoBmffLsbEngine.writeBytesAtOffsets(
      carrierBytes,
      bytes,
      offsets,
      revealBudget: revealBudget,
    );
  }

  Uint8List readLsbBytesAtByteOffsets(
    Uint8List carrierBytes, {
    required int byteCount,
    required Iterable<int> offsets,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return isoBmffLsbEngine.readBytesAtOffsets(
      carrierBytes,
      byteCount: byteCount,
      offsets: offsets,
      revealBudget: revealBudget,
    );
  }

  Iterable<int> imagePolicyPositions(
    img.Image image, {
    required int headerLength,
  }) {
    if (headerLength != imagePolicyHeaderLength) {
      throw ArgumentError.value(headerLength, 'headerLength');
    }
    return imageLsbEngine.policyPositions(image, protocol: imageLsbProtocol);
  }

  Iterable<int> imagePolicyPositionsForDimensions({
    required int width,
    required int height,
    required int headerLength,
  }) {
    if (headerLength != imagePolicyHeaderLength) {
      throw ArgumentError.value(headerLength, 'headerLength');
    }
    return imageLsbEngine.policyPositionsForDimensions(
      width: width,
      height: height,
      protocol: imageLsbProtocol,
    );
  }

  void writeLsbBytesAtPositions(
    img.Image image,
    Uint8List bytes,
    Iterable<int> positions, {
    bool match = true,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    imageLsbEngine.writeBytesAtPositions(
      image,
      bytes,
      positions,
      match: match,
      protocol: imageLsbProtocol,
      revealBudget: revealBudget,
    );
  }

  Uint8List readLsbBytesAtPositions(
    img.Image image, {
    required int byteCount,
    required Iterable<int> positions,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return imageLsbEngine.readBytesAtPositions(
      image,
      byteCount: byteCount,
      positions: positions,
      revealBudget: revealBudget,
    );
  }

  String formatBytes(int bytes) {
    if (bytes < 1024) {
      return '$bytes B';
    }
    final kb = bytes / 1024;
    if (kb < 1024) {
      return '${kb.toStringAsFixed(1)} KB';
    }
    return '${(kb / 1024).toStringAsFixed(2)} MB';
  }
}
