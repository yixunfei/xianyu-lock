import 'steganography_service_engine.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_policy_operations.dart';
import '../../domain/steganography_wav_models.dart';
import '../../../../services/crypto_native/crypto_native.dart';

extension SteganographyCapacityOperationsA on SteganographyServiceEngine {
  ToolboxSteganographyCapacityCheck checkTextWriteCapacity({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required String text,
    required bool dualLayerEnabled,
    String coverText = '',
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    CryptoNativeCredentialHandle? coverCredential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    final textUtf8Bytes = validateTextPayloadResource(text);
    final coverTextUtf8Bytes = dualLayerEnabled
        ? validateTextPayloadResource(coverText)
        : 0;
    validateWriteCredentialPolicy(
      encryption: encryption,
      strength: strength,
      credential: credential,
      dualLayerEnabled: dualLayerEnabled,
      coverCredential: coverCredential,
      keyFileBytes: keyFileBytes,
    );
    return checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      textUtf8Bytes: textUtf8Bytes,
      dualLayerEnabled: dualLayerEnabled,
      coverTextUtf8Bytes: coverTextUtf8Bytes,
      encryption: encryption,
      strength: strength,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
      embeddingPreference: embeddingPreference,
    );
  }

  /// Capacity-only path used by the UI worker. Payload bytes, passphrases, and
  /// key files are deliberately absent so a preview cannot duplicate hundreds
  /// of MiB of secret data merely to compare lengths.
  ToolboxSteganographyCapacityCheck checkTextWriteCapacityFromUtf8Lengths({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required int textUtf8Bytes,
    required bool dualLayerEnabled,
    int coverTextUtf8Bytes = 0,
    required ToolboxCryptoAlgorithm encryption,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    if (textUtf8Bytes <= 0 || textUtf8Bytes > maxTextPayloadUtf8Bytes) {
      throw const ToolboxSteganographyException('Secret text is empty.');
    }
    if (dualLayerEnabled &&
        (coverTextUtf8Bytes <= 0 ||
            coverTextUtf8Bytes > maxTextPayloadUtf8Bytes)) {
      throw const ToolboxSteganographyException('Secret text is empty.');
    }
    validateStegoWriteSecurity(
      encryption: encryption,
      strength: strength,
      keyFileBytes: null,
    );
    validateMediaWriteBackend(mediaKind);

    if (dualLayerEnabled) {
      final coverRequired = estimatedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.text,
        plainBytesLength: coverTextUtf8Bytes,
        encryption: encryption,
        strength: strength,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
      );
      final hiddenRequired = estimatedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.text,
        plainBytesLength: textUtf8Bytes,
        encryption: encryption,
        strength: strength,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
      );
      return checkDualCapacity(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        coverRequiredBytes: coverRequired,
        hiddenRequiredBytes: hiddenRequired,
        embeddingPreference: embeddingPreference,
      ).bindToSource(carrierFingerprint(carrierBytes));
    }

    final requiredBytes = estimatedBlockLength(
      payloadKind: ToolboxSteganographyPayloadKind.text,
      plainBytesLength: textUtf8Bytes,
      encryption: encryption,
      strength: strength,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    final check = switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => checkSingleImageCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
      ),
      ToolboxSteganographyMediaKind.audio => checkAudioCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
        embeddingPreference: embeddingPreference,
      ),
      ToolboxSteganographyMediaKind.video => checkVideoCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
        embeddingPreference: embeddingPreference,
      ),
    };
    return check.bindToSource(carrierFingerprint(carrierBytes));
  }

  ToolboxSteganographyCapacityCheck checkFileWriteCapacity({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List fileBytes,
    bool dualLayerEnabled = false,
    Uint8List? coverFileBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    CryptoNativeCredentialHandle? coverCredential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    String? coverFileName,
    String? coverMediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    validateWriteCredentialPolicy(
      encryption: encryption,
      strength: strength,
      credential: credential,
      dualLayerEnabled: dualLayerEnabled,
      coverCredential: coverCredential,
      keyFileBytes: keyFileBytes,
    );
    return checkFileWriteCapacityFromLengths(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      fileBytesLength: fileBytes.length,
      dualLayerEnabled: dualLayerEnabled,
      coverFileBytesLength: coverFileBytes?.length,
      encryption: encryption,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      coverFileName: coverFileName,
      coverMediaType: coverMediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
      embeddingPreference: embeddingPreference,
    );
  }

  /// File capacity preview using only byte lengths and bounded metadata. The
  /// carrier still has to be parsed, but the secret and cover file bodies are
  /// not transferred to the preview isolate.
  ToolboxSteganographyCapacityCheck checkFileWriteCapacityFromLengths({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required int fileBytesLength,
    bool dualLayerEnabled = false,
    int? coverFileBytesLength,
    required ToolboxCryptoAlgorithm encryption,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    String? fileName,
    String? mediaType,
    String? coverFileName,
    String? coverMediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    validateFileCapacityInput(
      carrierBytes: carrierBytes,
      fileBytesLength: fileBytesLength,
      dualLayerEnabled: dualLayerEnabled,
      coverFileBytesLength: coverFileBytesLength,
    );
    validateStegoWriteSecurity(
      encryption: encryption,
      strength: strength,
      keyFileBytes: null,
    );
    validateMediaWriteBackend(mediaKind);

    if (dualLayerEnabled) {
      final coverRequired = estimatedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.file,
        plainBytesLength: coverFileBytesLength!,
        encryption: encryption,
        strength: strength,
        fileName: coverFileName,
        mediaType: coverMediaType,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
      );
      final hiddenRequired = estimatedBlockLength(
        payloadKind: ToolboxSteganographyPayloadKind.file,
        plainBytesLength: fileBytesLength,
        encryption: encryption,
        strength: strength,
        fileName: fileName,
        mediaType: mediaType,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
      );
      return checkDualCapacity(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        coverRequiredBytes: coverRequired,
        hiddenRequiredBytes: hiddenRequired,
        embeddingPreference: embeddingPreference,
      ).bindToSource(carrierFingerprint(carrierBytes));
    }

    final requiredBytes = estimatedBlockLength(
      payloadKind: ToolboxSteganographyPayloadKind.file,
      plainBytesLength: fileBytesLength,
      encryption: encryption,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    final check = switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => checkSingleImageCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
      ),
      ToolboxSteganographyMediaKind.audio => checkAudioCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
        embeddingPreference: embeddingPreference,
      ),
      ToolboxSteganographyMediaKind.video => checkVideoCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
        embeddingPreference: embeddingPreference,
      ),
    };
    return check.bindToSource(carrierFingerprint(carrierBytes));
  }

  // [C-01] Payload-existence oracle removed: the service layer no longer
  // attempts to decrypt existing content to detect a payload. Doing so let any
  // caller with a valid credential use the embed path as a binary-search oracle
  // for payload existence, destroying deniability.
  //
  // The UI layer must ask the user "overwrite existing content?" before every
  // embed attempt. Deniable carriers intentionally have no safe occupancy
  // probe, so a public marker (or the absence of one) cannot safely waive that
  // confirmation. The service respects the caller's explicit
  // `allowCarrierOverwrite` decision and never performs a decryption-based
  // existence check.
  // [P-04] Capacity check now reads only the image header (width × height)
  // via startDecode() instead of decoding all pixel data. For a 12 MP image
  // this reduces peak memory from ~36 MB (full RGBA decode) to < 1 KB
  // (just the IHDR/SOF header). Full pixel decode happens only when the
  // user actually confirms the embed operation.
  ToolboxSteganographyCapacityCheck checkSingleImageCapacity({
    required Uint8List carrierBytes,
    required int requiredBytes,
  }) {
    if (carrierBytes.length > maxImageCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Image file is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      return _checkSingleJpegCapacity(
        carrierBytes: carrierBytes,
        requiredBytes: requiredBytes,
      );
    }
    final info = validateDecodableCarrierDimensions(
      carrierBytes,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    final dimensions = normalizedCarrierDimensions(
      carrierBytes,
      info,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    final width = dimensions.width;
    final height = dimensions.height;
    final capacity = imageLsbEngine.singleCapacityForDimensions(
      width: width,
      height: height,
    );
    if (capacity <= 0) {
      throw const ToolboxSteganographyException(
        'Image is too small.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return ToolboxSteganographyCapacityCheck(
      dualLayer: false,
      mediaKind: ToolboxSteganographyMediaKind.image,
      width: width,
      height: height,
      capacityBytes: capacity,
      requiredBytes: requiredBytes,
      minimumPixels: minimumSingleLayerPixels(requiredBytes),
      carrierLabel: 'PNG image randomized LSB',
    );
  }

  // Dual-layer policy positions depend only on the admitted dimensions. Keep
  // capacity preflight header-only so preview does not allocate and normalize a
  // full pixel buffer that the eventual embed stage must decode again.
  ToolboxSteganographyCapacityCheck checkDualImageCapacity({
    required Uint8List carrierBytes,
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      throw const ToolboxSteganographyException(
        'JPEG coefficient carriers support one payload layer only.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final info = validateDecodableCarrierDimensions(
      carrierBytes,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    final dimensions = normalizedCarrierDimensions(
      carrierBytes,
      info,
      failureMessage:
          'Unsupported image format. Pick PNG/JPG/WebP/GIF style images.',
    );
    final policyPositions = imagePolicyPositionsForDimensions(
      width: dimensions.width,
      height: dimensions.height,
      headerLength: imagePolicyHeaderLength,
    );
    final coverCapacity = imageLsbEngine.slotCapacityForDimensions(
      width: dimensions.width,
      height: dimensions.height,
      policyPositions: policyPositions,
      slot: 1,
    );
    final hiddenCapacity = imageLsbEngine.slotCapacityForDimensions(
      width: dimensions.width,
      height: dimensions.height,
      policyPositions: policyPositions,
      slot: 0,
    );
    final requiredBytes = coverRequiredBytes + hiddenRequiredBytes;
    return ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      mediaKind: ToolboxSteganographyMediaKind.image,
      width: dimensions.width,
      height: dimensions.height,
      capacityBytes: coverCapacity + hiddenCapacity,
      requiredBytes: requiredBytes,
      coverCapacityBytes: coverCapacity,
      hiddenCapacityBytes: hiddenCapacity,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      minimumPixels: minimumDualLayerPixels(
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
      ),
      carrierLabel: 'PNG image dual randomized LSB',
    );
  }

  ToolboxSteganographyCapacityCheck _checkSingleJpegCapacity({
    required Uint8List carrierBytes,
    required int requiredBytes,
  }) {
    final probe = jpegCoefficientCarrier.probe(carrierBytes);
    final capacity = jpegCoefficientCarrier.capacity(carrierBytes);
    if (!capacity.locatorSupported || capacity.payloadCapacityBytes <= 0) {
      throw const ToolboxSteganographyException(
        'JPEG image has too few stable DCT coefficients.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return ToolboxSteganographyCapacityCheck(
      dualLayer: false,
      mediaKind: ToolboxSteganographyMediaKind.image,
      width: probe.width,
      height: probe.height,
      capacityBytes: capacity.payloadCapacityBytes,
      requiredBytes: requiredBytes,
      minimumPixels: probe.width * probe.height,
      carrierLabel: jpegCoefficientCarrier.describe(probe, capacity),
    );
  }

  ToolboxSteganographyCapacityCheck checkDualCapacity({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    return switch (mediaKind) {
      ToolboxSteganographyMediaKind.image => checkDualImageCapacity(
        carrierBytes: carrierBytes,
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
      ),
      ToolboxSteganographyMediaKind.audio => checkDualAudioCapacity(
        carrierBytes: carrierBytes,
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
        embeddingPreference: embeddingPreference,
      ),
      ToolboxSteganographyMediaKind.video => checkDualVideoCapacity(
        carrierBytes: carrierBytes,
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
        embeddingPreference: embeddingPreference,
      ),
    };
  }
}

extension SteganographyFileCapacityValidation on SteganographyServiceEngine {
  void validateFileCapacityInput({
    required Uint8List carrierBytes,
    required int fileBytesLength,
    required bool dualLayerEnabled,
    required int? coverFileBytesLength,
  }) {
    if (carrierBytes.isEmpty) {
      throw const ToolboxSteganographyException('Source media is empty.');
    }
    if (fileBytesLength <= 0) {
      throw const ToolboxSteganographyException('Secret file is empty.');
    }
    if (fileBytesLength > maxSecretFileBytes) {
      throw const ToolboxSteganographyException(
        'Secret file exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (dualLayerEnabled &&
        (coverFileBytesLength == null || coverFileBytesLength <= 0)) {
      throw const ToolboxSteganographyException('Cover file is empty.');
    }
    if (dualLayerEnabled && coverFileBytesLength! > maxSecretFileBytes) {
      throw const ToolboxSteganographyException(
        'Cover file exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
  }
}

extension SteganographyCapacityOperationsB on SteganographyServiceEngine {
  ToolboxSteganographyCapacityCheck checkAudioCapacity({
    required Uint8List carrierBytes,
    required int requiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    if (SteganographyMediaFormatDetector.looksLikeWav(carrierBytes)) {
      final input = prepareWavWriteInput(carrierBytes);
      try {
        return _checkWavCapacity(input, requiredBytes);
      } finally {
        input.dispose();
      }
    }
    final carrier = parseAudioCarrier(carrierBytes);
    final isoBmff = carrier.isoBmff!;
    return _checkIsoBmffSingleCapacity(
      carrierBytes: carrierBytes,
      carrier: isoBmff,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      requiredBytes: requiredBytes,
      embeddingPreference: embeddingPreference,
    );
  }

  ToolboxSteganographyCapacityCheck checkDualAudioCapacity({
    required Uint8List carrierBytes,
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    if (SteganographyMediaFormatDetector.looksLikeWav(carrierBytes)) {
      final input = prepareWavWriteInput(carrierBytes);
      try {
        return _checkDualWavCapacity(
          input,
          coverRequiredBytes,
          hiddenRequiredBytes,
        );
      } finally {
        input.dispose();
      }
    }
    final carrier = parseAudioCarrier(carrierBytes);
    final isoBmff = carrier.isoBmff!;
    return _checkIsoBmffDualCapacity(
      carrierBytes: carrierBytes,
      carrier: isoBmff,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      embeddingPreference: embeddingPreference,
    );
  }

  ToolboxSteganographyCapacityCheck _checkWavCapacity(
    SteganographyWavWriteInput input,
    int requiredBytes,
  ) {
    final profile = wavStegoProfile(input.bytes, input.carrier);
    final policySamples = wavPolicySamples(input.carrier);
    final capacity = wavBlockCapacity(profile, policySamples: policySamples);
    if (capacity <= 0) {
      throw const ToolboxSteganographyException(
        'Audio carrier is too small.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return ToolboxSteganographyCapacityCheck(
      dualLayer: false,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      width: 0,
      height: 0,
      capacityBytes: capacity,
      requiredBytes: requiredBytes,
      minimumPixels: minimumWavSamples(requiredBytes),
      minimumCarrierBytes: minimumWavCarrierBytes(input.carrier, requiredBytes),
      carrierLabel: '${input.carrierLabel} low-density randomized sample LSB',
      wavOutputFacts: _wavOutputFacts(input),
    );
  }

  ToolboxSteganographyCapacityCheck _checkDualWavCapacity(
    SteganographyWavWriteInput input,
    int coverRequiredBytes,
    int hiddenRequiredBytes,
  ) {
    final profile = wavStegoProfile(input.bytes, input.carrier);
    final policySamples = wavPolicySamples(input.carrier);
    final coverCapacity = wavSlotCapacity(
      profile,
      1,
      policySamples: policySamples,
    );
    final hiddenCapacity = wavSlotCapacity(
      profile,
      0,
      policySamples: policySamples,
    );
    if (coverCapacity <= 0 || hiddenCapacity <= 0) {
      throw const ToolboxSteganographyException(
        'Audio carrier is too small.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    return ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      width: 0,
      height: 0,
      capacityBytes: coverCapacity + hiddenCapacity,
      requiredBytes: coverRequiredBytes + hiddenRequiredBytes,
      coverCapacityBytes: coverCapacity,
      hiddenCapacityBytes: hiddenCapacity,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      minimumPixels: minimumDualWavSamples(
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
      ),
      minimumCarrierBytes: minimumDualWavCarrierBytes(
        input.carrier,
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
      ),
      carrierLabel:
          '${input.carrierLabel} dual low-density randomized sample LSB',
      wavOutputFacts: _wavOutputFacts(input),
    );
  }

  ToolboxSteganographyCapacityCheck checkVideoCapacity({
    required Uint8List carrierBytes,
    required int requiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    final mp4 = parseVideoCarrier(carrierBytes);
    return _checkIsoBmffSingleCapacity(
      carrierBytes: carrierBytes,
      carrier: mp4,
      mediaKind: ToolboxSteganographyMediaKind.video,
      requiredBytes: requiredBytes,
      embeddingPreference: embeddingPreference,
    );
  }

  ToolboxSteganographyCapacityCheck checkDualVideoCapacity({
    required Uint8List carrierBytes,
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  }) {
    final mp4 = parseVideoCarrier(carrierBytes);
    return _checkIsoBmffDualCapacity(
      carrierBytes: carrierBytes,
      carrier: mp4,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      embeddingPreference: embeddingPreference,
    );
  }

  ToolboxSteganographyCapacityCheck _checkIsoBmffSingleCapacity({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required int requiredBytes,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
  }) {
    final regions = isoBmffLsbEngine.writableRegions(carrier)
      ..sort(
        (left, right) =>
            mp4FreeBoxBlockCapacity(right)
                .compareTo(mp4FreeBoxBlockCapacity(left)),
      );
    final stealthCapacity = regions.isEmpty
        ? 0
        : mp4FreeBoxBlockCapacity(regions.first);
    final useStealth = switch (embeddingPreference) {
      ToolboxSteganographyEmbeddingPreference.stealth => true,
      ToolboxSteganographyEmbeddingPreference.capacity => false,
      ToolboxSteganographyEmbeddingPreference.automatic =>
        stealthCapacity >= requiredBytes,
    };
    if (useStealth) {
      return ToolboxSteganographyCapacityCheck(
        dualLayer: false,
        mediaKind: mediaKind,
        width: 0,
        height: 0,
        capacityBytes: stealthCapacity,
        requiredBytes: requiredBytes,
        minimumPixels: 0,
        minimumCarrierBytes: carrierBytes.length,
        carrierLabel:
            '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} stealth existing-padding LSB',
        embeddingPreference: embeddingPreference,
        embeddingChannel: ToolboxSteganographyEmbeddingChannel.stealth,
        estimatedOutputBytes: carrierBytes.length,
      );
    }
    final layout = isoBmffDenseEngine.planSingle(requiredBytes: requiredBytes);
    return ToolboxSteganographyCapacityCheck(
      dualLayer: false,
      mediaKind: mediaKind,
      width: 0,
      height: 0,
      capacityBytes: layout.coverCapacityBytes,
      requiredBytes: requiredBytes,
      minimumPixels: 0,
      minimumCarrierBytes: carrierBytes.length,
      carrierLabel:
          '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} detectable dense encrypted capacity',
      embeddingPreference: embeddingPreference,
      embeddingChannel: ToolboxSteganographyEmbeddingChannel.capacity,
      requiresCapacityModeConfirmation: true,
      estimatedOutputBytes: carrierBytes.length + 8 + layout.dataLength,
    );
  }

  ToolboxSteganographyCapacityCheck _checkIsoBmffDualCapacity({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
  }) {
    final regions = isoBmffLsbEngine.writableRegions(carrier);
    SteganographyServiceIsoBmffFreeRegion? stealthRegion;
    var stealthCoverCapacity = 0;
    var stealthHiddenCapacity = 0;
    for (final region in regions) {
      final policy = mp4FreePolicyPositions(carrierBytes, region);
      final cover = mp4FreeBoxSlotCapacity(region, 1, policyPositions: policy);
      final hidden = mp4FreeBoxSlotCapacity(region, 0, policyPositions: policy);
      if (cover + hidden > stealthCoverCapacity + stealthHiddenCapacity) {
        stealthRegion = region;
        stealthCoverCapacity = cover;
        stealthHiddenCapacity = hidden;
      }
    }
    final stealthFits =
        stealthRegion != null &&
        stealthCoverCapacity >= coverRequiredBytes &&
        stealthHiddenCapacity >= hiddenRequiredBytes;
    final useStealth = switch (embeddingPreference) {
      ToolboxSteganographyEmbeddingPreference.stealth => true,
      ToolboxSteganographyEmbeddingPreference.capacity => false,
      ToolboxSteganographyEmbeddingPreference.automatic => stealthFits,
    };
    if (useStealth) {
      return ToolboxSteganographyCapacityCheck(
        dualLayer: true,
        mediaKind: mediaKind,
        width: 0,
        height: 0,
        capacityBytes: stealthCoverCapacity + stealthHiddenCapacity,
        requiredBytes: coverRequiredBytes + hiddenRequiredBytes,
        coverCapacityBytes: stealthCoverCapacity,
        hiddenCapacityBytes: stealthHiddenCapacity,
        coverRequiredBytes: coverRequiredBytes,
        hiddenRequiredBytes: hiddenRequiredBytes,
        minimumPixels: 0,
        minimumCarrierBytes: carrierBytes.length,
        carrierLabel:
            '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} dual stealth existing-padding LSB',
        embeddingPreference: embeddingPreference,
        embeddingChannel: ToolboxSteganographyEmbeddingChannel.stealth,
        estimatedOutputBytes: carrierBytes.length,
      );
    }
    final layout = isoBmffDenseEngine.planDual(
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
    );
    return ToolboxSteganographyCapacityCheck(
      dualLayer: true,
      mediaKind: mediaKind,
      width: 0,
      height: 0,
      capacityBytes: layout.totalCapacityBytes,
      requiredBytes: coverRequiredBytes + hiddenRequiredBytes,
      coverCapacityBytes: layout.coverCapacityBytes,
      hiddenCapacityBytes: layout.hiddenCapacityBytes,
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
      minimumPixels: 0,
      minimumCarrierBytes: carrierBytes.length,
      carrierLabel:
          '${isoBmffCarrierLabel(carrier)} ${mediaKind.name} dual detectable dense encrypted capacity',
      embeddingPreference: embeddingPreference,
      embeddingChannel: ToolboxSteganographyEmbeddingChannel.capacity,
      requiresCapacityModeConfirmation: true,
      estimatedOutputBytes: carrierBytes.length + 8 + layout.dataLength,
    );
  }

  int estimatedBlockLength({
    required ToolboxSteganographyPayloadKind payloadKind,
    required int plainBytesLength,
    required ToolboxCryptoAlgorithm encryption,
    required ToolboxCryptoStrength strength,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
  }) {
    if (payloadKind == ToolboxSteganographyPayloadKind.text &&
        (fileName != null || mediaType != null)) {
      throw const ToolboxSteganographyException(
        'Text payload metadata is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    validateWritePayloadMetadata(fileName);
    validateWritePayloadMetadata(mediaType);
    final cryptoEstimate = cryptoService.estimateEnvelopeSize(
      plainBytes: privatePayloadCodec.sealedLength(plainBytesLength),
      algorithm: encryption,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    return payloadEnvelopeCodec.estimateSealedBlockLength(
      cryptoEnvelopeBytes: cryptoEstimate.recommendedBytes,
    );
  }

  void validateWritePayloadMetadata(String? value) {
    if (value == null) {
      return;
    }
    payloadEnvelopeCodec.validateMetadata(
      value,
      errorMessage: 'Payload metadata is invalid.',
    );
  }

  int minimumSingleLayerPixels(int requiredBytes) {
    return imageLsbEngine.minimumSingleLayerPixels(requiredBytes);
  }

  int minimumDualLayerPixels({
    required int coverRequiredBytes,
    required int hiddenRequiredBytes,
  }) {
    return imageLsbEngine.minimumDualLayerPixels(
      coverRequiredBytes: coverRequiredBytes,
      hiddenRequiredBytes: hiddenRequiredBytes,
    );
  }
}

ToolboxSteganographyWavOutputFacts _wavOutputFacts(
  SteganographyWavWriteInput input,
) {
  final descriptor = input.sourceDescriptor;
  final policy = input.outputPolicy;
  return ToolboxSteganographyWavOutputFacts(
    sourceCodecId: descriptor.codecId.value,
    outputCodecId: policy.normalizesInput
        ? SteganographyWavCodecId.pcm.value
        : descriptor.codecId.value,
    sourceBytes: input.originalSourceBytes,
    estimatedOutputBytes: input.bytes.length,
    sourceBitsPerSample: descriptor.bitsPerSample,
    outputBitsPerSample: policy.outputBitsPerSample,
    channelCount: descriptor.channels,
    sampleRate: descriptor.sampleRate,
    sourceExtensible: descriptor.extensible,
    normalizesInput: policy.normalizesInput,
    lossy: policy.lossy,
  );
}
