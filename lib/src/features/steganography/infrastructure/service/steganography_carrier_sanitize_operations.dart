import 'package:image/image.dart' as img;

import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_carrier_read_operations.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_locator_crypto_operations.dart';
import 'steganography_service_engine.dart';

extension SteganographyPreparedCarrierSanitizeOperations
    on SteganographyServiceEngine {
  Uint8List randomImagePolicyDecoy() {
    final salt = randomLocatorSalt();
    final tail = randomBytes(imagePolicyHeaderLength - salt.length);
    return Uint8List.fromList(<int>[...salt, ...tail]);
  }

  Uint8List randomMediaPolicyDecoy() {
    final salt = randomMediaLocatorSalt();
    final tail = randomBytes(mediaPolicyHeaderLength - salt.length);
    return Uint8List.fromList(<int>[...salt, ...tail]);
  }

  ToolboxSteganographySanitizeResult stripPreparedImageWithLocator({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final sourceExtension = stegoImageSourceExtension(carrierBytes);
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage: 'Unsupported image format or no hidden payload found.',
      applyOrientation: false,
      revealBudget: revealBudget,
    );
    final policy = imagePolicyPositions(
      image,
      headerLength: imagePolicyHeaderLength,
    ).toList(growable: false);
    SteganographyServiceImageBlockReadResult? read;
    try {
      read = readWithPreparedLocators(
        locators: <ToolboxSteganographyPreparedLocator>[locator],
        fallbackAlgorithm: locatorAlgorithm,
        noPayloadMessage: 'No hidden image payload found.',
        read: (key, slot, algorithm) =>
            readRandomizedLsbBlockWithPolicyReservation(
              image,
              locatorSecret: key,
              slot: slot,
              policyPositions: policy,
              locatorAlgorithm: algorithm,
              revealBudget: revealBudget,
            ),
      );
      final verifiedRead = read!;
      final removed = imageLsbEngine.clearBlockWithPolicyReservation(
        image: image,
        locatorSecret: locator.locatorKey,
        slot: verifiedRead.slot,
        policyPositions: policy,
        locatorAlgorithm: locatorAlgorithm,
        protocol: imageLsbProtocol,
        randomPolicyDecoy: randomImagePolicyDecoy,
        revealBudget: revealBudget,
      );
      if (!removed) {
        throw const ToolboxSteganographyException(
          'No hidden image payload found.',
          code: ToolboxSteganographyErrorCode.noPayload,
        );
      }
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(img.encodePng(image, level: 6)),
        outputExtension: 'png',
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(carrierBytes),
        outputExtension: sourceExtension,
        removed: false,
      );
    } finally {
      wipeSensitiveBytes(read?.block);
      wipeCarrierImage('image.strip.single', image);
    }
  }

  ToolboxSteganographySanitizeResult stripPreparedAudioWithLocator({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final carrier = parseAudioCarrier(carrierBytes);
    final wav = carrier.wav;
    if (wav != null) {
      return _stripPreparedWavWithLocator(
        carrierBytes: carrierBytes,
        wav: wav,
        locator: locator,
        locatorAlgorithm: locatorAlgorithm,
        revealBudget: revealBudget,
      );
    }
    return _stripPreparedIsoBmffWithLocator(
      carrierBytes: carrierBytes,
      carrier: carrier.isoBmff!,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      locator: locator,
      locatorAlgorithm: locatorAlgorithm,
      outputExtension: defaultIsoBmffAudioExtension(carrier.isoBmff!),
      revealBudget: revealBudget,
    );
  }

  ToolboxSteganographySanitizeResult stripPreparedVideoWithLocator({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final carrier = parseVideoCarrier(carrierBytes);
    return _stripPreparedIsoBmffWithLocator(
      carrierBytes: carrierBytes,
      carrier: carrier,
      mediaKind: ToolboxSteganographyMediaKind.video,
      locator: locator,
      locatorAlgorithm: locatorAlgorithm,
      outputExtension: defaultIsoBmffVideoExtension(carrier),
      revealBudget: revealBudget,
    );
  }

  ToolboxSteganographySanitizeResult _stripPreparedWavWithLocator({
    required Uint8List carrierBytes,
    required SteganographyServiceWavCarrierInfo wav,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    SteganographyServiceAudioBlockReadResult? read;
    try {
      read = readAnyRandomizedWavBlockDetails(
        carrierBytes,
        wav,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locator.locatorStrength,
        preparedLocators: <ToolboxSteganographyPreparedLocator>[locator],
        revealBudget: revealBudget,
      );
      final output = Uint8List.fromList(carrierBytes);
      if (read.slot == null) {
        final decoy = randomMediaPolicyDecoy();
        try {
          writeWavBytesAtSamples(
            output,
            wav,
            decoy,
            read.policySamples,
            revealBudget: revealBudget,
          );
        } finally {
          wipeSensitiveBytes(decoy);
        }
      }
      _clearWavRead(output, wav, read, revealBudget);
      return ToolboxSteganographySanitizeResult(
        bytes: output,
        outputExtension: 'wav',
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(carrierBytes),
        outputExtension: 'wav',
        removed: false,
      );
    } finally {
      wipeSensitiveBytes(read?.block);
    }
  }

  ToolboxSteganographySanitizeResult _stripPreparedIsoBmffWithLocator({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedLocator locator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required String outputExtension,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    SteganographyServiceVideoBlockReadResult? read;
    try {
      read = readAnyIsoBmffFreeBoxBlockDetails(
        carrierBytes: carrierBytes,
        carrier: carrier,
        mediaKind: mediaKind,
        credential: null,
        keyFileBytes: null,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locator.locatorStrength,
        preparedLocators: <ToolboxSteganographyPreparedLocator>[locator],
        revealBudget: revealBudget,
      );
      final denseRegion = read.denseTerminalRegion;
      if (denseRegion != null) {
        return ToolboxSteganographySanitizeResult(
          bytes: isoBmffDenseEngine.removeTerminalRegion(
            carrierBytes,
            denseRegion,
          ),
          outputExtension: outputExtension,
          removed: true,
        );
      }
      final output = Uint8List.fromList(carrierBytes);
      if (read.slot == null) {
        final decoy = randomMediaPolicyDecoy();
        try {
          writeLsbBytesAtByteOffsets(
            output,
            decoy,
            read.policyOffsets,
            revealBudget: revealBudget,
          );
        } finally {
          wipeSensitiveBytes(decoy);
        }
      }
      _clearIsoRead(output, read, revealBudget);
      return ToolboxSteganographySanitizeResult(
        bytes: output,
        outputExtension: outputExtension,
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(carrierBytes),
        outputExtension: outputExtension,
        removed: false,
      );
    } finally {
      wipeSensitiveBytes(read?.block);
    }
  }
}

extension SteganographyPreparedCarrierPairSanitizeOperations
    on SteganographyServiceEngine {
  ToolboxSteganographySanitizeResult stripPreparedImagePair({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final sourceExtension = stegoImageSourceExtension(carrierBytes);
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage: 'Unsupported image format or no hidden payload found.',
      applyOrientation: false,
      revealBudget: revealBudget,
    );
    final policy = imagePolicyPositions(
      image,
      headerLength: imagePolicyHeaderLength,
    ).toList(growable: false);
    SteganographyServiceImageBlockReadResult? coverRead;
    SteganographyServiceImageBlockReadResult? hiddenRead;
    try {
      coverRead = readRandomizedLsbBlockWithPolicyReservation(
        image,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        policyPositions: policy,
        locatorAlgorithm: locatorAlgorithm,
        revealBudget: revealBudget,
      );
      hiddenRead = readRandomizedLsbBlockWithPolicyReservation(
        image,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        policyPositions: policy,
        locatorAlgorithm: locatorAlgorithm,
        revealBudget: revealBudget,
      );
      final coverRemoved = imageLsbEngine.clearBlockWithPolicyReservation(
        image: image,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        policyPositions: policy,
        locatorAlgorithm: locatorAlgorithm,
        protocol: imageLsbProtocol,
        randomPolicyDecoy: randomImagePolicyDecoy,
        revealBudget: revealBudget,
      );
      final hiddenRemoved = imageLsbEngine.clearBlockWithPolicyReservation(
        image: image,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        policyPositions: policy,
        locatorAlgorithm: locatorAlgorithm,
        protocol: imageLsbProtocol,
        randomPolicyDecoy: randomImagePolicyDecoy,
        revealBudget: revealBudget,
      );
      if (!coverRemoved || !hiddenRemoved) {
        throw const ToolboxSteganographyException(
          'No hidden image payload found.',
          code: ToolboxSteganographyErrorCode.noPayload,
        );
      }
      _overwriteImagePolicyWithDecoy(image, policy, revealBudget);
      revealBudget.checkpoint();
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(img.encodePng(image, level: 6)),
        outputExtension: 'png',
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      return ToolboxSteganographySanitizeResult(
        bytes: Uint8List.fromList(carrierBytes),
        outputExtension: sourceExtension,
        removed: false,
      );
    } finally {
      wipeSensitive('strip.coverBlock', coverRead?.block);
      wipeSensitive('strip.hiddenBlock', hiddenRead?.block);
      wipeCarrierImage('image.strip.dual', image);
    }
  }

  ToolboxSteganographySanitizeResult stripPreparedAudioPair({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    revealBudget.checkpoint();
    final carrier = parseAudioCarrier(carrierBytes);
    final wav = carrier.wav;
    if (wav != null) {
      return _stripPreparedWavPair(
        carrierBytes: carrierBytes,
        wav: wav,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        locatorAlgorithm: locatorAlgorithm,
        revealBudget: revealBudget,
      );
    }
    final iso = carrier.isoBmff!;
    return _stripPreparedIsoBmffPair(
      carrierBytes: carrierBytes,
      carrier: iso,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      locatorAlgorithm: locatorAlgorithm,
      outputExtension: defaultIsoBmffAudioExtension(iso),
      revealBudget: revealBudget,
    );
  }

  ToolboxSteganographySanitizeResult stripPreparedVideoPair({
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    revealBudget.checkpoint();
    final carrier = parseVideoCarrier(carrierBytes);
    return _stripPreparedIsoBmffPair(
      carrierBytes: carrierBytes,
      carrier: carrier,
      mediaKind: ToolboxSteganographyMediaKind.video,
      coverLocator: coverLocator,
      hiddenLocator: hiddenLocator,
      locatorAlgorithm: locatorAlgorithm,
      outputExtension: defaultIsoBmffVideoExtension(carrier),
      revealBudget: revealBudget,
    );
  }

  ToolboxSteganographySanitizeResult _stripPreparedWavPair({
    required Uint8List carrierBytes,
    required SteganographyServiceWavCarrierInfo wav,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    Uint8List? output;
    SteganographyServiceAudioBlockReadResult? coverRead;
    SteganographyServiceAudioBlockReadResult? hiddenRead;
    try {
      final profile = wavStegoProfile(
        carrierBytes,
        wav,
        revealBudget: revealBudget,
      );
      final policy = wavPolicySamples(wav).toList(growable: false);
      final digest = wavCarrierDigest(
        carrierBytes,
        wav,
        revealBudget: revealBudget,
      );
      coverRead = readRandomizedWavBlockWithPolicyReservation(
        carrierBytes,
        wav,
        profile,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        policySamples: policy,
        carrierDigest: digest,
        revealBudget: revealBudget,
        locatorAlgorithm: locatorAlgorithm,
      );
      hiddenRead = readRandomizedWavBlockWithPolicyReservation(
        carrierBytes,
        wav,
        profile,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        policySamples: policy,
        carrierDigest: digest,
        revealBudget: revealBudget,
        locatorAlgorithm: locatorAlgorithm,
      );
      output = Uint8List.fromList(carrierBytes);
      _overwritePreparedWavPair(
        output: output,
        wav: wav,
        policySamples: policy,
        coverRead: coverRead,
        hiddenRead: hiddenRead,
        revealBudget: revealBudget,
      );
      return ToolboxSteganographySanitizeResult(
        bytes: output,
        outputExtension: 'wav',
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      final fallback = output ?? Uint8List.fromList(carrierBytes);
      fallback.setAll(0, carrierBytes);
      return ToolboxSteganographySanitizeResult(
        bytes: fallback,
        outputExtension: 'wav',
        removed: false,
      );
    } finally {
      wipeSensitive('strip.coverBlock', coverRead?.block);
      wipeSensitive('strip.hiddenBlock', hiddenRead?.block);
    }
  }

  ToolboxSteganographySanitizeResult _stripPreparedIsoBmffPair({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required String outputExtension,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final dense = probeDenseTerminalRegion(
      carrierBytes,
      carrier,
      revealBudget: revealBudget,
    );
    if (dense != null) {
      return _stripPreparedDenseIsoBmffPair(
        carrierBytes: carrierBytes,
        region: dense.region,
        digest: dense.digest,
        mediaKind: mediaKind,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        outputExtension: outputExtension,
        revealBudget: revealBudget,
      );
    }
    Uint8List? output;
    SteganographyServiceVideoBlockReadResult? coverRead;
    SteganographyServiceVideoBlockReadResult? hiddenRead;
    try {
      final region = largestWritableMp4FreeRegion(carrier);
      final policy = mp4FreePolicyPositions(
        carrierBytes,
        region,
      ).toList(growable: false);
      final policyOffsets = absoluteMp4FreeOffsets(
        region,
        policy,
      ).toList(growable: false);
      final digest = mp4FreeCarrierDigest(
        carrierBytes,
        region,
        revealBudget: revealBudget,
      );
      coverRead = readMp4FreeBoxBlockWithPolicyReservation(
        carrierBytes,
        region,
        mediaKind: mediaKind,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        policyPositions: policy,
        policyOffsets: policyOffsets,
        carrierDigest: digest,
        revealBudget: revealBudget,
        locatorAlgorithm: locatorAlgorithm,
      );
      hiddenRead = readMp4FreeBoxBlockWithPolicyReservation(
        carrierBytes,
        region,
        mediaKind: mediaKind,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        policyPositions: policy,
        policyOffsets: policyOffsets,
        carrierDigest: digest,
        revealBudget: revealBudget,
        locatorAlgorithm: locatorAlgorithm,
      );
      output = Uint8List.fromList(carrierBytes);
      _overwritePreparedIsoBmffPair(
        output: output,
        policyOffsets: policyOffsets,
        coverRead: coverRead,
        hiddenRead: hiddenRead,
        revealBudget: revealBudget,
      );
      return ToolboxSteganographySanitizeResult(
        bytes: output,
        outputExtension: outputExtension,
        removed: true,
      );
    } on ToolboxSteganographyException catch (error) {
      if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
        rethrow;
      }
      final fallback = output ?? Uint8List.fromList(carrierBytes);
      fallback.setAll(0, carrierBytes);
      return ToolboxSteganographySanitizeResult(
        bytes: fallback,
        outputExtension: outputExtension,
        removed: false,
      );
    } finally {
      wipeSensitive('strip.coverBlock', coverRead?.block);
      wipeSensitive('strip.hiddenBlock', hiddenRead?.block);
    }
  }

  ToolboxSteganographySanitizeResult _stripPreparedDenseIsoBmffPair({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffFreeRegion region,
    required Uint8List digest,
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyPreparedLocator coverLocator,
    required ToolboxSteganographyPreparedLocator hiddenLocator,
    required String outputExtension,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    SteganographyIsoBmffDenseReadResult? coverRead;
    SteganographyIsoBmffDenseReadResult? hiddenRead;
    try {
      coverRead = isoBmffDenseEngine.readBlock(
        carrierBytes: carrierBytes,
        region: region,
        mediaKind: mediaKind,
        carrierDigest: digest,
        locatorSecret: coverLocator.locatorKey,
        slot: 1,
        locatorAlgorithm: coverLocator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
        revealBudget: revealBudget,
      );
      hiddenRead = isoBmffDenseEngine.readBlock(
        carrierBytes: carrierBytes,
        region: region,
        mediaKind: mediaKind,
        carrierDigest: digest,
        locatorSecret: hiddenLocator.locatorKey,
        slot: 0,
        locatorAlgorithm: hiddenLocator.locatorAlgorithm,
        protocol: mediaLsbProtocol,
        revealBudget: revealBudget,
      );
      return ToolboxSteganographySanitizeResult(
        bytes: isoBmffDenseEngine.removeTerminalRegion(carrierBytes, region),
        outputExtension: outputExtension,
        removed: true,
      );
    } finally {
      wipeSensitiveBytes(coverRead?.block);
      wipeSensitiveBytes(hiddenRead?.block);
      wipeSensitiveBytes(digest);
    }
  }

  void _overwriteImagePolicyWithDecoy(
    img.Image image,
    Iterable<int> policy,
    SteganographyMediaRevealBudget revealBudget,
  ) {
    final decoy = randomImagePolicyDecoy();
    try {
      imageLsbEngine.writeBytesAtPositions(
        image,
        decoy,
        policy,
        protocol: imageLsbProtocol,
        match: false,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveBytes(decoy);
    }
  }

  void _overwritePreparedWavPair({
    required Uint8List output,
    required SteganographyServiceWavCarrierInfo wav,
    required Iterable<int> policySamples,
    required SteganographyServiceAudioBlockReadResult coverRead,
    required SteganographyServiceAudioBlockReadResult hiddenRead,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final decoy = randomMediaPolicyDecoy();
    try {
      writeWavBytesAtSamples(
        output,
        wav,
        decoy,
        policySamples,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveBytes(decoy);
    }
    _clearWavRead(output, wav, coverRead, revealBudget);
    _clearWavRead(output, wav, hiddenRead, revealBudget);
  }

  void _clearWavRead(
    Uint8List output,
    SteganographyServiceWavCarrierInfo wav,
    SteganographyServiceAudioBlockReadResult read,
    SteganographyMediaRevealBudget budget,
  ) {
    wavLsbEngine.clearSamples(
      output,
      wav,
      read.headerSamples,
      mediaHeaderLength,
      randomBytes: randomBytes,
      revealBudget: budget,
    );
    wavLsbEngine.clearSamples(
      output,
      wav,
      read.payloadSamples,
      read.block.length,
      randomBytes: randomBytes,
      revealBudget: budget,
    );
  }

  void _overwritePreparedIsoBmffPair({
    required Uint8List output,
    required Iterable<int> policyOffsets,
    required SteganographyServiceVideoBlockReadResult coverRead,
    required SteganographyServiceVideoBlockReadResult hiddenRead,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final decoy = randomMediaPolicyDecoy();
    try {
      writeLsbBytesAtByteOffsets(
        output,
        decoy,
        policyOffsets,
        revealBudget: revealBudget,
      );
    } finally {
      wipeSensitiveBytes(decoy);
    }
    _clearIsoRead(output, coverRead, revealBudget);
    _clearIsoRead(output, hiddenRead, revealBudget);
  }

  void _clearIsoRead(
    Uint8List output,
    SteganographyServiceVideoBlockReadResult read,
    SteganographyMediaRevealBudget budget,
  ) {
    isoBmffLsbEngine.clearOffsets(
      output,
      read.headerOffsets,
      mediaHeaderLength,
      randomBytes: randomBytes,
      revealBudget: budget,
    );
    isoBmffLsbEngine.clearOffsets(
      output,
      read.payloadOffsets,
      read.block.length,
      randomBytes: randomBytes,
      revealBudget: budget,
    );
  }
}
