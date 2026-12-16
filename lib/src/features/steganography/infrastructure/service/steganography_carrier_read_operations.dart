import 'package:image/image.dart' as img;

import '../../../../core/security/sensitive_bytes.dart';
import 'steganography_service_engine.dart';
import 'steganography_carrier_support_operations.dart';
import 'steganography_locator_crypto_operations.dart';
import 'steganography_prepared_locator_operations.dart';
import '../../../../services/crypto_native/crypto_native.dart';

typedef SteganographyLocatorBlockReader<T> = T Function(
  CryptoNativeKeyHandle locatorSecret,
  int? slot,
  ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
);

extension SteganographyCarrierReadOperationsA on SteganographyServiceEngine {
  Uint8List extractImageBlock(
    Uint8List carrierBytes, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final budget =
        revealBudget ??
        (preparedLocators == null
            ? newMediaRevealBudget(
                carrierBytes.length,
                mediaKind: ToolboxSteganographyMediaKind.image,
              )
            : revealBudgetForLocators(carrierBytes.length, preparedLocators));
    if (jpegCoefficientCarrier.matches(carrierBytes)) {
      return extractJpegCoefficientBlock(
        carrierBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        preparedLocators: preparedLocators,
        revealBudget: budget,
      );
    }
    final image = decodeCarrierImage(
      carrierBytes,
      failureMessage: 'Unsupported image format or no hidden payload found.',
      applyOrientation: false,
      revealBudget: budget,
    );
    try {
      final block = readRandomizedLsbBlock(
        image,
        credential: credential,
        keyFileBytes: keyFileBytes,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        preparedLocators: preparedLocators,
        revealBudget: budget,
      );
      budget.checkpoint();
      return block;
    } finally {
      wipeCarrierImage('image.reveal', image);
    }
  }

  Uint8List extractJpegCoefficientBlock(
    Uint8List carrierBytes, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final prepared = preparedLocators;
    late final Uint8List block;
    if (prepared != null) {
      if (prepared.length != 1 || prepared.single.hiddenLayer) {
        throw const ToolboxSteganographyException(
          'JPEG coefficient carriers support one cover payload layer only.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      revealBudget.chargeScanBytes(carrierBytes.length * 2);
      try {
        block = jpegCoefficientCarrier
            .extractPayload(
              input: carrierBytes,
              locatorKey: prepared.single.locatorKey,
            )
            .bytes;
      } on ToolboxSteganographyException catch (error) {
        if (error.code != ToolboxSteganographyErrorCode.noPayload) {
          rethrow;
        }
        throw const ToolboxSteganographyException(
          'JPEG payload authentication failed.',
          code: ToolboxSteganographyErrorCode.authentication,
        );
      }
    } else {
      revealBudget.chargeScanBytes(carrierBytes.length * 3);
      final header = jpegCoefficientCarrier.extractLocator(carrierBytes);
      final inspection = locatorHeaderCodec.inspectImage(header);
      if (inspection == null) {
        throw const ToolboxSteganographyException(
          'No hidden JPEG payload found.',
          code: ToolboxSteganographyErrorCode.noPayload,
        );
      }
      if (revealBudget.candidateRegionsConsumed == 0) {
        revealBudget.chargeCandidateRegion();
      }
      block = readWithLocatorCandidates(
        candidates: <SteganographyLocatorCandidate>[
          SteganographyLocatorCandidate(
            algorithm: inspection.algorithm,
            strength: inspection.strength,
            salt: inspection.salt,
          ),
        ],
        credential: credential,
        keyFileBytes: keyFileBytes,
        mediaKind: ToolboxSteganographyMediaKind.image,
        locatorKdfBudget: revealBudget,
        noPayloadMessage: 'No hidden JPEG payload found.',
        read: (secret, _, _) => jpegCoefficientCarrier
            .extractPayload(input: carrierBytes, locatorKey: secret)
            .bytes,
      );
    }
    revealBudget.chargePositionProbes(
      jpegCoefficientCarrier.positionProbesForPayload(block.length),
    );
    revealBudget.checkpoint();
    return block;
  }

  Uint8List extractAudioBlock(
    Uint8List carrierBytes, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final budget =
        revealBudget ??
        (preparedLocators == null
            ? newMediaRevealBudget(
                carrierBytes.length,
                mediaKind: ToolboxSteganographyMediaKind.audio,
              )
            : revealBudgetForLocators(carrierBytes.length, preparedLocators));
    budget.checkpoint();
    final carrier = parseAudioCarrier(carrierBytes);
    budget.checkpoint();
    return readAnyAudioBlockDetails(
      carrierBytes: carrierBytes,
      carrier: carrier,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      preparedLocators: preparedLocators,
      revealBudget: budget,
    ).block;
  }

  Uint8List extractVideoBlock(
    Uint8List carrierBytes, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final budget =
        revealBudget ??
        (preparedLocators == null
            ? newMediaRevealBudget(
                carrierBytes.length,
                mediaKind: ToolboxSteganographyMediaKind.video,
              )
            : revealBudgetForLocators(carrierBytes.length, preparedLocators));
    budget.checkpoint();
    final carrier = parseVideoCarrier(carrierBytes);
    budget.checkpoint();
    return readAnyIsoBmffFreeBoxBlockDetails(
      carrierBytes: carrierBytes,
      carrier: carrier,
      mediaKind: ToolboxSteganographyMediaKind.video,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      preparedLocators: preparedLocators,
      revealBudget: budget,
    ).block;
  }

  SteganographyServiceAudioBlockReadResult readAnyAudioBlockDetails({
    required Uint8List carrierBytes,
    required SteganographyServiceAudioCarrier carrier,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final wav = carrier.wav;
    if (wav != null) {
      return readAnyRandomizedWavBlockDetails(
        carrierBytes,
        wav,
        credential: credential,
        keyFileBytes: keyFileBytes,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        preparedLocators: preparedLocators,
        revealBudget: revealBudget,
      );
    }
    final videoRead = readAnyIsoBmffFreeBoxBlockDetails(
      carrierBytes: carrierBytes,
      carrier: carrier.isoBmff!,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      preparedLocators: preparedLocators,
      revealBudget: revealBudget,
    );
    return SteganographyServiceAudioBlockReadResult(
      block: videoRead.block,
      headerSamples: videoRead.headerOffsets,
      payloadSamples: videoRead.payloadOffsets,
      policySamples: videoRead.policyOffsets,
      slot: videoRead.slot,
    );
  }

  SteganographyServiceAudioBlockReadResult readAnyRandomizedWavBlockDetails(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final budget =
        revealBudget ??
        (preparedLocators == null
            ? newMediaRevealBudget(
                carrierBytes.length,
                mediaKind: ToolboxSteganographyMediaKind.audio,
              )
            : revealBudgetForLocators(carrierBytes.length, preparedLocators));
    final profile = wavStegoProfile(carrierBytes, wav, revealBudget: budget);
    final policySamples = wavPolicySamples(wav);
    final policyHeader = readWavBytesAtSamples(
      carrierBytes,
      wav,
      byteCount: mediaPolicyHeaderLength,
      samples: policySamples,
      revealBudget: budget,
    );
    final candidates = mediaLocatorReadCandidates(
      policyHeader,
      mediaKind: ToolboxSteganographyMediaKind.audio,
    );
    if (candidates.isEmpty) {
      throw const ToolboxSteganographyException(
        'No hidden audio payload found.',
      );
    }
    if (budget.candidateRegionsConsumed == 0) {
      budget.chargeCandidateRegion();
    }
    final carrierDigest = wavCarrierDigest(
      carrierBytes,
      wav,
      revealBudget: budget,
    );
    if (preparedLocators != null) {
      return readWithPreparedLocators(
        locators: preparedLocators,
        fallbackAlgorithm: locatorAlgorithm,
        noPayloadMessage: 'No hidden audio payload found.',
        read: (secret, slot, algorithm) =>
            readRandomizedWavBlockWithPolicyReservation(
              carrierBytes,
              wav,
              profile,
              locatorSecret: secret,
              slot: slot,
              policySamples: policySamples,
              carrierDigest: carrierDigest,
              revealBudget: budget,
              locatorAlgorithm: algorithm,
            ),
      );
    }
    return readWithLocatorCandidates(
      candidates: candidates,
      credential: credential,
      keyFileBytes: keyFileBytes,
      mediaKind: ToolboxSteganographyMediaKind.audio,
      locatorKdfBudget: budget,
      noPayloadMessage: 'No hidden audio payload found.',
      read: (secret, slot, algorithm) =>
          readRandomizedWavBlockWithPolicyReservation(
            carrierBytes,
            wav,
            profile,
            locatorSecret: secret,
            slot: slot,
            policySamples: policySamples,
            carrierDigest: carrierDigest,
            revealBudget: budget,
            locatorAlgorithm: algorithm,
          ),
    );
  }

  SteganographyServiceAudioBlockReadResult
  readRandomizedWavBlockWithPolicyReservation(
    Uint8List carrierBytes,
    SteganographyServiceWavCarrierInfo wav,
    SteganographyServiceWavStegoProfile profile, {
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policySamples,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return wavLsbEngine.readBlockWithPolicyReservation(
      carrierBytes: carrierBytes,
      wav: wav,
      profile: profile,
      locatorSecret: locatorSecret,
      slot: slot,
      policySamples: policySamples,
      carrierDigest: carrierDigest,
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
  }
}

extension SteganographyCarrierReadOperationsB on SteganographyServiceEngine {
  SteganographyServiceVideoBlockReadResult readAnyIsoBmffFreeBoxBlockDetails({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final budget =
        revealBudget ??
        (preparedLocators == null
            ? newMediaRevealBudget(carrierBytes.length, mediaKind: mediaKind)
            : revealBudgetForLocators(carrierBytes.length, preparedLocators));
    final dense = probeDenseTerminalRegion(
      carrierBytes,
      carrier,
      revealBudget: budget,
    );
    if (dense != null) {
      try {
        return _readAnyDenseIsoBmffBlock(
          carrierBytes: carrierBytes,
          region: dense.region,
          carrierDigest: dense.digest,
          mediaKind: mediaKind,
          credential: credential,
          keyFileBytes: keyFileBytes,
          locatorAlgorithm: locatorAlgorithm,
          preparedLocators: preparedLocators,
          revealBudget: budget,
        );
      } finally {
        wipeSensitiveBytes(dense.digest);
      }
    }
    return _readAnyStealthIsoBmffBlock(
      carrierBytes: carrierBytes,
      carrier: carrier,
      mediaKind: mediaKind,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      preparedLocators: preparedLocators,
      revealBudget: budget,
    );
  }

  SteganographyServiceVideoBlockReadResult _readAnyStealthIsoBmffBlock({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffCarrierInfo carrier,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final region = largestWritableMp4FreeRegion(carrier);
    final policyPositions = mp4FreePolicyPositions(carrierBytes, region);
    final policyOffsets = absoluteMp4FreeOffsets(region, policyPositions);
    final policyHeader = readLsbBytesAtByteOffsets(
      carrierBytes,
      byteCount: mediaPolicyHeaderLength,
      offsets: policyOffsets,
      revealBudget: revealBudget,
    );
    final candidates = mediaLocatorReadCandidates(
      policyHeader,
      mediaKind: mediaKind,
    );
    if (candidates.isEmpty) {
      throw const ToolboxSteganographyException(
        'No hidden media payload found.',
      );
    }
    if (revealBudget.candidateRegionsConsumed == 0) {
      revealBudget.chargeCandidateRegion();
    }
    final carrierDigest = mp4FreeCarrierDigest(
      carrierBytes,
      region,
      revealBudget: revealBudget,
    );
    if (preparedLocators != null) {
      return readWithPreparedLocators(
        locators: preparedLocators,
        fallbackAlgorithm: locatorAlgorithm,
        noPayloadMessage: 'No hidden media payload found.',
        read: (secret, slot, algorithm) =>
            readMp4FreeBoxBlockWithPolicyReservation(
              carrierBytes,
              region,
              mediaKind: mediaKind,
              locatorSecret: secret,
              slot: slot,
              policyPositions: policyPositions,
              policyOffsets: policyOffsets,
              carrierDigest: carrierDigest,
              revealBudget: revealBudget,
              locatorAlgorithm: algorithm,
            ),
      );
    }
    return readWithLocatorCandidates(
      candidates: candidates,
      credential: credential,
      keyFileBytes: keyFileBytes,
      mediaKind: mediaKind,
      locatorKdfBudget: revealBudget,
      noPayloadMessage: 'No hidden media payload found.',
      read: (secret, slot, algorithm) =>
          readMp4FreeBoxBlockWithPolicyReservation(
            carrierBytes,
            region,
            mediaKind: mediaKind,
            locatorSecret: secret,
            slot: slot,
            policyPositions: policyPositions,
            policyOffsets: policyOffsets,
            carrierDigest: carrierDigest,
            revealBudget: revealBudget,
            locatorAlgorithm: algorithm,
          ),
    );
  }

  SteganographyServiceVideoBlockReadResult _readAnyDenseIsoBmffBlock({
    required Uint8List carrierBytes,
    required SteganographyServiceIsoBmffFreeRegion region,
    required Uint8List carrierDigest,
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    required SteganographyMediaRevealBudget revealBudget,
  }) {
    final header = isoBmffDenseEngine.readLocatorHeader(
      carrierBytes: carrierBytes,
      region: region,
      carrierDigest: carrierDigest,
      policyHeaderBytes: mediaPolicyHeaderLength,
      protocol: mediaLsbProtocol,
    );
    final candidates = mediaLocatorReadCandidates(header, mediaKind: mediaKind);
    if (candidates.isEmpty) {
      throw const ToolboxSteganographyException(
        'No hidden dense media payload found.',
        code: ToolboxSteganographyErrorCode.noPayload,
      );
    }
    if (revealBudget.candidateRegionsConsumed == 0) {
      revealBudget.chargeCandidateRegion();
    }
    SteganographyServiceVideoBlockReadResult read(
      CryptoNativeKeyHandle secret,
      int? slot,
      ToolboxSteganographyLocatorAlgorithm algorithm,
    ) {
      final result = isoBmffDenseEngine.readBlock(
        carrierBytes: carrierBytes,
        region: region,
        mediaKind: mediaKind,
        carrierDigest: carrierDigest,
        locatorSecret: secret,
        slot: slot,
        locatorAlgorithm: algorithm,
        protocol: mediaLsbProtocol,
        revealBudget: revealBudget,
      );
      return SteganographyIsoBmffBlockReadResult(
        block: result.block,
        headerOffsets: const <int>[],
        payloadOffsets: const <int>[],
        policyOffsets: const <int>[],
        slot: result.slot,
        denseTerminalRegion: result.region,
      );
    }

    if (preparedLocators != null) {
      return readWithPreparedLocators(
        locators: preparedLocators,
        fallbackAlgorithm: locatorAlgorithm,
        noPayloadMessage: 'No hidden dense media payload found.',
        read: read,
      );
    }
    return readWithLocatorCandidates(
      candidates: candidates,
      credential: credential,
      keyFileBytes: keyFileBytes,
      mediaKind: mediaKind,
      locatorKdfBudget: revealBudget,
      noPayloadMessage: 'No hidden dense media payload found.',
      read: read,
    );
  }

  SteganographyServiceVideoBlockReadResult
  readMp4FreeBoxBlockWithPolicyReservation(
    Uint8List carrierBytes,
    SteganographyServiceIsoBmffFreeRegion region, {
    required ToolboxSteganographyMediaKind mediaKind,
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required Iterable<int> policyOffsets,
    required Uint8List carrierDigest,
    required SteganographyMediaRevealBudget revealBudget,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
  }) {
    return isoBmffLsbEngine.readBlockWithPolicyReservation(
      carrierBytes: carrierBytes,
      region: region,
      mediaKind: mediaKind,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      policyOffsets: policyOffsets,
      carrierDigest: carrierDigest,
      revealBudget: revealBudget,
      locatorAlgorithm: locatorAlgorithm,
      protocol: mediaLsbProtocol,
    );
  }

  Uint8List readRandomizedLsbBlock(
    img.Image image, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return readAnyRandomizedLsbBlockDetails(
      image,
      credential: credential,
      keyFileBytes: keyFileBytes,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      preparedLocators: preparedLocators,
      revealBudget: revealBudget,
    ).block;
  }

  SteganographyServiceImageBlockReadResult readAnyRandomizedLsbBlockDetails(
    img.Image image, {
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    List<ToolboxSteganographyPreparedLocator>? preparedLocators,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    revealBudget?.checkpoint();
    final policyPositions = imagePolicyPositions(
      image,
      headerLength: imagePolicyHeaderLength,
    );
    final candidates = imageLocatorReadCandidates(
      image,
      policyPositions: policyPositions,
      revealBudget: revealBudget,
    );
    if (preparedLocators != null) {
      return readWithPreparedLocators(
        locators: preparedLocators,
        fallbackAlgorithm: locatorAlgorithm,
        noPayloadMessage: 'No hidden image payload found.',
        read: (secret, slot, algorithm) =>
            readRandomizedLsbBlockWithPolicyReservation(
              image,
              locatorSecret: secret,
              slot: slot,
              policyPositions: policyPositions,
              locatorAlgorithm: algorithm,
              revealBudget: revealBudget,
            ),
      );
    }
    return readWithLocatorCandidates(
      candidates: candidates,
      credential: credential,
      keyFileBytes: keyFileBytes,
      mediaKind: ToolboxSteganographyMediaKind.image,
      noPayloadMessage: 'No hidden image payload found.',
      read: (secret, slot, algorithm) =>
          readRandomizedLsbBlockWithPolicyReservation(
            image,
            locatorSecret: secret,
            slot: slot,
            policyPositions: policyPositions,
            locatorAlgorithm: algorithm,
            revealBudget: revealBudget,
          ),
    );
  }

  List<SteganographyLocatorCandidate> imageLocatorReadCandidates(
    img.Image image, {
    required Iterable<int> policyPositions,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    final candidates = <SteganographyLocatorCandidate>[];
    try {
      final header = readLsbBytesAtPositions(
        image,
        byteCount: imagePolicyHeaderLength,
        positions: policyPositions,
        revealBudget: revealBudget,
      );
      final inspection = locatorHeaderCodec.inspectImage(header);
      if (inspection != null) {
        candidates.add(
          SteganographyLocatorCandidate(
            algorithm: inspection.algorithm,
            strength: inspection.strength,
            salt: inspection.salt,
          ),
        );
      }
    } on ToolboxSteganographyException {
      return candidates;
    }
    return candidates;
  }

  SteganographyServiceImageBlockReadResult
  readRandomizedLsbBlockWithPolicyReservation(
    img.Image image, {
    required CryptoNativeKeyHandle locatorSecret,
    required int? slot,
    required Iterable<int> policyPositions,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return imageLsbEngine.readBlockWithPolicyReservation(
      image: image,
      locatorSecret: locatorSecret,
      slot: slot,
      policyPositions: policyPositions,
      locatorAlgorithm: locatorAlgorithm,
      protocol: imageLsbProtocol,
      revealBudget: revealBudget,
    );
  }
}

extension SteganographyLocatorReadAttempts on SteganographyServiceEngine {
  T readWithPreparedLocators<T>({
    required List<ToolboxSteganographyPreparedLocator> locators,
    required ToolboxSteganographyLocatorAlgorithm fallbackAlgorithm,
    required String noPayloadMessage,
    required SteganographyLocatorBlockReader<T> read,
  }) {
    final errors = <ToolboxSteganographyException>[];
    for (final attempt in preparedLocatorReadAttempts(locators)) {
      for (final slot in attempt.slots) {
        try {
          return read(attempt.locator.locatorKey, slot, fallbackAlgorithm);
        } on ToolboxSteganographyException catch (error) {
          if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
            rethrow;
          }
          errors.add(error);
        }
      }
    }
    throwLocatorReadFailure(
      errors,
      noPayloadMessage,
      code: ToolboxSteganographyErrorCode.noPayload,
    );
  }

  T readWithLocatorCandidates<T>({
    required List<SteganographyLocatorCandidate> candidates,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyMediaKind mediaKind,
    required String noPayloadMessage,
    required SteganographyLocatorBlockReader<T> read,
    SteganographyMediaRevealBudget? locatorKdfBudget,
  }) {
    final errors = <ToolboxSteganographyException>[];
    for (final candidate in candidates) {
      final coverDerived = deriveCandidateLocatorKey(
        candidate: candidate,
        salt: candidate.salt,
        credential: credential,
        keyFileBytes: keyFileBytes,
        mediaKind: mediaKind,
        hiddenLayer: false,
        locatorKdfBudget: locatorKdfBudget,
      );
      try {
        for (final slot in <int?>[null, 1]) {
          try {
            return read(coverDerived.key, slot, candidate.algorithm);
          } on ToolboxSteganographyException catch (error) {
            if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
              rethrow;
            }
            errors.add(error);
          }
        }
        final hiddenDerived = deriveCandidateLocatorKey(
          candidate: candidate,
          salt: candidate.salt,
          credential: credential,
          keyFileBytes: keyFileBytes,
          mediaKind: mediaKind,
          hiddenLayer: true,
          locatorKdfBudget: locatorKdfBudget,
        );
        try {
          return read(hiddenDerived.key, 0, candidate.algorithm);
        } on ToolboxSteganographyException catch (error) {
          if (error.code == ToolboxSteganographyErrorCode.resourceLimit) {
            rethrow;
          }
          errors.add(error);
        } finally {
          hiddenDerived.key.dispose();
        }
      } finally {
        coverDerived.key.dispose();
      }
    }
    throwLocatorReadFailure(errors, noPayloadMessage);
  }
}

extension SteganographyLocatorReadSecrets on SteganographyServiceEngine {
  CryptoNativeArgon2idKeyResult deriveCandidateLocatorKey({
    required SteganographyLocatorCandidate candidate,
    required Uint8List salt,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxSteganographyMediaKind mediaKind,
    required bool hiddenLayer,
    required SteganographyMediaRevealBudget? locatorKdfBudget,
  }) {
    if (locatorKdfBudget == null) {
      return deriveLocatorKey(
        credential,
        keyFileBytes,
        mediaKind: mediaKind,
        algorithm: candidate.algorithm,
        strength: candidate.strength,
        salt: salt,
        hiddenLayer: hiddenLayer,
      );
    }
    return deriveBudgetedMediaLocatorKey(
      credential,
      keyFileBytes,
      mediaKind: mediaKind,
      algorithm: candidate.algorithm,
      strength: candidate.strength,
      salt: salt,
      hiddenLayer: hiddenLayer,
      budget: locatorKdfBudget,
    );
  }

  Never throwLocatorReadFailure(
    List<ToolboxSteganographyException> errors,
    String noPayloadMessage, {
    ToolboxSteganographyErrorCode? code,
  }) {
    if (errors.isNotEmpty) {
      throw errors.last;
    }
    throw ToolboxSteganographyException(noPayloadMessage, code: code);
  }
}
