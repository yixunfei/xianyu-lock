import '../../../../services/crypto_native/crypto_native.dart';
import 'steganography_service_engine.dart';

extension SteganographyLocatorCryptoOperations on SteganographyServiceEngine {
  Uint8List randomLocatorSalt() {
    while (true) {
      final salt = randomBytes(locatorSaltLength);
      if (locatorHeaderCodec.isValidDeniableImageSalt(salt)) {
        return salt;
      }
    }
  }

  Uint8List buildImageLocatorHeader(
    Uint8List locatorSalt, {
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
  }) {
    final ancillary =
        carrierProtectionMode ==
            ToolboxSteganographyCarrierProtectionMode.deniable
        ? randomBytes(
            SteganographyLocatorHeaderCodec.imageDeniableAncillaryLength,
          )
        : null;
    return locatorHeaderCodec.encodeImage(
      locatorSalt: locatorSalt,
      algorithm: locatorAlgorithm,
      strength: locatorStrength,
      protectionMode: carrierProtectionMode,
      hintSearchStart: secureRandom.nextInt(256),
      deniableAncillary: ancillary,
    );
  }

  Uint8List randomMediaLocatorSalt() {
    while (true) {
      final salt = randomBytes(locatorSaltLength);
      if (locatorHeaderCodec.isValidDeniableMediaSalt(salt)) {
        return salt;
      }
    }
  }

  Uint8List buildMediaLocatorHeader(
    Uint8List locatorSalt, {
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
  }) {
    final ancillary =
        carrierProtectionMode ==
            ToolboxSteganographyCarrierProtectionMode.deniable
        ? randomBytes(
            SteganographyLocatorHeaderCodec.mediaDeniableAncillaryLength,
          )
        : null;
    return locatorHeaderCodec.encodeMedia(
      locatorSalt: locatorSalt,
      mediaKind: mediaKind,
      algorithm: locatorAlgorithm,
      strength: locatorStrength,
      protectionMode: carrierProtectionMode,
      hintSearchStart: secureRandom.nextInt(256),
      deniableAncillary: ancillary,
    );
  }

  List<SteganographyLocatorCandidate> mediaLocatorReadCandidates(
    Uint8List header, {
    required ToolboxSteganographyMediaKind mediaKind,
  }) {
    final inspection = locatorHeaderCodec.inspectMedia(
      header,
      mediaKind: mediaKind,
    );
    if (inspection == null) {
      return const <SteganographyLocatorCandidate>[];
    }
    return <SteganographyLocatorCandidate>[
      SteganographyLocatorCandidate(
        algorithm: inspection.algorithm,
        strength: inspection.strength,
        salt: inspection.salt,
      ),
    ];
  }

  CryptoNativeArgon2idKeyResult deriveLocatorKey(
    CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required Uint8List salt,
    required bool hiddenLayer,
  }) {
    final layer = hiddenLayer ? 'hidden' : 'cover';
    final purpose = mediaKind == ToolboxSteganographyMediaKind.image
        ? 'cipher-vault/stego/${algorithm.id}/${strength.id}/locator/$layer/v1'
        : 'cipher-vault/stego/${algorithm.id}/${strength.id}/locator/${mediaKind.name}/$layer/v1';
    try {
      return cryptoService.deriveSteganographyLocatorKey(
        credential: credential,
        keyFileBytes: keyFileBytes,
        salt: salt,
        strength: strength.cryptoStrength,
        purpose: purpose,
        length: algorithm.locatorSecretBytes,
      );
    } on ToolboxCryptoException catch (error) {
      throw ToolboxSteganographyException(error.message);
    }
  }

  CryptoNativeArgon2idKeyResult deriveBudgetedMediaLocatorKey(
    CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes, {
    required ToolboxSteganographyMediaKind mediaKind,
    required ToolboxSteganographyLocatorAlgorithm algorithm,
    required ToolboxSteganographyLocatorStrength strength,
    required Uint8List salt,
    required bool hiddenLayer,
    required SteganographyMediaRevealBudget budget,
  }) {
    budget.chargeLocatorKdfAttempt();
    final result = deriveLocatorKey(
      credential,
      keyFileBytes,
      mediaKind: mediaKind,
      algorithm: algorithm,
      strength: strength,
      salt: salt,
      hiddenLayer: hiddenLayer,
    );
    try {
      budget.checkpoint();
      return result;
    } on Object {
      result.key.dispose();
      rethrow;
    }
  }
}
