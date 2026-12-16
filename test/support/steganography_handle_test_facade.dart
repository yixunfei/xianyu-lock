import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';

/// Test-only convenience facade over the production staged, handle-only API.
///
/// It deliberately accepts no plaintext credential type and never becomes
/// part of the application API. Borrowed credential handles remain owned by
/// the test; every prepared key handle created here is released before return.
extension ToolboxSteganographyHandleTestFacade on ToolboxSteganographyService {
  ToolboxSteganographyCapacityCheck checkTextWriteCapacity({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required String text,
    required bool dualLayerEnabled,
    String coverText = '',
    required ToolboxCryptoAlgorithm encryption,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
  }) {
    return checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      textUtf8Bytes: utf8.encode(text).length,
      dualLayerEnabled: dualLayerEnabled,
      coverTextUtf8Bytes: utf8.encode(coverText).length,
      encryption: encryption,
      strength: strength,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
  }

  ToolboxSteganographyCapacityCheck checkFileWriteCapacity({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List fileBytes,
    bool dualLayerEnabled = false,
    Uint8List? coverFileBytes,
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
  }) {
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
    );
  }

  ToolboxSteganographyEmbedResult embedText({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required String text,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    String? sourceExtension,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
    ToolboxSteganographyLocatorStrength locatorStrength =
        ToolboxSteganographyLocatorStrength.standard,
    ToolboxSteganographyCarrierProtectionMode carrierProtectionMode =
        ToolboxSteganographyCarrierProtectionMode.deniable,
    bool allowCarrierOverwrite = false,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final payload = prepareTextPayload(
      text: text,
      encryption: encryption,
      credential: credential,
      strength: strength,
      keyFileBytes: keyFileBytes,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    ToolboxSteganographyPreparedLocator? locator;
    try {
      locator = deriveWriteLocator(
        mediaKind: mediaKind,
        credential: credential,
        keyFileBytes: keyFileBytes,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      );
      return embedPreparedSingle(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        payload: payload,
        locator: locator,
        sourceExtension: sourceExtension,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      );
    } finally {
      locator?.wipe();
      payload.wipe();
    }
  }

  ToolboxSteganographyEmbedResult embedFile({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List fileBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    String? sourceExtension,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
    ToolboxSteganographyLocatorStrength locatorStrength =
        ToolboxSteganographyLocatorStrength.standard,
    ToolboxSteganographyCarrierProtectionMode carrierProtectionMode =
        ToolboxSteganographyCarrierProtectionMode.deniable,
    bool allowCarrierOverwrite = false,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final payload = prepareFilePayload(
      fileBytes: fileBytes,
      encryption: encryption,
      credential: credential,
      strength: strength,
      keyFileBytes: keyFileBytes,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    ToolboxSteganographyPreparedLocator? locator;
    try {
      locator = deriveWriteLocator(
        mediaKind: mediaKind,
        credential: credential,
        keyFileBytes: keyFileBytes,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      );
      return embedPreparedSingle(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        payload: payload,
        locator: locator,
        sourceExtension: sourceExtension,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      );
    } finally {
      locator?.wipe();
      payload.wipe();
    }
  }

  ToolboxSteganographyEmbedResult embedDualText({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required String coverText,
    required String hiddenText,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle coverCredential,
    required CryptoNativeCredentialHandle hiddenCredential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? hiddenKeyFileBytes,
    String? sourceExtension,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
    ToolboxSteganographyLocatorStrength locatorStrength =
        ToolboxSteganographyLocatorStrength.standard,
    ToolboxSteganographyCarrierProtectionMode carrierProtectionMode =
        ToolboxSteganographyCarrierProtectionMode.deniable,
    bool allowCarrierOverwrite = false,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final cover = prepareTextPayload(
      text: coverText,
      encryption: encryption,
      credential: coverCredential,
      strength: strength,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    final hidden = prepareTextPayload(
      text: hiddenText,
      encryption: encryption,
      credential: hiddenCredential,
      strength: strength,
      keyFileBytes: hiddenKeyFileBytes,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    return _embedDualPreparedForTesting(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      coverPayload: cover,
      hiddenPayload: hidden,
      coverCredential: coverCredential,
      hiddenCredential: hiddenCredential,
      hiddenKeyFileBytes: hiddenKeyFileBytes,
      sourceExtension: sourceExtension,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }

  ToolboxSteganographyEmbedResult embedDualFile({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required Uint8List coverFileBytes,
    required Uint8List hiddenFileBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle coverCredential,
    required CryptoNativeCredentialHandle hiddenCredential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? hiddenKeyFileBytes,
    String? sourceExtension,
    String? coverFileName,
    String? coverMediaType,
    String? hiddenFileName,
    String? hiddenMediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    ToolboxSteganographyLocatorAlgorithm locatorAlgorithm =
        ToolboxSteganographyLocatorAlgorithm.sha256,
    ToolboxSteganographyLocatorStrength locatorStrength =
        ToolboxSteganographyLocatorStrength.standard,
    ToolboxSteganographyCarrierProtectionMode carrierProtectionMode =
        ToolboxSteganographyCarrierProtectionMode.deniable,
    bool allowCarrierOverwrite = false,
    ToolboxSteganographyEmbeddingPreference embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    bool capacityModeConfirmed = false,
  }) {
    final cover = prepareFilePayload(
      fileBytes: coverFileBytes,
      encryption: encryption,
      credential: coverCredential,
      strength: strength,
      fileName: coverFileName,
      mediaType: coverMediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    final hidden = prepareFilePayload(
      fileBytes: hiddenFileBytes,
      encryption: encryption,
      credential: hiddenCredential,
      strength: strength,
      keyFileBytes: hiddenKeyFileBytes,
      fileName: hiddenFileName,
      mediaType: hiddenMediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    return _embedDualPreparedForTesting(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      coverPayload: cover,
      hiddenPayload: hidden,
      coverCredential: coverCredential,
      hiddenCredential: hiddenCredential,
      hiddenKeyFileBytes: hiddenKeyFileBytes,
      sourceExtension: sourceExtension,
      locatorAlgorithm: locatorAlgorithm,
      locatorStrength: locatorStrength,
      carrierProtectionMode: carrierProtectionMode,
      allowCarrierOverwrite: allowCarrierOverwrite,
      embeddingPreference: embeddingPreference,
      capacityModeConfirmed: capacityModeConfirmed,
    );
  }

  ToolboxSteganographyRevealResult revealText({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    bool hiddenLayer = false,
    bool allowHighCostLocator = false,
    bool allowHighCostPayloadKdf = false,
  }) {
    final prepared = _extractForTesting(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      credential: credential,
      keyFileBytes: keyFileBytes,
      hiddenLayer: hiddenLayer,
      allowHighCostLocator: allowHighCostLocator,
    );
    try {
      return decryptPreparedText(
        prepared: prepared,
        credential: credential,
        keyFileBytes: keyFileBytes,
        confirmedKdfCost: _confirmedPayloadCostForTesting(
          prepared,
          confirmed: allowHighCostPayloadKdf,
        ),
      );
    } finally {
      prepared.wipe();
    }
  }

  ToolboxSteganographyFileRevealResult revealFile({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    bool hiddenLayer = false,
    bool allowHighCostLocator = false,
    bool allowHighCostPayloadKdf = false,
  }) {
    final prepared = _extractForTesting(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
      credential: credential,
      keyFileBytes: keyFileBytes,
      hiddenLayer: hiddenLayer,
      allowHighCostLocator: allowHighCostLocator,
    );
    try {
      return decryptPreparedFile(
        prepared: prepared,
        credential: credential,
        keyFileBytes: keyFileBytes,
        confirmedKdfCost: _confirmedPayloadCostForTesting(
          prepared,
          confirmed: allowHighCostPayloadKdf,
        ),
      );
    } finally {
      prepared.wipe();
    }
  }

  ToolboxSteganographySanitizeResult stripHiddenData({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    bool hiddenLayer = false,
    bool allowHighCostLocator = false,
  }) {
    final plan = inspectRevealLocator(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
    );
    ToolboxSteganographyPreparedLocator? locator;
    try {
      locator = deriveRevealLocator(
        plan: plan,
        credential: credential,
        keyFileBytes: keyFileBytes,
        hiddenLayer: hiddenLayer,
        allowHighCostLocator: allowHighCostLocator,
      );
      return stripPreparedWithLocator(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        plan: plan,
        locator: locator,
      );
    } finally {
      locator?.wipe();
      plan.wipe();
    }
  }
}

extension on ToolboxSteganographyService {
  ToolboxSteganographyEmbedResult _embedDualPreparedForTesting({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required ToolboxSteganographyPreparedPayload coverPayload,
    required ToolboxSteganographyPreparedPayload hiddenPayload,
    required CryptoNativeCredentialHandle coverCredential,
    required CryptoNativeCredentialHandle hiddenCredential,
    required Uint8List? hiddenKeyFileBytes,
    required String? sourceExtension,
    required ToolboxSteganographyLocatorAlgorithm locatorAlgorithm,
    required ToolboxSteganographyLocatorStrength locatorStrength,
    required ToolboxSteganographyCarrierProtectionMode carrierProtectionMode,
    required bool allowCarrierOverwrite,
    required ToolboxSteganographyEmbeddingPreference embeddingPreference,
    required bool capacityModeConfirmed,
  }) {
    ToolboxSteganographyPreparedLocator? coverLocator;
    ToolboxSteganographyPreparedLocator? hiddenLocator;
    try {
      coverLocator = deriveWriteLocator(
        mediaKind: mediaKind,
        credential: coverCredential,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
      );
      hiddenLocator = deriveWriteLocator(
        mediaKind: mediaKind,
        credential: hiddenCredential,
        keyFileBytes: hiddenKeyFileBytes,
        locatorAlgorithm: locatorAlgorithm,
        locatorStrength: locatorStrength,
        carrierProtectionMode: carrierProtectionMode,
        coverLocator: coverLocator,
        hiddenLayer: true,
      );
      return embedPreparedDual(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        coverPayload: coverPayload,
        hiddenPayload: hiddenPayload,
        coverLocator: coverLocator,
        hiddenLocator: hiddenLocator,
        sourceExtension: sourceExtension,
        carrierProtectionMode: carrierProtectionMode,
        allowCarrierOverwrite: allowCarrierOverwrite,
        embeddingPreference: embeddingPreference,
        capacityModeConfirmed: capacityModeConfirmed,
      );
    } finally {
      hiddenLocator?.wipe();
      coverLocator?.wipe();
      hiddenPayload.wipe();
      coverPayload.wipe();
    }
  }

  ToolboxSteganographyPreparedReveal _extractForTesting({
    required ToolboxSteganographyMediaKind mediaKind,
    required Uint8List carrierBytes,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required bool hiddenLayer,
    required bool allowHighCostLocator,
  }) {
    final plan = inspectRevealLocator(
      mediaKind: mediaKind,
      carrierBytes: carrierBytes,
    );
    ToolboxSteganographyPreparedLocator? locator;
    try {
      locator = deriveRevealLocator(
        plan: plan,
        credential: credential,
        keyFileBytes: keyFileBytes,
        hiddenLayer: hiddenLayer,
        allowHighCostLocator: allowHighCostLocator,
      );
      return extractPreparedRevealWithLocator(
        mediaKind: mediaKind,
        carrierBytes: carrierBytes,
        plan: plan,
        locator: locator,
      );
    } finally {
      locator?.wipe();
      plan.wipe();
    }
  }

  ToolboxCryptoKdfResourceEstimate? _confirmedPayloadCostForTesting(
    ToolboxSteganographyPreparedReveal prepared, {
    required bool confirmed,
  }) {
    if (!confirmed) {
      return null;
    }
    return ToolboxCryptoService().inspectEnvelopeKdfResource(
      prepared.cryptoEnvelopeBytes,
    );
  }
}
