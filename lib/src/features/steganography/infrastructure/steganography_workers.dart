import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/toolbox_steganography_service.dart';

final class SteganographyHashBytesRequest {
  const SteganographyHashBytesRequest({
    required this.bytes,
    required this.algorithm,
  });

  final Uint8List bytes;
  final ToolboxCryptoHashAlgorithm algorithm;
}

final class SteganographyPrepareTextPayloadRequest {
  const SteganographyPrepareTextPayloadRequest({
    required this.text,
    required this.encryption,
    required this.credential,
    required this.strength,
    required this.keyFileBytes,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });

  final String text;
  final ToolboxCryptoAlgorithm encryption;
  final CryptoNativeCredentialHandle? credential;
  final ToolboxCryptoStrength strength;
  final Uint8List? keyFileBytes;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
}

final class SteganographyPrepareFilePayloadRequest {
  const SteganographyPrepareFilePayloadRequest({
    required this.fileBytes,
    required this.fileName,
    required this.mediaType,
    required this.encryption,
    required this.credential,
    required this.strength,
    required this.keyFileBytes,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });

  final Uint8List fileBytes;
  final String? fileName;
  final String? mediaType;
  final ToolboxCryptoAlgorithm encryption;
  final CryptoNativeCredentialHandle? credential;
  final ToolboxCryptoStrength strength;
  final Uint8List? keyFileBytes;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
}

final class SteganographyDeriveWriteLocatorRequest {
  const SteganographyDeriveWriteLocatorRequest({
    required this.mediaKind,
    required this.credential,
    required this.keyFileBytes,
    required this.locatorAlgorithm,
    required this.locatorStrength,
    required this.carrierProtectionMode,
    required this.coverLocator,
    required this.hiddenLayer,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final ToolboxSteganographyLocatorAlgorithm locatorAlgorithm;
  final ToolboxSteganographyLocatorStrength locatorStrength;
  final ToolboxSteganographyCarrierProtectionMode carrierProtectionMode;
  final ToolboxSteganographyPreparedLocator? coverLocator;
  final bool hiddenLayer;
}

final class SteganographyInspectRevealRequest {
  const SteganographyInspectRevealRequest({
    required this.mediaKind,
    required this.carrierBytes,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final Uint8List carrierBytes;
}

final class SteganographyDeriveRevealLocatorRequest {
  const SteganographyDeriveRevealLocatorRequest({
    required this.plan,
    required this.credential,
    required this.keyFileBytes,
    required this.hiddenLayer,
  });

  final ToolboxSteganographyLocatorReadPlan plan;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final bool hiddenLayer;
}

final class SteganographyEmbedPreparedRequest {
  const SteganographyEmbedPreparedRequest({
    required this.mediaKind,
    required this.carrierBytes,
    required this.coverPayload,
    required this.hiddenPayload,
    required this.coverLocator,
    required this.hiddenLocator,
    required this.sourceExtension,
    required this.carrierProtectionMode,
    required this.allowCarrierOverwrite,
    required this.embeddingPreference,
    required this.capacityModeConfirmed,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final Uint8List carrierBytes;
  final ToolboxSteganographyPreparedPayload? coverPayload;
  final ToolboxSteganographyPreparedPayload hiddenPayload;
  final ToolboxSteganographyPreparedLocator coverLocator;
  final ToolboxSteganographyPreparedLocator? hiddenLocator;
  final String? sourceExtension;
  final ToolboxSteganographyCarrierProtectionMode carrierProtectionMode;
  final bool allowCarrierOverwrite;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
  final bool capacityModeConfirmed;
}

final class SteganographyExtractPreparedRequest {
  const SteganographyExtractPreparedRequest({
    required this.mediaKind,
    required this.carrierBytes,
    required this.plan,
    required this.locator,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final Uint8List carrierBytes;
  final ToolboxSteganographyLocatorReadPlan plan;
  final ToolboxSteganographyPreparedLocator locator;
}

final class SteganographyDecryptPreparedRequest {
  const SteganographyDecryptPreparedRequest({
    required this.prepared,
    required this.credential,
    required this.keyFileBytes,
    required this.confirmedKdfCost,
    required this.verificationPublicKeyText,
    required this.recipientPrivateKey,
  });

  final ToolboxSteganographyPreparedReveal prepared;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final ToolboxCryptoKdfResourceEstimate? confirmedKdfCost;
  final String? verificationPublicKeyText;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
}

final class SteganographyTextCapacityRequest {
  const SteganographyTextCapacityRequest({
    required this.mediaKind,
    required this.carrierBytes,
    required this.textUtf8Bytes,
    required this.dualLayerEnabled,
    required this.coverTextUtf8Bytes,
    required this.encryption,
    required this.strength,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final Uint8List carrierBytes;
  final int textUtf8Bytes;
  final bool dualLayerEnabled;
  final int coverTextUtf8Bytes;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
}

final class SteganographyNormalizeImageCarrierRequest {
  const SteganographyNormalizeImageCarrierRequest({
    required this.carrierBytes,
    required this.preserveExistingPayload,
  });

  final Uint8List carrierBytes;
  final bool preserveExistingPayload;
}

final class SteganographyFileCapacityRequest {
  const SteganographyFileCapacityRequest({
    required this.mediaKind,
    required this.carrierBytes,
    required this.fileBytesLength,
    required this.dualLayerEnabled,
    required this.coverFileBytesLength,
    required this.fileName,
    required this.coverFileName,
    required this.encryption,
    required this.strength,
    required this.mediaType,
    required this.coverMediaType,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    this.embeddingPreference =
        ToolboxSteganographyEmbeddingPreference.automatic,
  });

  final ToolboxSteganographyMediaKind mediaKind;
  final Uint8List carrierBytes;
  final int fileBytesLength;
  final bool dualLayerEnabled;
  final int? coverFileBytesLength;
  final String? fileName;
  final String? coverFileName;
  final ToolboxCryptoAlgorithm encryption;
  final ToolboxCryptoStrength strength;
  final String? mediaType;
  final String? coverMediaType;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final ToolboxSteganographyEmbeddingPreference embeddingPreference;
}

ToolboxCryptoHashResult runStegoHashBytes(
  SteganographyHashBytesRequest request,
) {
  try {
    return ToolboxCryptoService().hashBytes(
      bytes: request.bytes,
      algorithm: request.algorithm,
    );
  } finally {
    wipeSensitiveBytes(request.bytes);
  }
}

ToolboxSteganographyPreparedPayload runStegoPrepareTextPayload(
  SteganographyPrepareTextPayloadRequest request,
) {
  try {
    return ToolboxSteganographyService().prepareTextPayload(
      text: request.text,
      encryption: request.encryption,
      credential: request.credential,
      strength: request.strength,
      keyFileBytes: request.keyFileBytes,
      cascade: request.cascade,
      keyBits: request.keyBits,
      macAlgorithm: request.macAlgorithm,
      signatureMode: request.signatureMode,
      recipientPublicKeyText: request.recipientPublicKeyText,
      signingPrivateKey: request.signingPrivateKey,
    );
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyPreparedPayload runStegoPrepareFilePayload(
  SteganographyPrepareFilePayloadRequest request,
) {
  try {
    return ToolboxSteganographyService().prepareFilePayload(
      fileBytes: request.fileBytes,
      fileName: request.fileName,
      mediaType: request.mediaType,
      encryption: request.encryption,
      credential: request.credential,
      strength: request.strength,
      keyFileBytes: request.keyFileBytes,
      cascade: request.cascade,
      keyBits: request.keyBits,
      macAlgorithm: request.macAlgorithm,
      signatureMode: request.signatureMode,
      recipientPublicKeyText: request.recipientPublicKeyText,
      signingPrivateKey: request.signingPrivateKey,
    );
  } finally {
    wipeSensitiveBytes(request.fileBytes);
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyPreparedLocator runStegoDeriveWriteLocator(
  SteganographyDeriveWriteLocatorRequest request,
) {
  try {
    return ToolboxSteganographyService().deriveWriteLocator(
      mediaKind: request.mediaKind,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      locatorAlgorithm: request.locatorAlgorithm,
      locatorStrength: request.locatorStrength,
      carrierProtectionMode: request.carrierProtectionMode,
      coverLocator: request.coverLocator,
      hiddenLayer: request.hiddenLayer,
    );
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyLocatorReadPlan runStegoInspectReveal(
  SteganographyInspectRevealRequest request,
) {
  try {
    return ToolboxSteganographyService().inspectRevealLocator(
      mediaKind: request.mediaKind,
      carrierBytes: request.carrierBytes,
    );
  } finally {
    wipeSensitiveBytes(request.carrierBytes);
  }
}

ToolboxSteganographyPreparedLocator runStegoDeriveRevealLocator(
  SteganographyDeriveRevealLocatorRequest request,
) {
  try {
    return ToolboxSteganographyService().deriveRevealLocator(
      plan: request.plan,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      hiddenLayer: request.hiddenLayer,
      allowHighCostLocator: true,
    );
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyEmbedResult runStegoEmbedPrepared(
  SteganographyEmbedPreparedRequest request,
) {
  try {
    final coverPayload = request.coverPayload;
    final hiddenLocator = request.hiddenLocator;
    if (coverPayload != null && hiddenLocator != null) {
      return ToolboxSteganographyService().embedPreparedDual(
        mediaKind: request.mediaKind,
        carrierBytes: request.carrierBytes,
        coverPayload: coverPayload,
        hiddenPayload: request.hiddenPayload,
        coverLocator: request.coverLocator,
        hiddenLocator: hiddenLocator,
        sourceExtension: request.sourceExtension,
        carrierProtectionMode: request.carrierProtectionMode,
        allowCarrierOverwrite: request.allowCarrierOverwrite,
        embeddingPreference: request.embeddingPreference,
        capacityModeConfirmed: request.capacityModeConfirmed,
      );
    }
    return ToolboxSteganographyService().embedPreparedSingle(
      mediaKind: request.mediaKind,
      carrierBytes: request.carrierBytes,
      payload: request.hiddenPayload,
      locator: request.coverLocator,
      sourceExtension: request.sourceExtension,
      carrierProtectionMode: request.carrierProtectionMode,
      allowCarrierOverwrite: request.allowCarrierOverwrite,
      embeddingPreference: request.embeddingPreference,
      capacityModeConfirmed: request.capacityModeConfirmed,
    );
  } finally {
    wipeSensitiveBytes(request.carrierBytes);
  }
}

ToolboxSteganographyPreparedReveal runStegoExtractPrepared(
  SteganographyExtractPreparedRequest request,
) {
  try {
    return ToolboxSteganographyService().extractPreparedRevealWithLocator(
      mediaKind: request.mediaKind,
      carrierBytes: request.carrierBytes,
      plan: request.plan,
      locator: request.locator,
    );
  } finally {
    wipeSensitiveBytes(request.carrierBytes);
  }
}

ToolboxSteganographyTextRevealBytes runStegoDecryptPreparedText(
  SteganographyDecryptPreparedRequest request,
) {
  try {
    return ToolboxSteganographyService().decryptPreparedTextBytes(
      prepared: request.prepared,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      confirmedKdfCost: request.confirmedKdfCost,
      verificationPublicKeyText: request.verificationPublicKeyText,
      recipientPrivateKey: request.recipientPrivateKey,
    );
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyDecryptedPayload runStegoDecryptPreparedPayload(
  SteganographyDecryptPreparedRequest request,
) {
  try {
    return ToolboxSteganographyService().decryptPreparedPayloadBytes(
      prepared: request.prepared,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      confirmedKdfCost: request.confirmedKdfCost,
      verificationPublicKeyText: request.verificationPublicKeyText,
      recipientPrivateKey: request.recipientPrivateKey,
    );
  } finally {
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

ToolboxSteganographyCapacityCheck runStegoTextCapacityCheck(
  SteganographyTextCapacityRequest request,
) {
  try {
    return ToolboxSteganographyService().checkTextWriteCapacityFromUtf8Lengths(
      mediaKind: request.mediaKind,
      carrierBytes: request.carrierBytes,
      textUtf8Bytes: request.textUtf8Bytes,
      dualLayerEnabled: request.dualLayerEnabled,
      coverTextUtf8Bytes: request.coverTextUtf8Bytes,
      encryption: request.encryption,
      strength: request.strength,
      cascade: request.cascade,
      keyBits: request.keyBits,
      macAlgorithm: request.macAlgorithm,
      signatureMode: request.signatureMode,
      embeddingPreference: request.embeddingPreference,
    );
  } finally {
    wipeSensitiveBytes(request.carrierBytes);
  }
}

ToolboxSteganographyCapacityCheck runStegoFileCapacityCheck(
  SteganographyFileCapacityRequest request,
) {
  try {
    return ToolboxSteganographyService().checkFileWriteCapacityFromLengths(
      mediaKind: request.mediaKind,
      carrierBytes: request.carrierBytes,
      fileBytesLength: request.fileBytesLength,
      dualLayerEnabled: request.dualLayerEnabled,
      coverFileBytesLength: request.coverFileBytesLength,
      fileName: request.fileName,
      coverFileName: request.coverFileName,
      encryption: request.encryption,
      strength: request.strength,
      mediaType: request.mediaType,
      coverMediaType: request.coverMediaType,
      cascade: request.cascade,
      keyBits: request.keyBits,
      macAlgorithm: request.macAlgorithm,
      signatureMode: request.signatureMode,
      embeddingPreference: request.embeddingPreference,
    );
  } finally {
    wipeSensitiveBytes(request.carrierBytes);
  }
}

bool runStegoValidateImageCarrierForPreview(Uint8List carrierBytes) {
  try {
    ToolboxSteganographyService().validateImageCarrierForPreview(carrierBytes);
    return true;
  } finally {
    wipeSensitiveBytes(carrierBytes);
  }
}

/// Normalizes an image picker result without ever returning a worker-owned
/// buffer. The extra copy is required on web, where [compute] may execute in
/// the current isolate and the worker's finally block still has to wipe its
/// input.
SteganographyImageCarrierNormalizationResult
runStegoNormalizeImageCarrierForPicker(
  SteganographyNormalizeImageCarrierRequest request,
) {
  final carrierBytes = request.carrierBytes;
  SteganographyImageCarrierNormalizationResult? result;
  try {
    result = ToolboxSteganographyService().normalizeImageCarrierForPickerResult(
      carrierBytes,
      preserveExistingPayload: request.preserveExistingPayload,
    );
    return SteganographyImageCarrierNormalizationResult(
      bytes: Uint8List.fromList(result.bytes),
      changed: result.changed,
      action: result.action,
      outputExtension: result.outputExtension,
    );
  } finally {
    if (result != null && !identical(result.bytes, carrierBytes)) {
      wipeSensitiveBytes(result.bytes);
    }
    wipeSensitiveBytes(carrierBytes);
  }
}

ToolboxSteganographyCarrierFingerprint runStegoCarrierFingerprint(
  Uint8List bytes,
) {
  try {
    return ToolboxSteganographyService.carrierFingerprint(bytes);
  } finally {
    wipeSensitiveBytes(bytes);
  }
}
