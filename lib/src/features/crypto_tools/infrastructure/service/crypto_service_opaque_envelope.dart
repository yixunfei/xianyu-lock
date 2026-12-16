import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../root_key_derivation.dart';
import '../symmetric_crypto_stage_engine.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_internal_models.dart';
import 'crypto_service_key_bundle.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceOpaqueEnvelope on CryptoServiceKeyBundle {
  bool cryptoIsOpaqueEnvelopeV1(Uint8List envelopeBytes) {
    if (envelopeBytes.length < cryptoOpaqueEnvelopeMagic.length + 1) {
      return false;
    }
    for (var index = 0; index < cryptoOpaqueEnvelopeMagic.length; index += 1) {
      if (envelopeBytes[index] != cryptoOpaqueEnvelopeMagic[index]) {
        return false;
      }
    }
    return true;
  }

  Uint8List cryptoEncodeOpaqueEnvelopeV1({
    required KdfSettings kdfSettings,
    required Uint8List salt,
    required CryptoNativeKeyHandle headerRootKey,
    required Map<String, Object?> protectedMetadata,
    required Uint8List cipherBytes,
    required Uint8List? additionalAuthenticatedData,
  }) {
    cryptoKdf.validate(kdfSettings);
    if (salt.isEmpty || salt.length > cryptoMaxSaltBytes || salt.length > 255) {
      throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
    }
    if (cipherBytes.isEmpty || cipherBytes.length > cryptoMaxCipherBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    Uint8List? metadataBytes;
    CryptoNativeKeyHandle? metadataKey;
    Uint8List? bootAssociatedData;
    Uint8List? metadataCipher;
    final headerNonce = cryptoRandomBytes(cryptoOpaqueMetadataNonceBytes);
    try {
      metadataBytes = Uint8List.fromList(
        utf8.encode(jsonEncode(protectedMetadata)),
      );
      if (metadataBytes.length > cryptoMaxProtectedMetadataBytes) {
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      metadataKey = cryptoKdf.expand(headerRootKey, 'opaque-metadata-v1', 32);
      bootAssociatedData = cryptoOpaqueBootAssociatedData(
        kdfSettings: kdfSettings,
        salt: salt,
        additionalAuthenticatedData: additionalAuthenticatedData,
      );
      metadataCipher = symmetricAes256GcmTransform(
        encrypt: true,
        input: metadataBytes,
        key: metadataKey,
        nonce: headerNonce,
        associatedData: bootAssociatedData,
      );
      if (metadataCipher.length > cryptoMaxProtectedMetadataCipherBytes) {
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      final outputLength =
          cryptoOpaqueEnvelopeMagic.length +
          1 +
          12 +
          1 +
          salt.length +
          1 +
          headerNonce.length +
          4 +
          metadataCipher.length +
          cipherBytes.length;
      if (outputLength > cryptoMaxEnvelopeBytes) {
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      final output = Uint8List(outputLength);
      var offset = 0;
      void add(List<int> bytes) {
        output.setRange(offset, offset + bytes.length, bytes);
        offset += bytes.length;
      }

      add(cryptoOpaqueEnvelopeMagic);
      output[offset++] = cryptoFormatVersion;
      add(cryptoUint32Bytes(kdfSettings.memoryKib));
      add(cryptoUint32Bytes(kdfSettings.iterations));
      add(cryptoUint32Bytes(kdfSettings.parallelism));
      output[offset++] = salt.length;
      add(salt);
      output[offset++] = headerNonce.length;
      add(headerNonce);
      add(cryptoUint32Bytes(metadataCipher.length));
      add(metadataCipher);
      add(cipherBytes);
      return output;
    } finally {
      cryptoWipeSensitive('envelope.metadataPlain', metadataBytes);
      cryptoDisposeKeyHandle(metadataKey);
      cryptoWipeSensitive('envelope.bootAssociatedData', bootAssociatedData);
      cryptoWipeSensitive('envelope.metadataCipherCopy', metadataCipher);
      wipeSensitiveListBestEffort(headerNonce);
    }
  }

  ToolboxCryptoDecryptResult cryptoDecryptOpaqueEnvelopeV1({
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    required Uint8List? additionalAuthenticatedData,
    String? verificationPublicKeyText,
  }) {
    final envelope = cryptoReadOpaqueEnvelopeV1(envelopeBytes);
    final ownedAdditionalAuthenticatedData = additionalAuthenticatedData == null
        ? null
        : Uint8List.fromList(additionalAuthenticatedData);
    CryptoNativeKeyHandle? rootKey;
    CryptoNativeMemoryProtection? keyProtection;
    CryptoNativeMemoryProtection? workspaceProtection;
    Uint8List? associatedData;
    try {
      final derived = cryptoKdf.derive(
        credential: credential,
        keyFileBytes: keyFileBytes,
        salt: envelope.salt,
        macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
        kdfSettings: envelope.kdfSettings,
      );
      rootKey = derived.key;
      keyProtection = derived.key.protection;
      workspaceProtection = derived.workspaceProtection;
      final metadata = cryptoDecryptOpaqueMetadata(
        envelope: envelope,
        rootKey: rootKey,
        credential: credential,
        keyFileBytes: keyFileBytes,
        additionalAuthenticatedData: ownedAdditionalAuthenticatedData,
      );
      associatedData = metadata.associatedData;
      cryptoAuthenticateOpaqueCipher(
        metadata: metadata,
        envelope: envelope,
        rootKey: rootKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
      final output = cryptoDecryptOpaqueStages(
        metadata: metadata,
        envelope: envelope,
        rootKey: rootKey,
        additionalAuthenticatedData: ownedAdditionalAuthenticatedData,
      );
      return ToolboxCryptoDecryptResult(
        plainBytes: output,
        algorithm: metadata.algorithm,
        strength: metadata.strength,
        cipherPreview: previewBase64(envelope.cipherBytes),
        keyFileSha256: cryptoKeyFileHash(keyFileBytes),
        keyProtection: keyProtection,
        workspaceProtection: workspaceProtection,
        fileName: metadata.fileName,
        mediaType: metadata.mediaType,
      );
    } finally {
      cryptoDisposeKeyHandle(rootKey);
      cryptoWipeSensitive('decrypt.associatedData', associatedData);
      cryptoWipeSensitive(
        'decrypt.additionalAuthenticatedData',
        ownedAdditionalAuthenticatedData,
      );
    }
  }

  CryptoOpaqueMetadata cryptoDecryptOpaqueMetadata({
    required ToolboxOpaqueEnvelopeV1 envelope,
    required CryptoNativeKeyHandle rootKey,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List? additionalAuthenticatedData,
  }) {
    CryptoNativeKeyHandle? metadataKey;
    Uint8List? bootAssociatedData;
    Uint8List? metadataPlain;
    try {
      metadataKey = cryptoKdf.expand(rootKey, 'opaque-metadata-v1', 32);
      bootAssociatedData = cryptoOpaqueBootAssociatedData(
        kdfSettings: envelope.kdfSettings,
        salt: envelope.salt,
        additionalAuthenticatedData: additionalAuthenticatedData,
      );
      metadataPlain = symmetricAes256GcmTransform(
        encrypt: false,
        input: envelope.metadataCipher,
        key: metadataKey,
        nonce: envelope.metadataNonce,
        associatedData: bootAssociatedData,
      );
      final protected = cryptoDecodeProtectedMetadataV1(metadataPlain);
      final algorithm = cryptoAlgorithmFromId(
        cryptoReadString(protected, 'algorithm'),
      );
      final strength = cryptoStrengthFromId(
        cryptoReadString(protected, 'strength'),
      );
      final keyBits = cryptoKeyBitsFromValue(protected['keyBits']);
      final macAlgorithm = cryptoMacAlgorithmFromId(
        cryptoReadString(protected, 'macAlgorithm'),
      );
      final signatureMode = cryptoSignatureModeFromId(
        cryptoReadString(protected, 'signatureMode'),
      );
      cryptoValidateAlgorithmAndSecret(
        algorithm: algorithm,
        credential: credential,
        keyFileBytes: keyFileBytes,
      );
      final fileName = protected['fileName'] as String?;
      final mediaType = protected['mediaType'] as String?;
      final stageMaps = cryptoReadStages(protected);
      final stages = cryptoValidateCurrentStageProfile(
        algorithm: algorithm,
        keyBits: keyBits,
        stageMaps: stageMaps,
      );
      final associatedData = cryptoAssociatedData(
        version: cryptoFormatVersion,
        algorithm: algorithm,
        strength: strength,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        salt: envelope.salt,
        stages: stageMaps,
        fileName: fileName,
        mediaType: mediaType,
        kdfSettings: envelope.kdfSettings,
        paddingMode: cryptoReadPaddingMode(protected),
        additionalAuthenticatedData: additionalAuthenticatedData,
      );
      return CryptoOpaqueMetadata(
        protected: protected,
        algorithm: algorithm,
        strength: strength,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        fileName: fileName,
        mediaType: mediaType,
        stageMaps: stageMaps,
        stages: stages,
        associatedData: associatedData,
      );
    } finally {
      cryptoDisposeKeyHandle(metadataKey);
      cryptoWipeSensitive('decrypt.bootAssociatedData', bootAssociatedData);
      cryptoWipeSensitive('decrypt.metadataPlain', metadataPlain);
    }
  }

  void cryptoAuthenticateOpaqueCipher({
    required CryptoOpaqueMetadata metadata,
    required ToolboxOpaqueEnvelopeV1 envelope,
    required CryptoNativeKeyHandle rootKey,
    required String? verificationPublicKeyText,
  }) {
    Uint8List? macBytes;
    Uint8List? expectedMac;
    Uint8List? signatureInput;
    final mac = cryptoReadString(metadata.protected, 'mac');
    try {
      macBytes = cryptoHexToBytes(
        mac,
        byteLength: cryptoMacBytesLength(metadata.macAlgorithm),
      );
      final macKey = cryptoKdf.expand(
        rootKey,
        'mac-${metadata.macAlgorithm.id}',
        32,
      );
      try {
        expectedMac = cryptoHmacBytesSegments(
          algorithm: metadata.macAlgorithm,
          key: macKey,
          segments: <Uint8List>[metadata.associatedData, envelope.cipherBytes],
          separators: true,
        );
      } finally {
        cryptoDisposeKeyHandle(macKey);
      }
      if (macBytes == null ||
          !cryptoConstantTimeBytesEquals(macBytes, expectedMac)) {
        throw const ToolboxCryptoAuthenticationException();
      }
      if (metadata.signatureMode != ToolboxCryptoSignatureMode.none) {
        final signatureText = metadata.protected['signature'];
        if (signatureText is! String || signatureText.isEmpty) {
          throw const ToolboxCryptoException('Envelope signature is invalid.');
        }
        if (verificationPublicKeyText == null ||
            verificationPublicKeyText.trim().isEmpty) {
          throw const ToolboxCryptoException(
            'A trusted verification public key is required.',
          );
        }
        signatureInput = cryptoEnvelopeSignatureInput(
          associatedData: metadata.associatedData,
          cipherBytes: envelope.cipherBytes,
          mac: mac,
        );
        final result = cryptoAsymmetricEngine.verifyBytes(
          purpose: ManagedSignaturePurpose.envelope,
          bytes: signatureInput,
          publicKeyText: verificationPublicKeyText,
          signatureText: signatureText,
        );
        if (!result.isValid ||
            !cryptoSignatureModeMatchesAlgorithm(
              metadata.signatureMode,
              result.algorithm,
            )) {
          throw const ToolboxCryptoException(
            'Envelope signature verification failed.',
          );
        }
      } else if (metadata.protected['signature'] != null) {
        throw const ToolboxCryptoException('Envelope signature is invalid.');
      }
    } finally {
      cryptoWipeSensitive('decrypt.macBytes', macBytes);
      cryptoWipeSensitive('decrypt.expectedMac', expectedMac);
      cryptoWipeSensitive('decrypt.signatureInput', signatureInput);
    }
  }

  Uint8List cryptoDecryptOpaqueStages({
    required CryptoOpaqueMetadata metadata,
    required ToolboxOpaqueEnvelopeV1 envelope,
    required CryptoNativeKeyHandle rootKey,
    required Uint8List? additionalAuthenticatedData,
  }) {
    CryptoNativeKeyHandle? keyMaterial;
    Uint8List? activeBytes;
    try {
      final keyMaterialLength = stageKeyBytes(
        metadata.stages,
        cryptoMaxEnvelopeBytes,
      );
      keyMaterial = cryptoKdf.expand(
        rootKey,
        'stage-key-${metadata.macAlgorithm.id}',
        keyMaterialLength,
      );
      if (keyMaterial.length != keyMaterialLength) {
        throw const ToolboxCryptoException('Crypto key material is invalid.');
      }
      var keyOffset = keyMaterial.length;
      activeBytes = Uint8List.fromList(envelope.cipherBytes);
      for (var index = metadata.stages.length - 1; index >= 0; index -= 1) {
        final stage = metadata.stages[index];
        final keyLength = stage.keyBytes;
        if (keyLength <= 0 || keyOffset < keyLength) {
          throw const ToolboxCryptoException('Crypto key material is invalid.');
        }
        keyOffset -= keyLength;
        final nonce = cryptoReadCurrentBase64Exact(
          metadata.stageMaps[index],
          'nonce',
          stage.nonceBytes,
        );
        final stageAad = cryptoCurrentStageAssociatedData(
          stageIndex: index,
          stageId: stage.id,
          additionalAuthenticatedData: additionalAuthenticatedData,
        );
        final previous = activeBytes!;
        Uint8List? transformed;
        try {
          transformed = stage.transform(
            encrypt: false,
            input: previous,
            key: keyMaterial,
            keyOffset: keyOffset,
            nonce: nonce,
            strength: metadata.strength,
            associatedData: stageAad,
          );
          activeBytes = transformed;
        } finally {
          wipeSensitiveListBestEffort(nonce);
          wipeSensitiveListBestEffort(stageAad);
          if (!identical(previous, transformed)) {
            cryptoWipeSensitive('decrypt.stageInput', previous);
          }
        }
      }
      if (keyOffset != 0) {
        throw const ToolboxCryptoException('Crypto key material is invalid.');
      }
      cryptoDisposeKeyHandle(keyMaterial);
      keyMaterial = null;
      return cryptoUnpadPlainPayload(activeBytes!);
    } finally {
      cryptoDisposeKeyHandle(keyMaterial);
      cryptoWipeSensitive('decrypt.activeBytes', activeBytes);
    }
  }

  ToolboxOpaqueEnvelopeV1 cryptoReadOpaqueEnvelopeV1(Uint8List envelopeBytes) {
    if (envelopeBytes.length > cryptoMaxEnvelopeBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    var offset = cryptoOpaqueEnvelopeMagic.length;
    final version = cryptoReadEnvelopeByte(envelopeBytes, offset);
    offset += 1;
    if (version != cryptoFormatVersion) {
      throw const ToolboxCryptoException('Unsupported crypto version.');
    }
    final kdfSettings = KdfSettings(
      memoryKib: cryptoReadEnvelopeUint32(envelopeBytes, offset),
      iterations: cryptoReadEnvelopeUint32(envelopeBytes, offset + 4),
      parallelism: cryptoReadEnvelopeUint32(envelopeBytes, offset + 8),
    );
    offset += 12;
    cryptoKdf.validate(kdfSettings);
    final saltLength = cryptoReadEnvelopeByte(envelopeBytes, offset);
    offset += 1;
    if (saltLength != cryptoOpaqueSaltBytes) {
      throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
    }
    final salt = cryptoReadEnvelopeBytes(envelopeBytes, offset, saltLength);
    offset += saltLength;
    final nonceLength = cryptoReadEnvelopeByte(envelopeBytes, offset);
    offset += 1;
    if (nonceLength != cryptoOpaqueMetadataNonceBytes) {
      throw const ToolboxCryptoException('Crypto envelope is invalid.');
    }
    final metadataNonce = cryptoReadEnvelopeBytes(
      envelopeBytes,
      offset,
      nonceLength,
    );
    offset += nonceLength;
    final metadataLength = cryptoReadEnvelopeUint32(envelopeBytes, offset);
    offset += 4;
    if (metadataLength < cryptoGcmTagBytes ||
        metadataLength > cryptoMaxProtectedMetadataCipherBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    final metadataCipher = cryptoReadEnvelopeBytes(
      envelopeBytes,
      offset,
      metadataLength,
    );
    offset += metadataLength;
    final cipherBytes = Uint8List.sublistView(envelopeBytes, offset);
    if (cipherBytes.isEmpty || cipherBytes.length > cryptoMaxCipherBytes) {
      throw const ToolboxCryptoException('Crypto envelope is too large.');
    }
    return ToolboxOpaqueEnvelopeV1(
      kdfSettings: kdfSettings,
      salt: salt,
      metadataNonce: metadataNonce,
      metadataCipher: metadataCipher,
      cipherBytes: cipherBytes,
    );
  }
}

final class CryptoOpaqueMetadata {
  const CryptoOpaqueMetadata({
    required this.protected,
    required this.algorithm,
    required this.strength,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.fileName,
    required this.mediaType,
    required this.stageMaps,
    required this.stages,
    required this.associatedData,
  });

  final Map<String, Object?> protected;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final String? fileName;
  final String? mediaType;
  final List<Map<String, Object?>> stageMaps;
  final List<CryptoStage> stages;
  final Uint8List associatedData;
}
