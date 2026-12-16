import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../root_key_derivation.dart';
import '../recipient_envelope_codec.dart';
import '../symmetric_crypto_stage_engine.dart';
import 'crypto_service_base.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_inspection.dart';

@internal
mixin CryptoServiceEncrypt on CryptoServiceInspection {
  ToolboxCryptoEncryptResult encryptBytes({
    required Uint8List plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    Uint8List? additionalAuthenticatedData,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    if (recipientPublicKeyText != null) {
      return cryptoEncryptBytesForRecipient(
        plainBytes: plainBytes,
        algorithm: algorithm,
        strength: strength,
        credential: credential,
        keyFileBytes: keyFileBytes,
        fileName: fileName,
        mediaType: mediaType,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        additionalAuthenticatedData: additionalAuthenticatedData,
        recipientPublicKeyText: recipientPublicKeyText,
        signingPrivateKey: signingPrivateKey,
      );
    }
    cryptoValidateEncryptRequest(
      plainBytes: plainBytes,
      algorithm: algorithm,
      credential: credential,
      keyFileBytes: keyFileBytes,
      keyBits: keyBits,
      additionalAuthenticatedData: additionalAuthenticatedData,
    );
    final state = CryptoEncryptState(
      salt: cryptoRandomBytes(cryptoOpaqueSaltBytes),
      kdfSettings: KdfSettings.fromStrength(strength),
      stages: stagesFor(algorithm, cascade: cascade, keyBits: keyBits),
      macAlgorithm: cryptoEffectiveMacAlgorithm(algorithm, macAlgorithm),
      signatureMode: cryptoEffectiveSignatureMode(algorithm, signatureMode),
      signingPrivateKey: signingPrivateKey,
      additionalAuthenticatedData: additionalAuthenticatedData == null
          ? null
          : Uint8List.fromList(additionalAuthenticatedData),
    );
    try {
      cryptoEncryptPayload(
        state: state,
        plainBytes: plainBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        strength: strength,
      );
      final envelopeBytes = cryptoBuildEncryptedEnvelope(
        state: state,
        algorithm: algorithm,
        strength: strength,
        keyBits: keyBits,
        fileName: fileName,
        mediaType: mediaType,
      );
      final cipherBytes = state.cipherBytes!;
      state.cipherBytes = null;
      return ToolboxCryptoEncryptResult(
        envelopeBytes: envelopeBytes,
        cipherBytes: cipherBytes,
        algorithm: algorithm,
        strength: strength,
        cipherPreview: previewBase64(cipherBytes),
        plainBytes: plainBytes.length,
        keyFileSha256: cryptoKeyFileHash(keyFileBytes),
        keyProtection: state.keyProtection!,
        workspaceProtection: state.workspaceProtection!,
        fileName: fileName,
        mediaType: mediaType,
      );
    } finally {
      cryptoDisposeEncryptState(state);
    }
  }

  ToolboxCryptoEncryptResult cryptoEncryptBytesForRecipient({
    required Uint8List plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required String? fileName,
    required String? mediaType,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxCryptoKeyBits keyBits,
    required ToolboxCryptoMacAlgorithm macAlgorithm,
    required ToolboxCryptoSignatureMode signatureMode,
    required Uint8List? additionalAuthenticatedData,
    required String recipientPublicKeyText,
    required CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    if (credential != null ||
        (keyFileBytes != null && keyFileBytes.isNotEmpty)) {
      throw const ToolboxCryptoException(
        'Recipient-key encryption cannot be combined with a passphrase or key file.',
      );
    }
    final recipientCodec = RecipientEnvelopeCodec(cryptoAsymmetricEngine);
    final context = recipientCodec.prepare(recipientPublicKeyText);
    Uint8List? boundAad;
    ToolboxCryptoEncryptResult? inner;
    try {
      if (context.capsule.algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2 &&
          algorithm != ToolboxCryptoAlgorithm.sm4Gcm) {
        throw const ToolboxCryptoException(
          'SM2 recipient encryption requires the SM4-GCM content cipher.',
        );
      }
      boundAad = recipientCodec.bindAdditionalAuthenticatedData(
        context.headerBytes,
        additionalAuthenticatedData,
      );
      cryptoValidateAdditionalAuthenticatedData(boundAad);
      inner = encryptBytes(
        plainBytes: plainBytes,
        algorithm: algorithm,
        strength: strength,
        credential: null,
        keyFileBytes: context.secret,
        fileName: fileName,
        mediaType: mediaType,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        additionalAuthenticatedData: boundAad,
        signingPrivateKey: signingPrivateKey,
      );
      final outer = recipientCodec.encode(
        headerBytes: context.headerBytes,
        innerEnvelope: inner.envelopeBytes,
      );
      if (outer.length > cryptoMaxEnvelopeBytes) {
        wipeSensitiveListBestEffort(outer);
        throw const ToolboxCryptoException('Crypto envelope is too large.');
      }
      return ToolboxCryptoEncryptResult(
        envelopeBytes: outer,
        cipherBytes: inner.cipherBytes,
        algorithm: inner.algorithm,
        strength: inner.strength,
        cipherPreview: inner.cipherPreview,
        plainBytes: inner.plainBytes,
        keyFileSha256: null,
        keyProtection: inner.keyProtection,
        workspaceProtection: inner.workspaceProtection,
        fileName: inner.fileName,
        mediaType: inner.mediaType,
      );
    } finally {
      wipeSensitiveListBestEffort(boundAad);
      wipeSensitiveListBestEffort(inner?.envelopeBytes);
      context.wipe();
    }
  }

  void cryptoValidateEncryptRequest({
    required Uint8List plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxCryptoKeyBits keyBits,
    required Uint8List? additionalAuthenticatedData,
  }) {
    if (plainBytes.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    if (plainBytes.length > cryptoMaxPlainBytes) {
      throw const ToolboxCryptoException('Input file is too large.');
    }
    if (!algorithm.isAuthenticatedEncryption) {
      throw const ToolboxCryptoException(
        'Selected algorithm is not authenticated encryption.',
      );
    }
    cryptoValidateAdditionalAuthenticatedData(additionalAuthenticatedData);
    validateSymmetricKeyBits(keyBits);
    cryptoValidateAlgorithmAndSecret(
      algorithm: algorithm,
      credential: credential,
      keyFileBytes: keyFileBytes,
    );
  }

  void cryptoEncryptPayload({
    required CryptoEncryptState state,
    required Uint8List plainBytes,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required ToolboxCryptoStrength strength,
  }) {
    state.activeBytes = cryptoPadPlainPayload(plainBytes);
    state.paddedPlainLength = state.activeBytes!.length;
    final derived = cryptoKdf.derive(
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: state.salt,
      macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
      kdfSettings: state.kdfSettings,
    );
    state.rootKey = derived.key;
    state.keyProtection = derived.key.protection;
    state.workspaceProtection = derived.workspaceProtection;
    final expectedLength = stageKeyBytes(state.stages, cryptoMaxEnvelopeBytes);
    state.keyMaterial = cryptoKdf.expand(
      state.rootKey!,
      'stage-key-${state.macAlgorithm.id}',
      expectedLength,
    );
    if (state.keyMaterial!.length != expectedLength) {
      throw const ToolboxCryptoException('Crypto key material is invalid.');
    }
    var keyOffset = 0;
    for (var index = 0; index < state.stages.length; index += 1) {
      final stage = state.stages[index];
      final nonce = cryptoRandomBytes(stage.nonceBytes);
      final keyLength = stage.keyBytes;
      if (keyLength <= 0 || keyOffset > state.keyMaterial!.length - keyLength) {
        throw const ToolboxCryptoException('Crypto key material is invalid.');
      }
      final stageAad = cryptoCurrentStageAssociatedData(
        stageIndex: index,
        stageId: stage.id,
        additionalAuthenticatedData: state.additionalAuthenticatedData,
      );
      final previous = state.activeBytes!;
      Uint8List? transformed;
      try {
        transformed = stage.transform(
          encrypt: true,
          input: previous,
          key: state.keyMaterial!,
          keyOffset: keyOffset,
          nonce: nonce,
          strength: strength,
          associatedData: stageAad,
        );
        state.activeBytes = transformed;
        state.stageMaps.add(<String, Object?>{
          'id': stage.id,
          'nonce': base64Encode(nonce),
          'keyBits': keyLength * 8,
        });
      } finally {
        wipeSensitiveListBestEffort(stageAad);
        wipeSensitiveListBestEffort(nonce);
        if (!identical(previous, transformed)) {
          cryptoWipeSensitive('encrypt.stageInput', previous);
        }
      }
      keyOffset += keyLength;
    }
    if (keyOffset != state.keyMaterial!.length) {
      throw const ToolboxCryptoException('Crypto key material is invalid.');
    }
    cryptoDisposeKeyHandle(state.keyMaterial);
    state.keyMaterial = null;
    state.cipherBytes = state.activeBytes;
    state.activeBytes = null;
  }

  Uint8List cryptoBuildEncryptedEnvelope({
    required CryptoEncryptState state,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required ToolboxCryptoKeyBits keyBits,
    required String? fileName,
    required String? mediaType,
  }) {
    state.associatedData = cryptoAssociatedData(
      version: cryptoFormatVersion,
      algorithm: algorithm,
      strength: strength,
      keyBits: keyBits,
      macAlgorithm: state.macAlgorithm,
      signatureMode: state.signatureMode,
      salt: state.salt,
      stages: state.stageMaps,
      fileName: fileName,
      mediaType: mediaType,
      kdfSettings: state.kdfSettings,
      paddingMode: cryptoPayloadPaddingMode,
      additionalAuthenticatedData: state.additionalAuthenticatedData,
    );
    final macKey = cryptoKdf.expand(
      state.rootKey!,
      'mac-${state.macAlgorithm.id}',
      32,
    );
    late final String mac;
    try {
      mac = cryptoHmacHexSegments(
        algorithm: state.macAlgorithm,
        key: macKey,
        segments: <Uint8List>[state.associatedData!, state.cipherBytes!],
        separators: true,
      );
    } finally {
      cryptoDisposeKeyHandle(macKey);
    }
    final signature = cryptoCreateEnvelopeSignature(state, mac);
    final protectedMetadata = <String, Object?>{
      'algorithm': algorithm.id,
      'strength': strength.id,
      'keyBits': keyBits.bits,
      'macAlgorithm': state.macAlgorithm.id,
      'signatureMode': state.signatureMode.id,
      'padding': <String, Object?>{
        'mode': cryptoPayloadPaddingMode,
        'cipherPlainBytes': state.paddedPlainLength,
      },
      'stages': state.stageMaps,
      'encoding': 'bytes',
      'fileName': fileName,
      'mediaType': mediaType,
      'mac': mac,
      'signature': signature,
    };
    return cryptoEncodeOpaqueEnvelopeV1(
      kdfSettings: state.kdfSettings,
      salt: state.salt,
      headerRootKey: state.rootKey!,
      protectedMetadata: protectedMetadata,
      cipherBytes: state.cipherBytes!,
      additionalAuthenticatedData: state.additionalAuthenticatedData,
    );
  }

  String? cryptoCreateEnvelopeSignature(CryptoEncryptState state, String mac) {
    if (state.signatureMode == ToolboxCryptoSignatureMode.none) {
      if (state.signingPrivateKey != null) {
        throw const ToolboxCryptoException(
          'Signature mode is required when a signing key is provided.',
        );
      }
      return null;
    }
    final privateKey = state.signingPrivateKey;
    if (privateKey == null) {
      throw const ToolboxCryptoException('A managed signing key is required.');
    }
    state.signatureInput = cryptoEnvelopeSignatureInput(
      associatedData: state.associatedData!,
      cipherBytes: state.cipherBytes!,
      mac: mac,
    );
    final result = cryptoAsymmetricEngine.signBytesWithNativeKey(
      purpose: ManagedSignaturePurpose.envelope,
      bytes: state.signatureInput!,
      key: privateKey,
    );
    if (!cryptoSignatureModeMatchesAlgorithm(
      state.signatureMode,
      result.algorithm,
    )) {
      throw const ToolboxCryptoException(
        'Signing key does not match the selected signature algorithm.',
      );
    }
    return result.signatureText;
  }

  void cryptoDisposeEncryptState(CryptoEncryptState state) {
    cryptoWipeSensitive('encrypt.activeBytes', state.activeBytes);
    cryptoWipeSensitive('encrypt.failedCipherBytes', state.cipherBytes);
    cryptoDisposeKeyHandle(state.rootKey);
    cryptoDisposeKeyHandle(state.keyMaterial);
    cryptoWipeSensitive('encrypt.associatedData', state.associatedData);
    cryptoWipeSensitive('encrypt.signatureSeed', state.signatureSeed);
    cryptoWipeSensitive('encrypt.signatureInput', state.signatureInput);
    cryptoWipeSensitive(
      'encrypt.additionalAuthenticatedData',
      state.additionalAuthenticatedData,
    );
    wipeSensitiveListBestEffort(state.salt);
  }

  ToolboxCryptoEnvelopeSizeEstimate estimateEnvelopeSize({
    required int plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
  }) {
    if (plainBytes <= 0) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    if (plainBytes > cryptoMaxPlainBytes) {
      throw const ToolboxCryptoException('Input file is too large.');
    }
    if (!algorithm.isAuthenticatedEncryption) {
      throw const ToolboxCryptoException(
        'Selected algorithm is not authenticated encryption.',
      );
    }
    validateSymmetricKeyBits(keyBits);

    final stages = stagesFor(algorithm, cascade: cascade, keyBits: keyBits);
    final effectiveMacAlgorithm = cryptoEffectiveMacAlgorithm(
      algorithm,
      macAlgorithm,
    );
    final effectiveSignatureMode = cryptoEffectiveSignatureMode(
      algorithm,
      signatureMode,
    );
    final minimumCipherBytes = estimatedSymmetricCipherBytes(
      plainBytes: plainBytes,
      stages: stages,
      paddingLength: cryptoMinimumPayloadPaddingBytes,
    );
    final recommendedPaddingBytes = cryptoMaximumPayloadPaddingFor(plainBytes);
    final recommendedCipherBytes = estimatedSymmetricCipherBytes(
      plainBytes: plainBytes,
      stages: stages,
      paddingLength: recommendedPaddingBytes,
    );
    return ToolboxCryptoEnvelopeSizeEstimate(
      minimumBytes: cryptoEstimatedOpaqueEnvelopeBytes(
        algorithm: algorithm,
        strength: strength,
        keyBits: keyBits,
        macAlgorithm: effectiveMacAlgorithm,
        signatureMode: effectiveSignatureMode,
        stages: stages,
        cipherBytes: minimumCipherBytes,
        paddedPlainBytes: plainBytes + 13 + cryptoMinimumPayloadPaddingBytes,
        fileName: fileName,
        mediaType: mediaType,
      ),
      recommendedBytes: cryptoEstimatedOpaqueEnvelopeBytes(
        algorithm: algorithm,
        strength: strength,
        keyBits: keyBits,
        macAlgorithm: effectiveMacAlgorithm,
        signatureMode: effectiveSignatureMode,
        stages: stages,
        cipherBytes: recommendedCipherBytes,
        paddedPlainBytes: plainBytes + 13 + recommendedPaddingBytes,
        fileName: fileName,
        mediaType: mediaType,
      ),
      minimumCipherBytes: minimumCipherBytes,
      recommendedCipherBytes: recommendedCipherBytes,
    );
  }

  CryptoNativeArgon2idKeyResult deriveSteganographyLocatorKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoStrength strength,
    String purpose = 'cipher-vault/steganography/locator/root/v1',
    int length = 64,
  }) {
    cryptoValidateKeyFileBytes(keyFileBytes);
    if (salt.isEmpty || salt.length > cryptoMaxSaltBytes) {
      throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
    }
    return _deriveSteganographyLocatorKey(
      kdf: cryptoKdf,
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: salt,
      strength: strength,
      purpose: purpose,
      length: length,
    );
  }
}

CryptoNativeArgon2idKeyResult _deriveSteganographyLocatorKey({
  required RootKeyDerivation kdf,
  required CryptoNativeCredentialHandle? credential,
  required Uint8List? keyFileBytes,
  required Uint8List salt,
  required ToolboxCryptoStrength strength,
  required String purpose,
  required int length,
}) {
  final kdfSettings = KdfSettings.fromStrength(strength);
  CryptoNativeKeyHandle? rootKey;
  try {
    final derived = kdf.derive(
      credential: credential,
      keyFileBytes: keyFileBytes,
      salt: salt,
      macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
      kdfSettings: kdfSettings,
    );
    rootKey = derived.key;
    return CryptoNativeArgon2idKeyResult(
      key: kdf.expand(rootKey, purpose, length),
      workspaceProtection: derived.workspaceProtection,
    );
  } finally {
    rootKey?.dispose();
  }
}

final class CryptoEncryptState {
  CryptoEncryptState({
    required this.salt,
    required this.kdfSettings,
    required this.stages,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.signingPrivateKey,
    required this.additionalAuthenticatedData,
  });

  final Uint8List salt;
  final KdfSettings kdfSettings;
  final List<CryptoStage> stages;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
  final Uint8List? additionalAuthenticatedData;
  final List<Map<String, Object?>> stageMaps = <Map<String, Object?>>[];
  int paddedPlainLength = 0;
  Uint8List? activeBytes;
  Uint8List? cipherBytes;
  CryptoNativeKeyHandle? rootKey;
  CryptoNativeKeyHandle? keyMaterial;
  CryptoNativeMemoryProtection? keyProtection;
  CryptoNativeMemoryProtection? workspaceProtection;
  Uint8List? associatedData;
  Uint8List? signatureSeed;
  Uint8List? signatureInput;
}
