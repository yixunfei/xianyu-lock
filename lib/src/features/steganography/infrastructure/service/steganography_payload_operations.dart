import '../../../../core/encoding/plaintext_utf8.dart';
import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';

import 'steganography_service_engine.dart';
import 'steganography_policy_operations.dart';
import 'steganography_prepared_locator_operations.dart';

extension SteganographyPayloadOperationsA on SteganographyServiceEngine {
  /// Encrypts one text layer. Exactly one payload scrypt is performed.
  ToolboxSteganographyPreparedPayload prepareTextPayload({
    required String text,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    if (text.isEmpty) {
      throw const ToolboxSteganographyException('Secret text is empty.');
    }
    validateTextPayloadResource(text);
    if (recipientPublicKeyText == null) {
      validateWriteCredentialPolicy(
        encryption: encryption,
        strength: strength,
        credential: credential,
        dualLayerEnabled: false,
        keyFileBytes: keyFileBytes,
      );
    }
    final sealed = sealEnvelope(
      buildEnvelope(
        payloadKind: ToolboxSteganographyPayloadKind.text,
        text: text,
        encryption: encryption,
        credential: credential,
        strength: strength,
        keyFileBytes: keyFileBytes,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        recipientPublicKeyText: recipientPublicKeyText,
        signingPrivateKey: signingPrivateKey,
      ),
    );
    return createPreparedPayload(
      payloadKind: ToolboxSteganographyPayloadKind.text,
      blockBytes: sealed.blockBytes,
    );
  }

  /// Encrypts one file layer. Exactly one payload scrypt is performed.
  ToolboxSteganographyPreparedPayload prepareFilePayload({
    required Uint8List fileBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    ToolboxCryptoStrength strength = ToolboxCryptoStrength.standard,
    Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    if (fileBytes.isEmpty) {
      throw const ToolboxSteganographyException('Secret file is empty.');
    }
    if (fileBytes.length > maxSecretFileBytes) {
      throw const ToolboxSteganographyException(
        'Secret file exceeds the resource limit.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (recipientPublicKeyText == null) {
      validateWriteCredentialPolicy(
        encryption: encryption,
        strength: strength,
        credential: credential,
        dualLayerEnabled: false,
        keyFileBytes: keyFileBytes,
      );
    }
    final sealed = sealEnvelope(
      buildEnvelope(
        payloadKind: ToolboxSteganographyPayloadKind.file,
        plainBytes: fileBytes,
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
        recipientPublicKeyText: recipientPublicKeyText,
        signingPrivateKey: signingPrivateKey,
      ),
    );
    return createPreparedPayload(
      payloadKind: ToolboxSteganographyPayloadKind.file,
      blockBytes: sealed.blockBytes,
    );
  }

  ToolboxSteganographyRevealResult decryptPreparedText({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    final decrypted = decryptPreparedTextBytes(
      prepared: prepared,
      credential: credential,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: confirmedKdfCost,
      verificationPublicKeyText: verificationPublicKeyText,
      recipientPrivateKey: recipientPrivateKey,
    );
    try {
      return ToolboxSteganographyRevealResult(
        text: decodePlaintextUtf8(decrypted.bytes),
        encryption: decrypted.encryption,
        strength: decrypted.strength,
        payloadBytes: decrypted.payloadBytes,
        carrierDetail: decrypted.carrierDetail,
      );
    } on FormatException {
      throw const ToolboxSteganographyException(
        'Payload text is not valid UTF-8.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    } finally {
      decrypted.wipe();
    }
  }

  ToolboxSteganographyTextRevealBytes decryptPreparedTextBytes({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    final decrypted = decryptPreparedPayloadBytes(
      prepared: prepared,
      credential: credential,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: confirmedKdfCost,
      verificationPublicKeyText: verificationPublicKeyText,
      recipientPrivateKey: recipientPrivateKey,
    );
    if (decrypted.payloadKind != ToolboxSteganographyPayloadKind.text) {
      decrypted.wipe();
      throw const ToolboxSteganographyException(
        'Hidden payload is not text.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return ToolboxSteganographyTextRevealBytes(
      bytes: decrypted.bytes,
      encryption: decrypted.encryption,
      strength: decrypted.strength,
      payloadBytes: decrypted.payloadBytes,
      carrierDetail: decrypted.carrierDetail,
    );
  }

  /// Performs the payload AEAD authentication before exposing its outer type.
  /// The caller owns [ToolboxSteganographyDecryptedPayload.bytes].
  ToolboxSteganographyDecryptedPayload decryptPreparedPayloadBytes({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    validatePreparedReveal(prepared);
    Uint8List? payloadAad;
    ToolboxCryptoDecryptResult? decrypted;
    var transferred = false;
    try {
      payloadAad = payloadEnvelopeCodec.buildOpaqueAad();
      decrypted = runCryptoDecrypt(
        envelopeBytes: prepared.cryptoEnvelopeBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        additionalAuthenticatedData: payloadAad,
        confirmedKdfCost: confirmedKdfCost,
        verificationPublicKeyText: verificationPublicKeyText,
        recipientPrivateKey: recipientPrivateKey,
      );
      final privatePayload = privatePayloadCodec.decode(decrypted.plainBytes);
      if (privatePayload.payloadKind == ToolboxSteganographyPayloadKind.text &&
          (decrypted.fileName != null || decrypted.mediaType != null)) {
        throw const ToolboxSteganographyException(
          'Authenticated payload metadata is invalid.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
      final plainBytes = privatePayload.bytes;
      wipeSensitive('decrypt.privatePayloadFrame', decrypted.plainBytes);
      final result = ToolboxSteganographyDecryptedPayload(
        payloadKind: privatePayload.payloadKind,
        bytes: plainBytes,
        fileName: decrypted.fileName,
        mediaType: decrypted.mediaType,
        encryption: decrypted.algorithm,
        strength: decrypted.strength,
        payloadBytes: prepared.payloadBytes,
        carrierDetail: prepared.carrierDetail,
      );
      transferred = true;
      return result;
    } finally {
      wipeSensitive('decrypt.payloadAad', payloadAad);
      if (!transferred && decrypted != null) {
        wipeSensitive('decrypt.rejectedPlainBytes', decrypted.plainBytes);
      }
    }
  }

  ToolboxSteganographyFileRevealResult decryptPreparedFile({
    required ToolboxSteganographyPreparedReveal prepared,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    final decrypted = decryptPreparedPayloadBytes(
      prepared: prepared,
      credential: credential,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: confirmedKdfCost,
      verificationPublicKeyText: verificationPublicKeyText,
      recipientPrivateKey: recipientPrivateKey,
    );
    if (decrypted.payloadKind != ToolboxSteganographyPayloadKind.file) {
      decrypted.wipe();
      throw const ToolboxSteganographyException(
        'This payload does not contain a hidden file.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return ToolboxSteganographyFileRevealResult(
      bytes: decrypted.bytes,
      fileName: decrypted.fileName,
      mediaType: decrypted.mediaType,
      encryption: decrypted.encryption,
      strength: decrypted.strength,
      payloadBytes: decrypted.payloadBytes,
      carrierDetail: decrypted.carrierDetail,
    );
  }

  /// Inspects the untrusted payload envelope without running its KDF. Callers
  /// must present the returned estimate back to a decrypt method only after an
  /// explicit user confirmation when it requests non-standard resources.
  ToolboxCryptoKdfResourceEstimate inspectPreparedRevealKdfResource(
    ToolboxSteganographyPreparedReveal prepared,
  ) {
    validatePreparedReveal(prepared);
    try {
      return cryptoService.inspectEnvelopeKdfResource(
        prepared.cryptoEnvelopeBytes,
      );
    } on ToolboxCryptoException catch (error) {
      throw ToolboxSteganographyException(
        error.message,
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  ToolboxSteganographyPreparedPayload createPreparedPayload({
    required ToolboxSteganographyPayloadKind payloadKind,
    required Uint8List blockBytes,
  }) {
    final binding = preparedPayloadBinding(
      payloadKind: payloadKind,
      blockBytes: blockBytes,
    );
    return ToolboxSteganographyPreparedPayload.internal(
      payloadKind: payloadKind,
      blockBytes: blockBytes,
      bindingSha256: binding,
    );
  }

  void validatePreparedPayload(ToolboxSteganographyPreparedPayload payload) {
    if (payload.blockBytes.isEmpty ||
        payload.blockBytes.length > maxTailCarrierBytes ||
        payload.bindingSha256.length !=
            sha256.convert(const <int>[]).bytes.length ||
        !constantTimeBytesEqual(
          payload.bindingSha256,
          preparedPayloadBinding(
            payloadKind: payload.payloadKind,
            blockBytes: payload.blockBytes,
          ),
        )) {
      throw const ToolboxSteganographyException(
        'Prepared payload is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final envelope = payloadEnvelopeCodec.decode(
      blockCodec.bodyBytesView(payload.blockBytes),
    );
    try {} finally {
      wipeSensitive(
        'preparedPayload.validatedCryptoEnvelope',
        envelope.cryptoEnvelopeBytes,
      );
    }
  }

  Uint8List preparedPayloadBinding({
    required ToolboxSteganographyPayloadKind payloadKind,
    required Uint8List blockBytes,
  }) {
    return stageBinding(
      SteganographyWireFormat.preparedPayloadBindingDomain,
      <List<int>>[
        <int>[payloadKind.formatCode],
        blockBytes,
      ],
    );
  }

  ToolboxSteganographyPreparedReveal prepareRevealFromBlock(
    Uint8List block, {
    required String carrierDetail,
  }) {
    final envelope = payloadEnvelopeCodec.decode(
      blockCodec.bodyBytesView(block),
    );
    final envelopeBytes = envelope.cryptoEnvelopeBytes;
    try {
      final binding = preparedRevealBinding(
        payloadVersion: envelope.payloadVersion,
        cryptoEnvelopeBytes: envelopeBytes,
        payloadBytes: block.length,
        carrierDetail: carrierDetail,
      );
      return ToolboxSteganographyPreparedReveal.internal(
        payloadVersion: envelope.payloadVersion,
        payloadKind: null,
        cryptoEnvelopeBytes: envelopeBytes,
        fileName: null,
        mediaType: null,
        payloadBytes: block.length,
        carrierDetail: carrierDetail,
        bindingSha256: binding,
      );
    } catch (_) {
      wipeSensitive('prepareReveal.rejectedCryptoEnvelope', envelopeBytes);
      rethrow;
    }
  }

  void validatePreparedReveal(ToolboxSteganographyPreparedReveal prepared) {
    if (prepared.payloadVersion != currentPayloadVersion ||
        prepared.cryptoEnvelopeBytes.isEmpty ||
        prepared.cryptoEnvelopeBytes.length > maxEmbeddedCryptoEnvelopeBytes ||
        prepared.payloadBytes <= 0 ||
        prepared.payloadBytes > maxTailCarrierBytes ||
        prepared.bindingSha256.length != 32 ||
        !constantTimeBytesEqual(
          prepared.bindingSha256,
          preparedRevealBinding(
            payloadVersion: prepared.payloadVersion,
            cryptoEnvelopeBytes: prepared.cryptoEnvelopeBytes,
            payloadBytes: prepared.payloadBytes,
            carrierDetail: prepared.carrierDetail,
          ),
        )) {
      throw const ToolboxSteganographyException(
        'Prepared reveal envelope is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
  }

  Uint8List preparedRevealBinding({
    required int payloadVersion,
    required Uint8List cryptoEnvelopeBytes,
    required int payloadBytes,
    required String carrierDetail,
  }) {
    if (payloadVersion != currentPayloadVersion) {
      throw const ToolboxSteganographyException(
        'Unsupported payload version.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final metadataBinding = payloadEnvelopeCodec.buildOpaqueAad();
    try {
      return stageBinding(
        SteganographyWireFormat.preparedRevealBindingDomain,
        <List<int>>[
          metadataBinding,
          cryptoEnvelopeBytes,
          encodeUint64BigEndian(payloadBytes),
          utf8.encode(carrierDetail),
        ],
      );
    } finally {
      wipeSensitiveListBestEffort(metadataBinding);
    }
  }
}

extension SteganographyPayloadOperationsB on SteganographyServiceEngine {
  SteganographyEnvelopeBuildResult buildEnvelope({
    required ToolboxSteganographyPayloadKind payloadKind,
    String? text,
    Uint8List? plainBytes,
    required ToolboxCryptoAlgorithm encryption,
    required CryptoNativeCredentialHandle? credential,
    required ToolboxCryptoStrength strength,
    required Uint8List? keyFileBytes,
    String? fileName,
    String? mediaType,
    List<ToolboxCryptoCascadeCipher>? cascade,
    ToolboxCryptoKeyBits keyBits = ToolboxCryptoKeyBits.bits256,
    ToolboxCryptoMacAlgorithm macAlgorithm = ToolboxCryptoMacAlgorithm.sha256,
    ToolboxCryptoSignatureMode signatureMode = ToolboxCryptoSignatureMode.none,
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    if (payloadKind == ToolboxSteganographyPayloadKind.text &&
        (fileName != null || mediaType != null)) {
      throw const ToolboxSteganographyException(
        'Text payload metadata is invalid.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final ownsPlainBytes = plainBytes == null;
    late final Uint8List bytes;
    if (plainBytes != null) {
      bytes = plainBytes;
    } else {
      final textValue = text ?? '';
      final byteLength = validateTextPayloadResource(textValue);
      bytes = Uint8List(byteLength);
      final written = writeValidatedUtf8(textValue, bytes);
      if (written != byteLength) {
        wipeSensitive('envelope.invalidPlainText', bytes);
        throw StateError('Validated UTF-8 length changed during encoding.');
      }
    }
    Uint8List? payloadAad;
    try {
      payloadAad = payloadEnvelopeCodec.buildOpaqueAad();
      final privatePayload = privatePayloadCodec.encode(
        payloadKind: payloadKind,
        payloadBytes: bytes,
      );
      final encrypted = cryptoService.encryptBytes(
        plainBytes: privatePayload,
        algorithm: encryption,
        strength: strength,
        credential: recipientPublicKeyText == null ? credential : null,
        keyFileBytes: recipientPublicKeyText == null ? keyFileBytes : null,
        fileName: fileName,
        mediaType: mediaType,
        cascade: cascade,
        keyBits: keyBits,
        macAlgorithm: macAlgorithm,
        signatureMode: signatureMode,
        additionalAuthenticatedData: payloadAad,
        recipientPublicKeyText: recipientPublicKeyText,
        signingPrivateKey: signingPrivateKey,
      );
      try {
        return SteganographyEnvelopeBuildResult(
          bodyBytes: payloadEnvelopeCodec.encode(
            cryptoEnvelopeBytes: encrypted.envelopeBytes,
          ),
        );
      } finally {
        wipeSensitive('envelope.privatePayload', privatePayload);
        wipeSensitive('envelope.cryptoEnvelope', encrypted.envelopeBytes);
        if (!identical(encrypted.cipherBytes, encrypted.envelopeBytes)) {
          wipeSensitive('envelope.ciphertext', encrypted.cipherBytes);
        }
      }
    } finally {
      wipeSensitive('envelope.payloadAad', payloadAad);
      if (ownsPlainBytes) {
        wipeSensitive('envelope.plainText', bytes);
      }
    }
  }

  SteganographySealedEnvelopeBlock sealEnvelope(
    SteganographyEnvelopeBuildResult envelope, {
    String wipeLabel = 'envelope.json',
  }) {
    try {
      return SteganographySealedEnvelopeBlock(
        blockBytes: blockCodec.encode(envelope.bodyBytes),
      );
    } finally {
      wipeSensitive(wipeLabel, envelope.bodyBytes);
    }
  }

  ToolboxCryptoDecryptResult runCryptoDecrypt({
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    Uint8List? additionalAuthenticatedData,
    ToolboxCryptoKdfResourceEstimate? confirmedKdfCost,
    String? verificationPublicKeyText,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
  }) {
    try {
      return cryptoService.decryptBytes(
        envelopeBytes: envelopeBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        additionalAuthenticatedData: additionalAuthenticatedData,
        confirmedKdfCost: confirmedKdfCost,
        verificationPublicKeyText: verificationPublicKeyText,
        recipientPrivateKey: recipientPrivateKey,
      );
    } on ToolboxCryptoAuthenticationException catch (error) {
      throw ToolboxSteganographyException(
        error.message,
        code: ToolboxSteganographyErrorCode.authentication,
      );
    } on ToolboxCryptoException catch (error) {
      throw ToolboxSteganographyException(
        error.message,
        code: error.message.contains('requires explicit confirmation')
            ? ToolboxSteganographyErrorCode.resourceLimit
            : null,
      );
    }
  }
}
