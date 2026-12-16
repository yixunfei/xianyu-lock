import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'content_media_codec_base.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_types.dart';
import 'content_media_codec_utilities.dart';

@internal
mixin ContentMediaEnvelopeCodec on ContentMediaCodecBase {
  static final Uint8List _payloadMagic = Uint8List.fromList(
    ascii.encode('CVTMED1!'),
  );

  ContentMediaEncryptedEnvelope contentMediaEncryptEnvelope({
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
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
  }) {
    final encrypted = contentMediaCryptoService.encryptBytes(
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
      recipientPublicKeyText: recipientPublicKeyText,
      signingPrivateKey: signingPrivateKey,
    );
    return ContentMediaEncryptedEnvelope(
      envelopeBytes: encrypted.envelopeBytes,
      plainBytes: encrypted.plainBytes,
      cipherPreview: encrypted.cipherPreview,
    );
  }

  ToolboxContentMediaDecodeResult contentMediaDecryptEnvelope({
    required ToolboxContentMediaFormat format,
    required int mediaBytes,
    required Uint8List envelopeBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    bool validateKdfWorkingSet = true,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    final kdfResource = contentMediaCryptoService.inspectEnvelopeKdfResource(
      envelopeBytes,
    );
    if (validateKdfWorkingSet) {
      contentMediaValidateKdfWorkingSet(
        retainedInputBytes: mediaBytes * 2,
        envelopeBytes: envelopeBytes.length,
        keyFileResidentBytes: (keyFileBytes?.length ?? 0) * 3,
        kdfWorkingMemoryBytes: kdfResource.estimatedMemoryBytes,
      );
    }
    final decrypted = contentMediaCryptoService.decryptBytes(
      envelopeBytes: envelopeBytes,
      credential: credential,
      keyFileBytes: keyFileBytes,
      confirmedKdfCost: kdfResource,
      recipientPrivateKey: recipientPrivateKey,
      verificationPublicKeyText: verificationPublicKeyText,
    );
    return ToolboxContentMediaDecodeResult(
      format: format,
      plainBytes: decrypted.plainBytes,
      envelopeBytes: envelopeBytes,
      envelopeSha256: contentMediaHexDigest(
        crypto.sha256.convert(envelopeBytes),
      ),
      mediaBytes: mediaBytes,
      algorithm: decrypted.algorithm,
      strength: decrypted.strength,
      cipherPreview: decrypted.cipherPreview,
      fileName: decrypted.fileName,
      mediaType: decrypted.mediaType,
    );
  }

  Uint8List contentMediaPayloadHeader(Uint8List envelopeBytes) {
    if (envelopeBytes.isEmpty) {
      throw const ToolboxContentMediaException('Encrypted envelope is empty.');
    }
    if (envelopeBytes.length > contentMediaMaxMediaEnvelopeBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted envelope is too large for media encoding.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final output = Uint8List(contentMediaPayloadHeaderBytes);
    output.setRange(0, _payloadMagic.length, _payloadMagic);
    output[_payloadMagic.length] = contentMediaVersion;
    output[_payloadMagic.length + 1] = contentMediaPayloadHeaderBytes;
    contentMediaWriteUint16(output, _payloadMagic.length + 2, 0);
    contentMediaWriteUint32(output, 12, envelopeBytes.length);
    output.setRange(16, 48, crypto.sha256.convert(envelopeBytes).bytes);
    return output;
  }

  int contentMediaValidatedEnvelopeLength(
    Uint8List header, {
    required int availablePayloadBytes,
  }) {
    if (header.length < contentMediaPayloadHeaderBytes) {
      throw const ToolboxContentMediaException(
        'Media payload header is incomplete.',
      );
    }
    for (var index = 0; index < _payloadMagic.length; index += 1) {
      if (header[index] != _payloadMagic[index]) {
        throw const ToolboxContentMediaException(
          'No encrypted media payload found.',
        );
      }
    }
    if (header[_payloadMagic.length] != contentMediaVersion ||
        header[_payloadMagic.length + 1] != contentMediaPayloadHeaderBytes) {
      throw const ToolboxContentMediaException(
        'Unsupported encrypted media payload version.',
      );
    }
    final envelopeLength = contentMediaReadUint32(header, 12);
    if (envelopeLength <= 0 ||
        envelopeLength > contentMediaMaxMediaEnvelopeBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload length is invalid.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    if (contentMediaPayloadHeaderBytes + envelopeLength >
        availablePayloadBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload is incomplete.',
      );
    }
    return envelopeLength;
  }

  void contentMediaValidatePayloadDigest(Uint8List header, Uint8List envelope) {
    final expectedDigest = Uint8List.sublistView(header, 16, 48);
    final actualDigest = crypto.sha256.convert(envelope).bytes;
    if (contentMediaConstantTimeBytesEqual(expectedDigest, actualDigest)) {
      return;
    }
    ToolboxContentMediaSecureWiper.clearSmallBuffer(envelope);
    throw const ToolboxContentMediaException(
      'Encrypted media payload checksum failed.',
    );
  }
}
