import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:image/image.dart' as img;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_types.dart';
import 'content_media_codec_utilities.dart';
import 'content_media_png_payload_codec.dart';

@internal
mixin ContentMediaPngEncoding on ContentMediaPngPayloadCodec {
  ToolboxContentMediaEncodeResult encryptToPngImage({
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
    String? recipientPublicKeyText,
    CryptoNativeAsymmetricKey? signingPrivateKey,
    String outputFileName = 'cipher_vault_content_media.png',
    int minimumImageWidth = contentMediaPngMinimumWidth,
    int minimumImageHeight = 1,
    ToolboxContentMediaImageFillMode fillMode =
        ToolboxContentMediaImageFillMode.softGradient,
  }) {
    contentMediaValidatePngEncodingPlan(
      plainBytes: plainBytes.length,
      algorithm: algorithm,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
      keyFileBytes: keyFileBytes?.length ?? 0,
      minimumImageWidth: minimumImageWidth,
      minimumImageHeight: minimumImageHeight,
    );
    final encrypted = contentMediaEncryptEnvelope(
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
    return contentMediaBuildPngResult(
      encrypted: encrypted,
      strength: strength,
      outputFileName: outputFileName,
      fillMode: fillMode,
      minimumImageWidth: minimumImageWidth,
      minimumImageHeight: minimumImageHeight,
    );
  }

  void contentMediaValidatePngEncodingPlan({
    required int plainBytes,
    required ToolboxCryptoAlgorithm algorithm,
    required ToolboxCryptoStrength strength,
    required String? fileName,
    required String? mediaType,
    required List<ToolboxCryptoCascadeCipher>? cascade,
    required ToolboxCryptoKeyBits keyBits,
    required ToolboxCryptoMacAlgorithm macAlgorithm,
    required ToolboxCryptoSignatureMode signatureMode,
    required int keyFileBytes,
    required int minimumImageWidth,
    required int minimumImageHeight,
  }) {
    final envelopeEstimate = contentMediaCryptoService.estimateEnvelopeSize(
      plainBytes: plainBytes,
      algorithm: algorithm,
      strength: strength,
      fileName: fileName,
      mediaType: mediaType,
      cascade: cascade,
      keyBits: keyBits,
      macAlgorithm: macAlgorithm,
      signatureMode: signatureMode,
    );
    if (envelopeEstimate.recommendedBytes > contentMediaMaxMediaEnvelopeBytes) {
      throw const ToolboxContentMediaException(
        'Encrypted payload is too large for image media.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final estimatedPayloadBytes =
        contentMediaPayloadHeaderBytes + envelopeEstimate.recommendedBytes;
    final dimensions = contentMediaImageDimensions(
      (estimatedPayloadBytes * 2 + 2) ~/ 3,
      minimumWidth: minimumImageWidth,
      minimumHeight: minimumImageHeight,
    );
    contentMediaValidateKdfWorkingSet(
      retainedInputBytes: plainBytes * 2,
      envelopeBytes: envelopeEstimate.recommendedBytes,
      keyFileResidentBytes: keyFileBytes * 3,
      kdfWorkingMemoryBytes: strength.argon2WorkingMemoryBytes,
    );
    contentMediaValidatePngWorkingSet(
      encodedBytes:
          dimensions.width * dimensions.height * 3 ~/ 2 +
          contentMediaPngEncodedOverheadReserveBytes,
      width: dimensions.width,
      height: dimensions.height,
      kdfWorkingMemoryBytes: strength.argon2WorkingMemoryBytes,
    );
  }

  ToolboxContentMediaEncodeResult contentMediaBuildPngResult({
    required ContentMediaEncryptedEnvelope encrypted,
    required ToolboxCryptoStrength strength,
    required String outputFileName,
    required ToolboxContentMediaImageFillMode fillMode,
    required int minimumImageWidth,
    required int minimumImageHeight,
  }) {
    final payloadHeader = contentMediaPayloadHeader(encrypted.envelopeBytes);
    final pixelCount =
        ((payloadHeader.length + encrypted.envelopeBytes.length) * 2 + 2) ~/ 3;
    if (pixelCount > contentMediaMaxImagePixels) {
      throw const ToolboxContentMediaException(
        'Encrypted payload is too large for image media.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final dimensions = contentMediaImageDimensions(
      pixelCount,
      minimumWidth: minimumImageWidth,
      minimumHeight: minimumImageHeight,
    );
    final image = img.Image(
      width: dimensions.width,
      height: dimensions.height,
      numChannels: 4,
    );
    contentMediaWriteNaturalizedImage(
      image: image,
      payloadHeader: payloadHeader,
      envelopeBytes: encrypted.envelopeBytes,
      fillMode: fillMode,
    );
    final bytes = img.encodePng(image, level: 1);
    contentMediaValidatePngWorkingSet(
      encodedBytes: bytes.length,
      width: dimensions.width,
      height: dimensions.height,
      kdfWorkingMemoryBytes: strength.argon2WorkingMemoryBytes,
    );
    return ToolboxContentMediaEncodeResult(
      format: ToolboxContentMediaFormat.imagePng,
      bytes: bytes,
      fileName: contentMediaNormalizedFileName(outputFileName, 'png'),
      envelopeBytes: encrypted.envelopeBytes,
      envelopeSha256: contentMediaHexDigest(
        crypto.sha256.convert(encrypted.envelopeBytes),
      ),
      outputSha256: contentMediaHexDigest(crypto.sha256.convert(bytes)),
      plainBytes: encrypted.plainBytes,
      cipherPreview: encrypted.cipherPreview,
      imageWidth: dimensions.width,
      imageHeight: dimensions.height,
    );
  }
}
