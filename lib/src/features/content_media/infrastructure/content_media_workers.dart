import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_crypto_service.dart';
import '../../../services/crypto_native/crypto_native.dart';

final class ContentMediaEncodeRequest {
  const ContentMediaEncodeRequest({
    required this.plainBytes,
    required this.format,
    required this.algorithm,
    required this.strength,
    required this.credential,
    required this.keyFileBytes,
    required this.fileName,
    required this.mediaType,
    required this.cascade,
    required this.keyBits,
    required this.macAlgorithm,
    required this.signatureMode,
    required this.outputFileName,
    required this.minimumImageWidth,
    required this.minimumImageHeight,
    required this.imageFillMode,
    required this.recipientPublicKeyText,
    required this.signingPrivateKey,
  });

  final Uint8List plainBytes;
  final ToolboxContentMediaFormat format;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final String? fileName;
  final String? mediaType;
  final List<ToolboxCryptoCascadeCipher>? cascade;
  final ToolboxCryptoKeyBits keyBits;
  final ToolboxCryptoMacAlgorithm macAlgorithm;
  final ToolboxCryptoSignatureMode signatureMode;
  final String outputFileName;
  final int minimumImageWidth;
  final int minimumImageHeight;
  final ToolboxContentMediaImageFillMode imageFillMode;
  final String? recipientPublicKeyText;
  final CryptoNativeAsymmetricKey? signingPrivateKey;
}

ToolboxContentMediaEncodeResult runContentMediaEncode(
  ContentMediaEncodeRequest request,
) {
  try {
    final service = ToolboxContentMediaCodecService();
    return switch (request.format) {
      ToolboxContentMediaFormat.imagePng => service.encryptToPngImage(
        plainBytes: request.plainBytes,
        algorithm: request.algorithm,
        strength: request.strength,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        fileName: request.fileName,
        mediaType: request.mediaType,
        cascade: request.cascade,
        keyBits: request.keyBits,
        macAlgorithm: request.macAlgorithm,
        signatureMode: request.signatureMode,
        outputFileName: request.outputFileName,
        minimumImageWidth: request.minimumImageWidth,
        minimumImageHeight: request.minimumImageHeight,
        fillMode: request.imageFillMode,
        recipientPublicKeyText: request.recipientPublicKeyText,
        signingPrivateKey: request.signingPrivateKey,
      ),
      ToolboxContentMediaFormat.audioWav => service.encryptToWavAudio(
        plainBytes: request.plainBytes,
        algorithm: request.algorithm,
        strength: request.strength,
        credential: request.credential,
        keyFileBytes: request.keyFileBytes,
        fileName: request.fileName,
        mediaType: request.mediaType,
        cascade: request.cascade,
        keyBits: request.keyBits,
        macAlgorithm: request.macAlgorithm,
        signatureMode: request.signatureMode,
        outputFileName: request.outputFileName,
        recipientPublicKeyText: request.recipientPublicKeyText,
        signingPrivateKey: request.signingPrivateKey,
      ),
    };
  } finally {
    wipeSensitiveBytes(request.plainBytes);
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

final class ContentMediaDecodeInspectRequest {
  const ContentMediaDecodeInspectRequest({
    required this.mediaBytes,
    required this.extension,
  });

  final Uint8List mediaBytes;
  final String? extension;
}

ToolboxContentMediaDecodeDescriptor runContentMediaDecodeInspect(
  ContentMediaDecodeInspectRequest request,
) {
  try {
    return ToolboxContentMediaCodecService().inspectMediaForDecode(
      mediaBytes: request.mediaBytes,
      extension: request.extension,
    );
  } finally {
    wipeSensitiveBytes(request.mediaBytes);
  }
}

final class ContentMediaDecodeKdfRequest {
  const ContentMediaDecodeKdfRequest({
    required this.descriptor,
    required this.credential,
    required this.keyFileBytes,
    required this.verificationPublicKeyText,
    required this.recipientPrivateKey,
  });

  final ToolboxContentMediaDecodeDescriptor descriptor;
  final CryptoNativeCredentialHandle? credential;
  final Uint8List? keyFileBytes;
  final String? verificationPublicKeyText;
  final CryptoNativeAsymmetricKey? recipientPrivateKey;
}

ToolboxContentMediaDecodeDescriptor copyContentMediaDecodeDescriptor(
  ToolboxContentMediaDecodeDescriptor source,
  Uint8List envelopeBytes,
) {
  return ToolboxContentMediaDecodeDescriptor(
    format: source.format,
    mediaBytes: source.mediaBytes,
    envelopeBytes: envelopeBytes,
    envelopeSha256: source.envelopeSha256,
    kdfMemoryKib: source.kdfMemoryKib,
    kdfIterations: source.kdfIterations,
    kdfParallelism: source.kdfParallelism,
    kdfMemoryBytes: source.kdfMemoryBytes,
    stageOneWorkingSetBytes: source.stageOneWorkingSetBytes,
    stageOneCodecBytes: source.stageOneCodecBytes,
    imageWidth: source.imageWidth,
    imageHeight: source.imageHeight,
  );
}

ToolboxContentMediaDecodeResult runContentMediaDecodeKdf(
  ContentMediaDecodeKdfRequest request,
) {
  var handedOffEnvelope = false;
  try {
    final result = ToolboxContentMediaCodecService().decryptDecodeDescriptor(
      descriptor: request.descriptor,
      credential: request.credential,
      keyFileBytes: request.keyFileBytes,
      verificationPublicKeyText: request.verificationPublicKeyText,
      recipientPrivateKey: request.recipientPrivateKey,
    );
    handedOffEnvelope = true;
    return result;
  } finally {
    if (!handedOffEnvelope) {
      wipeSensitiveBytes(request.descriptor.envelopeBytes);
    }
    wipeSensitiveBytes(request.keyFileBytes);
  }
}

final class ContentMediaDamageRequest {
  const ContentMediaDamageRequest({
    required this.imageBytes,
    required this.level,
  });

  final Uint8List imageBytes;
  final ToolboxContentMediaDamageLevel level;
}

Uint8List runContentMediaDamage(ContentMediaDamageRequest request) {
  try {
    return ToolboxContentMediaCodecService().simulatePngTransferDamage(
      imageBytes: request.imageBytes,
      level: request.level,
    );
  } finally {
    wipeSensitiveBytes(request.imageBytes);
  }
}
