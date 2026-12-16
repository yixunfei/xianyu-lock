import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_utilities.dart';
import 'content_media_wav_codec.dart';

@internal
mixin ContentMediaDecode on ContentMediaWavCodec {
  ToolboxContentMediaDecodeDescriptor inspectMediaForDecode({
    required Uint8List mediaBytes,
    String? extension,
  }) {
    final estimate = contentMediaEstimateDecodeExtraction(
      mediaBytes: mediaBytes,
      extension: extension,
    );
    Uint8List? envelope;
    try {
      switch (estimate.format) {
        case ToolboxContentMediaFormat.imagePng:
          final decoded = contentMediaDecodePngWithinBudget(mediaBytes);
          if (decoded.width != estimate.imageWidth ||
              decoded.height != estimate.imageHeight) {
            throw const ToolboxContentMediaException(
              'Image media dimensions changed during decoding.',
            );
          }
          envelope = contentMediaExtractNaturalizedImageEnvelope(decoded);
        case ToolboxContentMediaFormat.audioWav:
          final wav = contentMediaParseWavPcm16Mono(mediaBytes);
          envelope = contentMediaExtractWavEnvelope(mediaBytes, wav);
      }
      final kdf = contentMediaCryptoService.inspectEnvelopeKdfResource(
        envelope,
      );
      return ToolboxContentMediaDecodeDescriptor(
        format: estimate.format,
        mediaBytes: estimate.mediaBytes,
        envelopeBytes: envelope,
        envelopeSha256: contentMediaHexDigest(crypto.sha256.convert(envelope)),
        kdfMemoryKib: kdf.memoryKib,
        kdfIterations: kdf.iterations,
        kdfParallelism: kdf.parallelism,
        kdfMemoryBytes: kdf.estimatedMemoryBytes,
        stageOneWorkingSetBytes: estimate.workingSetBytes,
        stageOneCodecBytes: estimate.codecBytes,
        imageWidth: estimate.imageWidth,
        imageHeight: estimate.imageHeight,
      );
    } catch (_) {
      ToolboxContentMediaSecureWiper.clearSmallBuffer(envelope);
      rethrow;
    }
  }

  ToolboxCryptoKdfResourceEstimate validateDecodeDescriptorResource(
    ToolboxContentMediaDecodeDescriptor descriptor,
  ) {
    final envelopeLength = descriptor.envelopeBytes.length;
    if (descriptor.mediaBytes <= 0 ||
        descriptor.mediaBytes > contentMediaMaxEncodedMediaBytes ||
        envelopeLength <= 0 ||
        envelopeLength > contentMediaMaxMediaEnvelopeBytes ||
        descriptor.envelopeSha256.length != 64 ||
        descriptor.stageOneWorkingSetBytes <= 0 ||
        descriptor.stageOneWorkingSetBytes >
            contentMediaMaxPngMediaWorkingSetBytes ||
        descriptor.stageOneCodecBytes < 0 ||
        descriptor.stageOneCodecBytes >
            contentMediaMaxPngMediaWorkingSetBytes) {
      throw const ToolboxContentMediaException(
        'Media decode descriptor is invalid.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    contentMediaValidateDescriptorFormat(descriptor);
    final actualKdf = contentMediaCryptoService.inspectEnvelopeKdfResource(
      descriptor.envelopeBytes,
    );
    if (descriptor.kdfMemoryKib != actualKdf.memoryKib ||
        descriptor.kdfIterations != actualKdf.iterations ||
        descriptor.kdfParallelism != actualKdf.parallelism ||
        descriptor.kdfMemoryBytes != actualKdf.estimatedMemoryBytes) {
      throw const ToolboxContentMediaException(
        'Media decode descriptor KDF is invalid.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    return actualKdf;
  }

  void contentMediaValidateDescriptorFormat(
    ToolboxContentMediaDecodeDescriptor descriptor,
  ) {
    switch (descriptor.format) {
      case ToolboxContentMediaFormat.imagePng:
        final width = descriptor.imageWidth;
        final height = descriptor.imageHeight;
        if (width == null || height == null) {
          throw const ToolboxContentMediaException(
            'Media decode descriptor is invalid.',
            code: ToolboxContentMediaErrorCode.resourceLimit,
          );
        }
        final expected = contentMediaEstimatePngWorkingSet(
          encodedBytes: descriptor.mediaBytes,
          width: width,
          height: height,
          kdfWorkingMemoryBytes:
              ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
        );
        if (descriptor.stageOneWorkingSetBytes != expected.mediaPhaseBytes ||
            descriptor.stageOneCodecBytes != expected.codecBytes) {
          throw const ToolboxContentMediaException(
            'Media decode descriptor is invalid.',
            code: ToolboxContentMediaErrorCode.resourceLimit,
          );
        }
      case ToolboxContentMediaFormat.audioWav:
        if (descriptor.imageWidth != null ||
            descriptor.imageHeight != null ||
            descriptor.stageOneCodecBytes != 0 ||
            descriptor.mediaBytes > contentMediaMaxWavMediaBytes ||
            descriptor.stageOneWorkingSetBytes !=
                contentMediaEstimateWavExtractionWorkingSet(
                  mediaBytes: descriptor.mediaBytes,
                )) {
          throw const ToolboxContentMediaException(
            'Media decode descriptor is invalid.',
            code: ToolboxContentMediaErrorCode.resourceLimit,
          );
        }
    }
  }

  void validateDecodeDescriptor(
    ToolboxContentMediaDecodeDescriptor descriptor,
  ) {
    validateDecodeDescriptorResource(descriptor);
    final actualDigest = contentMediaHexDigest(
      crypto.sha256.convert(descriptor.envelopeBytes),
    );
    if (actualDigest != descriptor.envelopeSha256) {
      throw const ToolboxContentMediaException(
        'Media decode descriptor checksum failed.',
      );
    }
  }

  ToolboxContentMediaDecodeResult decryptDecodeDescriptor({
    required ToolboxContentMediaDecodeDescriptor descriptor,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    validateDecodeDescriptor(descriptor);
    contentMediaValidateKdfWorkingSet(
      retainedInputBytes: descriptor.mediaBytes,
      envelopeBytes: descriptor.envelopeBytes.length * 2,
      keyFileResidentBytes: (keyFileBytes?.length ?? 0) * 3,
      kdfWorkingMemoryBytes: descriptor.kdfMemoryBytes,
    );
    return contentMediaDecryptEnvelope(
      format: descriptor.format,
      mediaBytes: descriptor.mediaBytes,
      envelopeBytes: descriptor.envelopeBytes,
      credential: credential,
      keyFileBytes: keyFileBytes,
      validateKdfWorkingSet: false,
      recipientPrivateKey: recipientPrivateKey,
      verificationPublicKeyText: verificationPublicKeyText,
    );
  }

  ToolboxContentMediaDecodeResult decryptFromPngImage({
    required Uint8List imageBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    return decryptDecodeDescriptor(
      descriptor: inspectMediaForDecode(
        mediaBytes: imageBytes,
        extension: 'png',
      ),
      credential: credential,
      keyFileBytes: keyFileBytes,
      recipientPrivateKey: recipientPrivateKey,
      verificationPublicKeyText: verificationPublicKeyText,
    );
  }

  ToolboxContentMediaDecodeResult decryptFromWavAudio({
    required Uint8List wavBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    return decryptDecodeDescriptor(
      descriptor: inspectMediaForDecode(mediaBytes: wavBytes, extension: 'wav'),
      credential: credential,
      keyFileBytes: keyFileBytes,
      recipientPrivateKey: recipientPrivateKey,
      verificationPublicKeyText: verificationPublicKeyText,
    );
  }

  ToolboxContentMediaDecodeResult decryptFromMediaBytes({
    required Uint8List mediaBytes,
    required CryptoNativeCredentialHandle? credential,
    Uint8List? keyFileBytes,
    String? extension,
    CryptoNativeAsymmetricKey? recipientPrivateKey,
    String? verificationPublicKeyText,
  }) {
    final normalized = extension?.toLowerCase().replaceFirst('.', '').trim();
    if (normalized == 'png') {
      return decryptFromPngImage(
        imageBytes: mediaBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        recipientPrivateKey: recipientPrivateKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
    }
    if (normalized == 'wav' || normalized == 'wave') {
      return decryptFromWavAudio(
        wavBytes: mediaBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        recipientPrivateKey: recipientPrivateKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
    }
    try {
      return decryptFromPngImage(
        imageBytes: mediaBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        recipientPrivateKey: recipientPrivateKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
    } on ToolboxContentMediaException {
      return decryptFromWavAudio(
        wavBytes: mediaBytes,
        credential: credential,
        keyFileBytes: keyFileBytes,
        recipientPrivateKey: recipientPrivateKey,
        verificationPublicKeyText: verificationPublicKeyText,
      );
    }
  }
}
