import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart'
    as crypto;
import 'package:meta/meta.dart';

import '../../../../services/toolbox_crypto_service.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_policy.dart';
import 'content_media_codec_types.dart';
import 'content_media_codec_utilities.dart';
import 'content_media_png_damage.dart';

@internal
mixin ContentMediaWavCodec on ContentMediaPngDamage {
  ToolboxContentMediaEncodeResult encryptToWavAudio({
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
    String outputFileName = 'cipher_vault_content_media.wav',
  }) {
    final envelopeEstimate = contentMediaCryptoService.estimateEnvelopeSize(
      plainBytes: plainBytes.length,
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
        'Encrypted envelope is too large for media encoding.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    contentMediaValidateKdfWorkingSet(
      retainedInputBytes: plainBytes.length * 2,
      envelopeBytes: envelopeEstimate.recommendedBytes,
      keyFileResidentBytes: (keyFileBytes?.length ?? 0) * 3,
      kdfWorkingMemoryBytes: strength.argon2WorkingMemoryBytes,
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
    return contentMediaBuildWavResult(
      encrypted: encrypted,
      outputFileName: outputFileName,
    );
  }

  ToolboxContentMediaEncodeResult contentMediaBuildWavResult({
    required ContentMediaEncryptedEnvelope encrypted,
    required String outputFileName,
  }) {
    final payloadHeader = contentMediaPayloadHeader(encrypted.envelopeBytes);
    final sampleCount = math.max(
      payloadHeader.length + encrypted.envelopeBytes.length,
      2048,
    );
    final bytes = contentMediaWavBytesFromPayload(
      payloadHeader: payloadHeader,
      envelopeBytes: encrypted.envelopeBytes,
      sampleCount: sampleCount,
      sampleRate: contentMediaWavSampleRate,
    );
    return ToolboxContentMediaEncodeResult(
      format: ToolboxContentMediaFormat.audioWav,
      bytes: bytes,
      fileName: contentMediaNormalizedFileName(outputFileName, 'wav'),
      envelopeBytes: encrypted.envelopeBytes,
      envelopeSha256: contentMediaHexDigest(
        crypto.sha256.convert(encrypted.envelopeBytes),
      ),
      outputSha256: contentMediaHexDigest(crypto.sha256.convert(bytes)),
      plainBytes: encrypted.plainBytes,
      cipherPreview: encrypted.cipherPreview,
      sampleRate: contentMediaWavSampleRate,
      duration: Duration(
        microseconds: (sampleCount * 1000000 / contentMediaWavSampleRate)
            .round(),
      ),
    );
  }

  Uint8List contentMediaWavBytesFromPayload({
    required Uint8List payloadHeader,
    required Uint8List envelopeBytes,
    required int sampleCount,
    required int sampleRate,
  }) {
    final payloadLength = payloadHeader.length + envelopeBytes.length;
    if (sampleCount < payloadLength ||
        sampleCount > contentMediaMaxWavPayloadBytes) {
      throw const ToolboxContentMediaException(
        'WAV media is too large.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final byteRate =
        sampleRate *
        contentMediaWavChannels *
        contentMediaWavBitsPerSample ~/
        8;
    final blockAlign =
        contentMediaWavChannels * contentMediaWavBitsPerSample ~/ 8;
    final pcmLength = sampleCount * blockAlign;
    final output = Uint8List(44 + pcmLength);
    final data = ByteData.sublistView(output);
    output.setRange(0, 4, ascii.encode('RIFF'));
    data.setUint32(4, output.length - 8, Endian.little);
    output.setRange(8, 12, ascii.encode('WAVE'));
    output.setRange(12, 16, ascii.encode('fmt '));
    data.setUint32(16, 16, Endian.little);
    data.setUint16(20, 1, Endian.little);
    data.setUint16(22, contentMediaWavChannels, Endian.little);
    data.setUint32(24, sampleRate, Endian.little);
    data.setUint32(28, byteRate, Endian.little);
    data.setUint16(32, blockAlign, Endian.little);
    data.setUint16(34, contentMediaWavBitsPerSample, Endian.little);
    output.setRange(36, 40, ascii.encode('data'));
    data.setUint32(40, pcmLength, Endian.little);
    for (var index = 0; index < sampleCount; index += 1) {
      final value = index < payloadHeader.length
          ? payloadHeader[index]
          : index < payloadLength
          ? envelopeBytes[index - payloadHeader.length]
          : contentMediaSecureRandom.nextInt(256);
      final sample = (value - 128) << contentMediaWavAmplitudeShift;
      data.setInt16(44 + index * blockAlign, sample, Endian.little);
    }
    return output;
  }

  ContentMediaWavInfo contentMediaParseWavPcm16Mono(Uint8List bytes) {
    if (bytes.length > contentMediaMaxWavMediaBytes) {
      throw const ToolboxContentMediaException(
        'WAV media is too large.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    if (bytes.length < 44 ||
        ascii.decode(bytes.sublist(0, 4), allowInvalid: true) != 'RIFF' ||
        ascii.decode(bytes.sublist(8, 12), allowInvalid: true) != 'WAVE') {
      throw const ToolboxContentMediaException(
        'Audio media is not a supported WAV file.',
      );
    }
    final data = ByteData.sublistView(bytes);
    int? channels;
    int? bitsPerSample;
    int? dataOffset;
    int? dataLength;
    var offset = 12;
    var chunkCount = 0;
    while (offset + 8 <= bytes.length) {
      chunkCount += 1;
      if (chunkCount > contentMediaMaxWavChunks) {
        throw const ToolboxContentMediaException(
          'WAV media is too large.',
          code: ToolboxContentMediaErrorCode.resourceLimit,
        );
      }
      final chunkId = ascii.decode(
        bytes.sublist(offset, offset + 4),
        allowInvalid: true,
      );
      final chunkLength = data.getUint32(offset + 4, Endian.little);
      final chunkDataOffset = offset + 8;
      final nextOffset =
          chunkDataOffset + chunkLength + (chunkLength.isOdd ? 1 : 0);
      if (chunkDataOffset + chunkLength > bytes.length ||
          nextOffset > bytes.length) {
        throw const ToolboxContentMediaException('WAV media is damaged.');
      }
      if (chunkId == 'fmt ') {
        if (chunkLength < 16) {
          throw const ToolboxContentMediaException('WAV fmt chunk is invalid.');
        }
        final audioFormat = data.getUint16(chunkDataOffset, Endian.little);
        channels = data.getUint16(chunkDataOffset + 2, Endian.little);
        bitsPerSample = data.getUint16(chunkDataOffset + 14, Endian.little);
        if (audioFormat != 1) {
          throw const ToolboxContentMediaException(
            'Audio media must be PCM WAV.',
          );
        }
      } else if (chunkId == 'data') {
        dataOffset = chunkDataOffset;
        dataLength = chunkLength;
      }
      offset = nextOffset;
    }
    return contentMediaValidateWavInfo(
      channels: channels,
      bitsPerSample: bitsPerSample,
      dataOffset: dataOffset,
      dataLength: dataLength,
    );
  }

  ContentMediaWavInfo contentMediaValidateWavInfo({
    required int? channels,
    required int? bitsPerSample,
    required int? dataOffset,
    required int? dataLength,
  }) {
    if (channels != contentMediaWavChannels ||
        bitsPerSample != contentMediaWavBitsPerSample) {
      throw const ToolboxContentMediaException(
        'Audio media must be mono PCM16 WAV.',
      );
    }
    if (dataOffset == null || dataLength == null || dataLength < 2) {
      throw const ToolboxContentMediaException('WAV data chunk is missing.');
    }
    if (dataLength.isOdd || dataLength > contentMediaMaxWavDataBytes) {
      throw const ToolboxContentMediaException('WAV media is too large.');
    }
    return ContentMediaWavInfo(
      dataOffset: dataOffset,
      dataLength: dataLength,
      bytesPerSample: 2,
    );
  }

  Uint8List contentMediaExtractWavEnvelope(
    Uint8List wavBytes,
    ContentMediaWavInfo wav,
  ) {
    final header = contentMediaReadWavPayloadBytes(
      wavBytes,
      wav,
      byteOffset: 0,
      byteLength: contentMediaPayloadHeaderBytes,
    );
    final envelopeLength = contentMediaValidatedEnvelopeLength(
      header,
      availablePayloadBytes: wav.sampleCount,
    );
    final envelope = contentMediaReadWavPayloadBytes(
      wavBytes,
      wav,
      byteOffset: contentMediaPayloadHeaderBytes,
      byteLength: envelopeLength,
    );
    contentMediaValidatePayloadDigest(header, envelope);
    return envelope;
  }

  Uint8List contentMediaReadWavPayloadBytes(
    Uint8List wavBytes,
    ContentMediaWavInfo wav, {
    required int byteOffset,
    required int byteLength,
  }) {
    if (byteOffset < 0 ||
        byteLength < 0 ||
        byteOffset + byteLength > wav.sampleCount) {
      throw const ToolboxContentMediaException(
        'Encrypted media payload is incomplete.',
      );
    }
    final output = Uint8List(byteLength);
    final data = ByteData.sublistView(wavBytes);
    for (var index = 0; index < byteLength; index += 1) {
      final sample = data.getInt16(
        wav.dataOffset + (byteOffset + index) * wav.bytesPerSample,
        Endian.little,
      );
      output[index] = ((sample >> contentMediaWavAmplitudeShift) + 128) & 255;
    }
    return output;
  }
}
