import 'dart:io';
import 'dart:typed_data';

import '../features/content_media/infrastructure/codec/content_media_codec_base.dart';
import '../features/content_media/infrastructure/codec/content_media_codec_contracts.dart';
import '../features/content_media/infrastructure/codec/content_media_codec_policy.dart';
import '../features/content_media/infrastructure/codec/content_media_decode.dart';
import '../features/content_media/infrastructure/codec/content_media_envelope_codec.dart';
import '../features/content_media/infrastructure/codec/content_media_network_policy.dart';
import '../features/content_media/infrastructure/codec/content_media_png_damage.dart';
import '../features/content_media/infrastructure/codec/content_media_png_encoding.dart';
import '../features/content_media/infrastructure/codec/content_media_png_payload_codec.dart';
import '../features/content_media/infrastructure/codec/content_media_wav_codec.dart';

export '../features/content_media/infrastructure/codec/content_media_codec_contracts.dart';

class ToolboxContentMediaCodecService extends ContentMediaCodecBase
    with
        ContentMediaEnvelopeCodec,
        ContentMediaPngPayloadCodec,
        ContentMediaPngEncoding,
        ContentMediaPngDamage,
        ContentMediaWavCodec,
        ContentMediaDecode {
  static const int version = contentMediaVersion;
  static const int maxMediaEnvelopeBytes = contentMediaMaxMediaEnvelopeBytes;
  static const int maxEncodedMediaBytes = contentMediaMaxEncodedMediaBytes;
  static const int maxWavMediaBytes = contentMediaMaxWavMediaBytes;
  static const int maxNetworkImageBytes = contentMediaMaxNetworkImageBytes;
  static const int maxImagePixels = contentMediaMaxImagePixels;
  static const int maxPngMediaWorkingSetBytes =
      contentMediaMaxPngMediaWorkingSetBytes;
  static const int maxContentKdfWorkingSetBytes =
      contentMediaMaxKdfWorkingSetBytes;
  static const int pngMinimumWidth = contentMediaPngMinimumWidth;
  static const int pngMaximumMinimumDimension =
      contentMediaPngMaximumMinimumDimension;
  static const int networkImageMaxRedirects =
      contentMediaNetworkImageMaxRedirects;
  static const int networkImageMaxResolvedAddresses =
      contentMediaNetworkImageMaxResolvedAddresses;
  static const int maxWavChunks = contentMediaMaxWavChunks;
  static const int wavSampleRate = contentMediaWavSampleRate;
  static const int maxDecodeExtensionCodeUnits =
      contentMediaMaxDecodeExtensionCodeUnits;

  static Uri normalizeNetworkImageUri(String input) {
    return contentMediaNormalizeNetworkImageUri(input);
  }

  static bool isBlockedNetworkImageHost(String host) {
    return contentMediaIsBlockedNetworkImageHost(host);
  }

  static bool isGloballyRoutableNetworkImageAddress(InternetAddress address) {
    return contentMediaIsGloballyRoutableNetworkImageAddress(address);
  }

  static bool allowsNetworkImageContentType(String? mimeType) {
    return contentMediaAllowsNetworkImageContentType(mimeType);
  }

  static bool hasPngSignature(Uint8List bytes) {
    return contentMediaHasPngSignature(bytes);
  }

  static Future<List<InternetAddress>> resolveNetworkImageAddresses(
    String host, {
    ToolboxNetworkImageHostLookup? lookup,
    Duration timeout = const Duration(seconds: 6),
  }) {
    return contentMediaResolveNetworkImageAddresses(
      host,
      lookup: lookup,
      timeout: timeout,
    );
  }

  static bool networkImageAddressMatches(
    InternetAddress address,
    Iterable<InternetAddress> allowedAddresses,
  ) {
    return contentMediaNetworkImageAddressMatches(address, allowedAddresses);
  }

  static void validateNetworkImageAddresses(Iterable<String> addresses) {
    contentMediaValidateNetworkImageAddresses(addresses);
  }

  static void validatePngDimensions(
    Uint8List bytes, {
    int maxPixels = maxImagePixels,
  }) {
    contentMediaValidatePngDimensions(bytes, maxPixels: maxPixels);
  }

  static ToolboxContentMediaWorksetEstimate estimatePngWorkingSet({
    required int encodedBytes,
    required int width,
    required int height,
    required int kdfWorkingMemoryBytes,
  }) {
    return contentMediaEstimatePngWorkingSet(
      encodedBytes: encodedBytes,
      width: width,
      height: height,
      kdfWorkingMemoryBytes: kdfWorkingMemoryBytes,
    );
  }

  static void validatePngWorkingSet({
    required int encodedBytes,
    required int width,
    required int height,
    required int kdfWorkingMemoryBytes,
    int maxMediaWorkingSetBytes = maxPngMediaWorkingSetBytes,
    int maxKdfWorkingSetBytes = maxContentKdfWorkingSetBytes,
  }) {
    contentMediaValidatePngWorkingSet(
      encodedBytes: encodedBytes,
      width: width,
      height: height,
      kdfWorkingMemoryBytes: kdfWorkingMemoryBytes,
      maxMediaWorkingSetBytes: maxMediaWorkingSetBytes,
      maxKdfWorkingSetBytes: maxKdfWorkingSetBytes,
    );
  }

  static void validatePngProcessingBudget(
    Uint8List bytes, {
    int maxMediaWorkingSetBytes = maxPngMediaWorkingSetBytes,
    int maxKdfWorkingSetBytes = maxContentKdfWorkingSetBytes,
  }) {
    contentMediaValidatePngProcessingBudget(
      bytes,
      maxMediaWorkingSetBytes: maxMediaWorkingSetBytes,
      maxKdfWorkingSetBytes: maxKdfWorkingSetBytes,
    );
  }

  static void validateContentKdfWorkingSet({
    required int retainedInputBytes,
    required int envelopeBytes,
    required int keyFileResidentBytes,
    required int kdfWorkingMemoryBytes,
    int maxWorkingSetBytes = maxContentKdfWorkingSetBytes,
  }) {
    contentMediaValidateKdfWorkingSet(
      retainedInputBytes: retainedInputBytes,
      envelopeBytes: envelopeBytes,
      keyFileResidentBytes: keyFileResidentBytes,
      kdfWorkingMemoryBytes: kdfWorkingMemoryBytes,
      maxWorkingSetBytes: maxWorkingSetBytes,
    );
  }

  static ToolboxContentMediaExtractionEstimate estimateDecodeExtraction({
    required Uint8List mediaBytes,
    String? extension,
  }) {
    return contentMediaEstimateDecodeExtraction(
      mediaBytes: mediaBytes,
      extension: extension,
    );
  }

  static void validateDecodableDimensions(
    Uint8List bytes, {
    int maxPixels = maxImagePixels,
  }) {
    contentMediaValidateDecodableDimensions(bytes, maxPixels: maxPixels);
  }

  static String networkImageFileName(Uri uri) {
    return contentMediaNetworkImageFileName(uri);
  }
}
