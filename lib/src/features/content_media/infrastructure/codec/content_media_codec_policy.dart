import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:image/image.dart' as img;

import '../../../../services/toolbox_crypto_service.dart';
import 'content_media_codec_contracts.dart';
import 'content_media_codec_types.dart';

const int contentMediaVersion = 1;
const int contentMediaMaxMediaEnvelopeBytes = 32 * 1024 * 1024;
const int contentMediaMaxEncodedMediaBytes = 96 * 1024 * 1024;
const int contentMediaPayloadHeaderBytes = 48;
const int contentMediaMaxWavMediaBytes =
    44 +
    2 * (contentMediaPayloadHeaderBytes + contentMediaMaxMediaEnvelopeBytes);
const int contentMediaMaxNetworkImageBytes = 64 * 1024 * 1024;
const int contentMediaMaxImagePixels = 16 * 1024 * 1024;
const int contentMediaMaxPngMediaWorkingSetBytes = 256 * 1024 * 1024;
const int contentMediaMaxKdfWorkingSetBytes = 384 * 1024 * 1024;
const int contentMediaPngMinimumWidth = 32;
const int contentMediaPngMaximumMinimumDimension = 4096;
const int contentMediaNetworkImageMaxRedirects = 3;
const int contentMediaNetworkImageMaxResolvedAddresses = 16;
const int contentMediaMaxWavChunks = 4096;
const int contentMediaWavSampleRate = 44100;
const int contentMediaMaxDecodeExtensionCodeUnits = 16;

const int contentMediaWavBitsPerSample = 16;
const int contentMediaWavChannels = 1;
const int contentMediaWavAmplitudeShift = 7;
const int contentMediaPngRetainedInputCopies = 2;
const int contentMediaPngCodecBytesPerPixel = 12;
const int contentMediaPngEncodedOverheadReserveBytes = 1024 * 1024;
const int contentMediaPngWorksetReserveBytes = 8 * 1024 * 1024;
const int contentMediaWavWorksetReserveBytes = 8 * 1024 * 1024;
const int contentMediaMaxWavPayloadBytes =
    contentMediaPayloadHeaderBytes + contentMediaMaxMediaEnvelopeBytes;
const int contentMediaMaxWavDataBytes = contentMediaMaxWavPayloadBytes * 2;

bool contentMediaHasPngSignature(Uint8List bytes) {
  const signature = <int>[137, 80, 78, 71, 13, 10, 26, 10];
  if (bytes.length < signature.length) {
    return false;
  }
  for (var index = 0; index < signature.length; index += 1) {
    if (bytes[index] != signature[index]) {
      return false;
    }
  }
  return true;
}

void contentMediaValidatePngDimensions(
  Uint8List bytes, {
  int maxPixels = contentMediaMaxImagePixels,
}) {
  contentMediaValidatedPngDimensions(bytes, maxPixels: maxPixels);
}

ContentMediaImageDimensions contentMediaValidatedPngDimensions(
  Uint8List bytes, {
  required int maxPixels,
}) {
  if (!contentMediaHasPngSignature(bytes) || bytes.length < 33) {
    throw const ToolboxContentMediaException(
      'Image media is invalid or unsupported.',
    );
  }
  final ihdrLength = contentMediaReadPngUint32(bytes, 8);
  final chunkType = ascii.decode(bytes.sublist(12, 16), allowInvalid: true);
  if (ihdrLength != 13 || chunkType != 'IHDR') {
    throw const ToolboxContentMediaException(
      'Image media is invalid or unsupported.',
    );
  }
  final width = contentMediaReadPngUint32(bytes, 16);
  final height = contentMediaReadPngUint32(bytes, 20);
  if (width <= 0 ||
      height <= 0 ||
      contentMediaExceedsPixelBudget(width, height, maxPixels)) {
    throw const ToolboxContentMediaException(
      'Image media dimensions are too large.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  return ContentMediaImageDimensions(width: width, height: height);
}

bool contentMediaExceedsPixelBudget(int width, int height, int maxPixels) {
  if (width <= 0 || height <= 0) {
    return false;
  }
  if (width > maxPixels || height > maxPixels) {
    return true;
  }
  return width > maxPixels ~/ height;
}

ToolboxContentMediaWorksetEstimate contentMediaEstimatePngWorkingSet({
  required int encodedBytes,
  required int width,
  required int height,
  required int kdfWorkingMemoryBytes,
}) {
  if (encodedBytes < 0 ||
      kdfWorkingMemoryBytes <= 0 ||
      width <= 0 ||
      height <= 0 ||
      contentMediaExceedsPixelBudget(
        width,
        height,
        contentMediaMaxImagePixels,
      )) {
    throw const ToolboxContentMediaException(
      'Image media dimensions are too large.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final pixels = width * height;
  return ToolboxContentMediaWorksetEstimate(
    retainedInputBytes: encodedBytes * contentMediaPngRetainedInputCopies,
    codecBytes: pixels * contentMediaPngCodecBytesPerPixel,
    payloadBytes: math.min(
      contentMediaPayloadHeaderBytes + contentMediaMaxMediaEnvelopeBytes,
      (pixels * 3) ~/ 2,
    ),
    reserveBytes: contentMediaPngWorksetReserveBytes,
    kdfWorkingMemoryBytes: kdfWorkingMemoryBytes,
  );
}

void contentMediaValidatePngWorkingSet({
  required int encodedBytes,
  required int width,
  required int height,
  required int kdfWorkingMemoryBytes,
  int maxMediaWorkingSetBytes = contentMediaMaxPngMediaWorkingSetBytes,
  int maxKdfWorkingSetBytes = contentMediaMaxKdfWorkingSetBytes,
}) {
  final estimate = contentMediaEstimatePngWorkingSet(
    encodedBytes: encodedBytes,
    width: width,
    height: height,
    kdfWorkingMemoryBytes: kdfWorkingMemoryBytes,
  );
  if (maxMediaWorkingSetBytes <= 0 ||
      maxKdfWorkingSetBytes <= 0 ||
      estimate.mediaPhaseBytes > maxMediaWorkingSetBytes ||
      estimate.kdfPhaseBytes > maxKdfWorkingSetBytes) {
    throw const ToolboxContentMediaException(
      'Image media exceeds the safe processing resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
}

void contentMediaValidatePngProcessingBudget(
  Uint8List bytes, {
  int maxMediaWorkingSetBytes = contentMediaMaxPngMediaWorkingSetBytes,
  int maxKdfWorkingSetBytes = contentMediaMaxKdfWorkingSetBytes,
}) {
  if (bytes.length > contentMediaMaxEncodedMediaBytes) {
    throw const ToolboxContentMediaException(
      'Image media exceeds the safe processing resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final dimensions = contentMediaValidatedPngDimensions(
    bytes,
    maxPixels: contentMediaMaxImagePixels,
  );
  contentMediaValidatePngWorkingSet(
    encodedBytes: bytes.length,
    width: dimensions.width,
    height: dimensions.height,
    kdfWorkingMemoryBytes:
        ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
    maxMediaWorkingSetBytes: maxMediaWorkingSetBytes,
    maxKdfWorkingSetBytes: maxKdfWorkingSetBytes,
  );
}

void contentMediaValidateKdfWorkingSet({
  required int retainedInputBytes,
  required int envelopeBytes,
  required int keyFileResidentBytes,
  required int kdfWorkingMemoryBytes,
  int maxWorkingSetBytes = contentMediaMaxKdfWorkingSetBytes,
}) {
  if (retainedInputBytes < 0 ||
      envelopeBytes < 0 ||
      keyFileResidentBytes < 0 ||
      kdfWorkingMemoryBytes <= 0 ||
      maxWorkingSetBytes <= 0) {
    throw const ToolboxContentMediaException(
      'Media KDF resource estimate is invalid.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final estimatedBytes =
      retainedInputBytes +
      envelopeBytes +
      keyFileResidentBytes +
      kdfWorkingMemoryBytes +
      contentMediaPngWorksetReserveBytes;
  if (estimatedBytes > maxWorkingSetBytes) {
    throw const ToolboxContentMediaException(
      'Media encryption exceeds the safe KDF resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
}

int contentMediaEstimateWavExtractionWorkingSet({required int mediaBytes}) {
  if (mediaBytes <= 0 || mediaBytes > contentMediaMaxWavMediaBytes) {
    throw const ToolboxContentMediaException(
      'WAV media is too large.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final possiblePayloadBytes = mediaBytes <= 44
      ? 0
      : math.min(contentMediaMaxMediaEnvelopeBytes, (mediaBytes - 44) ~/ 2);
  return mediaBytes * 2 +
      possiblePayloadBytes +
      contentMediaWavWorksetReserveBytes;
}

ToolboxContentMediaExtractionEstimate contentMediaEstimateDecodeExtraction({
  required Uint8List mediaBytes,
  String? extension,
}) {
  if (mediaBytes.isEmpty ||
      mediaBytes.length > contentMediaMaxEncodedMediaBytes) {
    throw const ToolboxContentMediaException(
      'Media exceeds the safe processing resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  final format = contentMediaDetectDecodeFormat(
    mediaBytes,
    extension: extension,
  );
  if (format == ToolboxContentMediaFormat.audioWav) {
    if (mediaBytes.length > contentMediaMaxWavMediaBytes) {
      throw const ToolboxContentMediaException(
        'WAV media is too large.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    final workset = contentMediaEstimateWavExtractionWorkingSet(
      mediaBytes: mediaBytes.length,
    );
    if (workset > contentMediaMaxPngMediaWorkingSetBytes) {
      throw const ToolboxContentMediaException(
        'Audio media exceeds the safe processing resource limit.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
    return ToolboxContentMediaExtractionEstimate(
      format: format,
      mediaBytes: mediaBytes.length,
      workingSetBytes: workset,
      codecBytes: 0,
    );
  }
  final dimensions = contentMediaValidatedPngDimensions(
    mediaBytes,
    maxPixels: contentMediaMaxImagePixels,
  );
  final workset = contentMediaEstimatePngWorkingSet(
    encodedBytes: mediaBytes.length,
    width: dimensions.width,
    height: dimensions.height,
    kdfWorkingMemoryBytes:
        ToolboxCryptoStrength.standard.argon2WorkingMemoryBytes,
  );
  if (workset.mediaPhaseBytes > contentMediaMaxPngMediaWorkingSetBytes) {
    throw const ToolboxContentMediaException(
      'Image media exceeds the safe processing resource limit.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  return ToolboxContentMediaExtractionEstimate(
    format: format,
    mediaBytes: mediaBytes.length,
    workingSetBytes: workset.mediaPhaseBytes,
    codecBytes: workset.codecBytes,
    imageWidth: dimensions.width,
    imageHeight: dimensions.height,
  );
}

ToolboxContentMediaFormat contentMediaDetectDecodeFormat(
  Uint8List mediaBytes, {
  String? extension,
}) {
  final normalized = contentMediaNormalizeDecodeExtension(extension);
  if (normalized == 'png') {
    if (!contentMediaHasPngSignature(mediaBytes)) {
      throw const ToolboxContentMediaException(
        'Image media is invalid or unsupported.',
      );
    }
    return ToolboxContentMediaFormat.imagePng;
  }
  if (normalized == 'wav' || normalized == 'wave') {
    if (!contentMediaHasWavSignature(mediaBytes)) {
      throw const ToolboxContentMediaException(
        'Audio media is not a supported WAV file.',
      );
    }
    return ToolboxContentMediaFormat.audioWav;
  }
  if (contentMediaHasPngSignature(mediaBytes)) {
    return ToolboxContentMediaFormat.imagePng;
  }
  if (contentMediaHasWavSignature(mediaBytes)) {
    return ToolboxContentMediaFormat.audioWav;
  }
  throw const ToolboxContentMediaException('Media is invalid or unsupported.');
}

String? contentMediaNormalizeDecodeExtension(String? extension) {
  if (extension == null) {
    return null;
  }
  if (extension.isEmpty ||
      extension.length > contentMediaMaxDecodeExtensionCodeUnits ||
      extension != extension.trim()) {
    throw const ToolboxContentMediaException(
      'Media extension metadata is invalid.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
  for (final codeUnit in extension.codeUnits) {
    final asciiAlphaNumeric =
        (codeUnit >= 0x30 && codeUnit <= 0x39) ||
        (codeUnit >= 0x41 && codeUnit <= 0x5a) ||
        (codeUnit >= 0x61 && codeUnit <= 0x7a);
    if (!asciiAlphaNumeric && codeUnit != 0x2e) {
      throw const ToolboxContentMediaException(
        'Media extension metadata is invalid.',
        code: ToolboxContentMediaErrorCode.resourceLimit,
      );
    }
  }
  return extension.toLowerCase().replaceFirst('.', '');
}

bool contentMediaHasWavSignature(Uint8List bytes) {
  return bytes.length >= 12 &&
      bytes[0] == 0x52 &&
      bytes[1] == 0x49 &&
      bytes[2] == 0x46 &&
      bytes[3] == 0x46 &&
      bytes[8] == 0x57 &&
      bytes[9] == 0x41 &&
      bytes[10] == 0x56 &&
      bytes[11] == 0x45;
}

void contentMediaValidateDecodableDimensions(
  Uint8List bytes, {
  int maxPixels = contentMediaMaxImagePixels,
}) {
  img.DecodeInfo? info;
  try {
    final decoder = img.findDecoderForData(bytes);
    if (decoder == null) {
      throw const ToolboxContentMediaException(
        'Image media is invalid or unsupported.',
      );
    }
    info = decoder.startDecode(bytes);
  } on ToolboxContentMediaException {
    rethrow;
  } catch (_) {
    throw const ToolboxContentMediaException(
      'Image media is invalid or unsupported.',
    );
  }
  if (info == null) {
    throw const ToolboxContentMediaException(
      'Image media is invalid or unsupported.',
    );
  }
  if (info.width <= 0 ||
      info.height <= 0 ||
      contentMediaExceedsPixelBudget(info.width, info.height, maxPixels)) {
    throw const ToolboxContentMediaException(
      'Image media dimensions are too large.',
      code: ToolboxContentMediaErrorCode.resourceLimit,
    );
  }
}

int contentMediaReadPngUint32(Uint8List bytes, int offset) {
  if (offset < 0 || offset + 4 > bytes.length) {
    throw const ToolboxContentMediaException(
      'Image media is invalid or unsupported.',
    );
  }
  return (bytes[offset] << 24) |
      (bytes[offset + 1] << 16) |
      (bytes[offset + 2] << 8) |
      bytes[offset + 3];
}
