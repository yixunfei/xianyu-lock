import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import '../../../../services/toolbox_crypto_service.dart';

enum ToolboxContentMediaFormat { imagePng, audioWav }

enum ToolboxContentMediaImageFillMode { softGradient, paperGrain, duskNoise }

enum ToolboxContentMediaDamageLevel { light, medium }

enum ToolboxContentMediaErrorCode { invalidInput, resourceLimit }

class ToolboxContentMediaException implements Exception {
  const ToolboxContentMediaException(
    this.message, {
    this.code = ToolboxContentMediaErrorCode.invalidInput,
  });

  final String message;
  final ToolboxContentMediaErrorCode code;

  @override
  String toString() => message;
}

typedef ToolboxNetworkImageHostLookup = Future<List<InternetAddress>> Function(
  String host,
);

/// Conservative app-process memory proxy, not an RSS measurement.
class ToolboxContentMediaWorksetEstimate {
  const ToolboxContentMediaWorksetEstimate({
    required this.retainedInputBytes,
    required this.codecBytes,
    required this.payloadBytes,
    required this.reserveBytes,
    required this.kdfWorkingMemoryBytes,
  });

  final int retainedInputBytes;
  final int codecBytes;
  final int payloadBytes;
  final int reserveBytes;
  final int kdfWorkingMemoryBytes;

  int get mediaPhaseBytes =>
      retainedInputBytes + codecBytes + payloadBytes + reserveBytes;

  int get kdfPhaseBytes =>
      retainedInputBytes + payloadBytes + kdfWorkingMemoryBytes + reserveBytes;

  int get totalBytes => math.max(mediaPhaseBytes, kdfPhaseBytes);
}

/// Header-only resource estimate used before decoding or KDF work starts.
class ToolboxContentMediaExtractionEstimate {
  const ToolboxContentMediaExtractionEstimate({
    required this.format,
    required this.mediaBytes,
    required this.workingSetBytes,
    required this.codecBytes,
    this.imageWidth,
    this.imageHeight,
  });

  final ToolboxContentMediaFormat format;
  final int mediaBytes;
  final int workingSetBytes;
  final int codecBytes;
  final int? imageWidth;
  final int? imageHeight;
}

class ToolboxContentMediaEncodeResult {
  const ToolboxContentMediaEncodeResult({
    required this.format,
    required this.bytes,
    required this.fileName,
    required this.envelopeBytes,
    required this.envelopeSha256,
    required this.outputSha256,
    required this.plainBytes,
    required this.cipherPreview,
    this.imageWidth,
    this.imageHeight,
    this.sampleRate,
    this.duration,
  });

  final ToolboxContentMediaFormat format;
  final Uint8List bytes;
  final String fileName;
  final Uint8List envelopeBytes;
  final String envelopeSha256;
  final String outputSha256;
  final int plainBytes;
  final String cipherPreview;
  final int? imageWidth;
  final int? imageHeight;
  final int? sampleRate;
  final Duration? duration;
}

class ToolboxContentMediaDecodeResult {
  const ToolboxContentMediaDecodeResult({
    required this.format,
    required this.plainBytes,
    required this.envelopeBytes,
    required this.envelopeSha256,
    required this.mediaBytes,
    required this.algorithm,
    required this.strength,
    required this.cipherPreview,
    this.fileName,
    this.mediaType,
  });

  final ToolboxContentMediaFormat format;
  final Uint8List plainBytes;
  final Uint8List envelopeBytes;
  final String envelopeSha256;
  final int mediaBytes;
  final ToolboxCryptoAlgorithm algorithm;
  final ToolboxCryptoStrength strength;
  final String cipherPreview;
  final String? fileName;
  final String? mediaType;
}

/// Bounded output of the codec-only media inspection/extraction phase.
class ToolboxContentMediaDecodeDescriptor {
  const ToolboxContentMediaDecodeDescriptor({
    required this.format,
    required this.mediaBytes,
    required this.envelopeBytes,
    required this.envelopeSha256,
    required this.kdfMemoryKib,
    required this.kdfIterations,
    required this.kdfParallelism,
    required this.kdfMemoryBytes,
    required this.stageOneWorkingSetBytes,
    required this.stageOneCodecBytes,
    this.imageWidth,
    this.imageHeight,
  });

  final ToolboxContentMediaFormat format;
  final int mediaBytes;
  final Uint8List envelopeBytes;
  final String envelopeSha256;
  final int kdfMemoryKib;
  final int kdfIterations;
  final int kdfParallelism;
  final int kdfMemoryBytes;
  final int stageOneWorkingSetBytes;
  final int stageOneCodecBytes;
  final int? imageWidth;
  final int? imageHeight;
}

class ToolboxContentMediaAttemptPolicy {
  const ToolboxContentMediaAttemptPolicy({
    required this.maxDecrypts,
    required this.maxErrors,
    required this.successfulDecrypts,
    required this.failedAttempts,
  });

  final int maxDecrypts;
  final int maxErrors;
  final int successfulDecrypts;
  final int failedAttempts;

  bool get blocksBeforeDecrypt =>
      maxDecrypts > 0 && successfulDecrypts >= maxDecrypts;

  bool get clearsAfterDecryptSuccess =>
      maxDecrypts > 0 && successfulDecrypts + 1 >= maxDecrypts;

  bool get clearsAfterDecryptFailure =>
      maxErrors > 0 && failedAttempts + 1 >= maxErrors;
}

enum ToolboxContentMediaHeapClearResult {
  nothingToClear,
  cleared,
  skippedOversized,
}

/// Bounded, best-effort clearing for uniquely owned small Dart heap buffers.
class ToolboxContentMediaSecureWiper {
  const ToolboxContentMediaSecureWiper._();

  static const int maxSynchronousZeroFillBytes = 1024 * 1024;

  static ToolboxContentMediaHeapClearResult clearSmallBuffer(
    Uint8List? bytes, {
    int maximumBytes = maxSynchronousZeroFillBytes,
    void Function(Uint8List bytes)? zeroFillForTesting,
  }) {
    if (maximumBytes < 0 || maximumBytes > maxSynchronousZeroFillBytes) {
      throw ArgumentError.value(
        maximumBytes,
        'maximumBytes',
        'must stay within the synchronous Content Media clearing budget',
      );
    }
    if (bytes == null || bytes.isEmpty) {
      return ToolboxContentMediaHeapClearResult.nothingToClear;
    }
    if (bytes.length > maximumBytes) {
      return ToolboxContentMediaHeapClearResult.skippedOversized;
    }
    (zeroFillForTesting ?? _zeroFill)(bytes);
    return ToolboxContentMediaHeapClearResult.cleared;
  }

  static void _zeroFill(Uint8List bytes) {
    wipeSensitiveListBestEffort(bytes);
  }
}
