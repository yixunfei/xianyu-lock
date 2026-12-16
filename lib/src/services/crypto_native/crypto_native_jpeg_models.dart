import 'dart:typed_data';

import 'crypto_native_models.dart';

enum CryptoNativeJpegProcess {
  baseline(1),
  progressive(2);

  const CryptoNativeJpegProcess(this.nativeId);

  factory CryptoNativeJpegProcess.fromNativeId(int id) => switch (id) {
    1 => baseline,
    2 => progressive,
    _ => throw ArgumentError.value(id, 'id', 'Unknown JPEG process.'),
  };

  final int nativeId;
}

enum CryptoNativeJpegSubsampling {
  grayscale(1),
  yuv444(2),
  yuv422(3),
  yuv420(4);

  const CryptoNativeJpegSubsampling(this.nativeId);

  factory CryptoNativeJpegSubsampling.fromNativeId(int id) => switch (id) {
    1 => grayscale,
    2 => yuv444,
    3 => yuv422,
    4 => yuv420,
    _ => throw ArgumentError.value(id, 'id', 'Unknown JPEG subsampling.'),
  };

  final int nativeId;
}

final class CryptoNativeJpegProbeFacts {
  CryptoNativeJpegProbeFacts({
    required this.width,
    required this.height,
    required this.componentCount,
    required this.process,
    required this.subsampling,
    required this.markerCount,
    required this.scanCount,
    required this.quantizationTableCount,
    required this.metadataMarkerCount,
    required this.hasJfif,
    required this.estimatedBlockCount,
    required this.estimatedCoefficientBytes,
  }) {
    if (width <= 0 ||
        height <= 0 ||
        !const <int>{1, 3}.contains(componentCount) ||
        markerCount <= 0 ||
        scanCount <= 0 ||
        quantizationTableCount <= 0 ||
        quantizationTableCount > 4 ||
        metadataMarkerCount < 0 ||
        estimatedBlockCount <= 0 ||
        estimatedCoefficientBytes != estimatedBlockCount * 64 * 2 ||
        (subsampling == CryptoNativeJpegSubsampling.grayscale) !=
            (componentCount == 1)) {
      throw ArgumentError('Native JPEG probe facts are inconsistent.');
    }
  }

  final int width;
  final int height;
  final int componentCount;
  final CryptoNativeJpegProcess process;
  final CryptoNativeJpegSubsampling subsampling;
  final int markerCount;
  final int scanCount;
  final int quantizationTableCount;
  final int metadataMarkerCount;
  final bool hasJfif;
  final int estimatedBlockCount;
  final int estimatedCoefficientBytes;
}

final class CryptoNativeJpegCapacityFacts {
  CryptoNativeJpegCapacityFacts({
    required this.totalBlockCount,
    required this.lumaBlockCount,
    required this.nonzeroAcCount,
    required this.lumaNonzeroAcCount,
    required this.lumaShrinkageSafeAcCount,
  }) {
    if (totalBlockCount <= 0 ||
        lumaBlockCount <= 0 ||
        lumaBlockCount > totalBlockCount ||
        nonzeroAcCount < 0 ||
        lumaNonzeroAcCount < 0 ||
        lumaNonzeroAcCount > nonzeroAcCount ||
        lumaShrinkageSafeAcCount < 0 ||
        lumaShrinkageSafeAcCount > lumaNonzeroAcCount) {
      throw ArgumentError('Native JPEG capacity facts are inconsistent.');
    }
  }

  final int totalBlockCount;
  final int lumaBlockCount;
  final int nonzeroAcCount;
  final int lumaNonzeroAcCount;
  final int lumaShrinkageSafeAcCount;
}

final class CryptoNativeJpegCandidateFacts {
  CryptoNativeJpegCandidateFacts({
    required this.rawPairStableCount,
    required this.texturedCandidateCount,
    required this.texturedBlockCount,
    required this.textureThresholdBucket,
    required this.maximumOccupancyBasisPoints,
    required this.orderedCandidateLimit,
  }) {
    if (rawPairStableCount <= 0 ||
        texturedCandidateCount <= 0 ||
        texturedCandidateCount > rawPairStableCount ||
        texturedBlockCount <= 0 ||
        textureThresholdBucket < 0 ||
        textureThresholdBucket > 63 ||
        maximumOccupancyBasisPoints != 1500 ||
        orderedCandidateLimit !=
            (texturedCandidateCount * maximumOccupancyBasisPoints) ~/ 10000 ||
        orderedCandidateLimit <= 0) {
      throw ArgumentError('Native JPEG candidate facts are inconsistent.');
    }
  }

  final int rawPairStableCount;
  final int texturedCandidateCount;
  final int texturedBlockCount;
  final int textureThresholdBucket;
  final int maximumOccupancyBasisPoints;
  final int orderedCandidateLimit;
}

final class CryptoNativeJpegProtocolFacts {
  CryptoNativeJpegProtocolFacts({
    required this.texturedCandidateCount,
    required this.orderedCandidateLimit,
    required this.locatorSupported,
    required this.locatorPositionCount,
    required this.payloadCandidateLimit,
    required this.payloadCapacityBits,
    required this.payloadCapacityBytes,
  }) {
    final expectedPayloadLimit = locatorSupported
        ? orderedCandidateLimit - locatorPositionCount
        : 0;
    if (texturedCandidateCount < 0 ||
        orderedCandidateLimit < 0 ||
        orderedCandidateLimit > texturedCandidateCount ||
        locatorPositionCount != 434 ||
        payloadCandidateLimit != expectedPayloadLimit ||
        payloadCandidateLimit < 0 ||
        payloadCapacityBits != (payloadCandidateLimit ~/ 7) * 3 ||
        payloadCapacityBytes != payloadCapacityBits ~/ 8 ||
        (locatorSupported && orderedCandidateLimit < locatorPositionCount)) {
      throw ArgumentError('Native JPEG protocol facts are inconsistent.');
    }
  }

  final int texturedCandidateCount;
  final int orderedCandidateLimit;
  final bool locatorSupported;
  final int locatorPositionCount;
  final int payloadCandidateLimit;
  final int payloadCapacityBits;
  final int payloadCapacityBytes;
}

final class CryptoNativeJpegEmbedResult {
  CryptoNativeJpegEmbedResult({
    required this.bytes,
    required this.locatorBits,
    required this.payloadBits,
    required this.locatorModifiedCoefficients,
    required this.payloadModifiedCoefficients,
    required this.protection,
  }) {
    if (bytes.isEmpty ||
        locatorBits != 184 ||
        payloadBits <= 0 ||
        locatorModifiedCoefficients < 0 ||
        locatorModifiedCoefficients > (locatorBits + 2) ~/ 3 ||
        payloadModifiedCoefficients < 0 ||
        payloadModifiedCoefficients > (payloadBits + 2) ~/ 3) {
      throw ArgumentError('Native JPEG embed result is inconsistent.');
    }
  }

  final Uint8List bytes;
  final int locatorBits;
  final int payloadBits;
  final int locatorModifiedCoefficients;
  final int payloadModifiedCoefficients;
  final CryptoNativeMemoryProtection protection;
}

final class CryptoNativeJpegPayloadResult {
  CryptoNativeJpegPayloadResult({
    required this.bytes,
    required this.protection,
  }) {
    if (bytes.length < 26) {
      throw ArgumentError('Native JPEG payload result is inconsistent.');
    }
  }

  final Uint8List bytes;
  final CryptoNativeMemoryProtection protection;
}

abstract interface class CryptoNativeJpegCandidateSession {
  int get length;

  CryptoNativeJpegCandidateFacts get facts;

  CryptoNativeMemoryProtection get protection;

  /// Returns packed coordinates: `blockIndex * 64 + zigzagCoefficientIndex`.
  Uint32List readBatch({required int start, int maximumPositions = 4096});

  void dispose();
}
