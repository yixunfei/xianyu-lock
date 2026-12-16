import '../domain/text_steganography_models.dart';

/// Opaque protected UTF-8 payload owned outside ordinary Dart memory.
///
/// Implementations may expose public length metadata, but must not add a
/// plaintext or byte-copy operation.
abstract interface class TextSteganographyPayloadHandle {
  int get utf8Length;

  int get protectionCode;

  TextSteganographyPayloadHandle duplicate();

  void dispose();
}

/// Stable native failure projected across the infrastructure boundary.
final class TextSteganographyNativeException implements Exception {
  const TextSteganographyNativeException({
    required this.operation,
    required this.code,
  });

  final String operation;
  final int code;

  @override
  String toString() =>
      'Native text steganography $operation failed (code $code).';
}

final class TextSteganographyDecodeResult {
  TextSteganographyDecodeResult({
    required this.payload,
    required this.bucket,
    required this.requiredCarriers,
    this.profile = TextSteganographyProfileId.technicalStatus,
  }) {
    if (requiredCarriers < 0 ||
        profile.transportFormat == TextSteganographyTransportFormat.cvf1 &&
            requiredCarriers != bucket.requiredCarriers ||
        payload.utf8Length > profile.maximumPayload(bucket)) {
      throw ArgumentError(
        'Native text-steganography decode facts are invalid.',
      );
    }
  }

  final TextSteganographyPayloadHandle payload;
  final TextSteganographyBucket bucket;
  final int requiredCarriers;
  final TextSteganographyProfileId profile;
}

abstract interface class TextSteganographySession {
  TextSteganographyEncodeResult encode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  });

  TextSteganographyDecodeResult decode(List<String> carriers);

  TextSteganographyEncodeJob startEncode({
    required List<String> carriers,
    required TextSteganographyPayloadHandle payload,
    TextSteganographyBucket? bucket,
  });

  TextSteganographyDecodeJob startDecode(List<String> carriers);

  void dispose();
}

abstract interface class TextSteganographyJob {
  TextSteganographyJobSnapshot poll();

  bool cancel();

  void dispose();
}

abstract interface class TextSteganographyEncodeJob
    implements TextSteganographyJob {
  TextSteganographyEncodeResult consume();
}

abstract interface class TextSteganographyDecodeJob
    implements TextSteganographyJob {
  TextSteganographyDecodeResult consume();
}
