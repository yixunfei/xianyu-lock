import 'dart:typed_data';

import 'package:meta/meta.dart';

@internal
class ContentMediaImageDimensions {
  const ContentMediaImageDimensions({
    required this.width,
    required this.height,
  });

  final int width;
  final int height;
}

@internal
class ContentMediaEncryptedEnvelope {
  const ContentMediaEncryptedEnvelope({
    required this.envelopeBytes,
    required this.plainBytes,
    required this.cipherPreview,
  });

  final Uint8List envelopeBytes;
  final int plainBytes;
  final String cipherPreview;
}

@internal
class ContentMediaWavInfo {
  const ContentMediaWavInfo({
    required this.dataOffset,
    required this.dataLength,
    required this.bytesPerSample,
  });

  final int dataOffset;
  final int dataLength;
  final int bytesPerSample;

  int get sampleCount => dataLength ~/ bytesPerSample;
}
