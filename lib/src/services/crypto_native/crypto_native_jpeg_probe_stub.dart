import 'dart:typed_data';

import 'crypto_native_jpeg_models.dart';
import 'crypto_native_models.dart';

export 'crypto_native_jpeg_models.dart';

abstract final class CryptoNativeJpegProbe {
  static const int probeCapability = 1 << 36;
  static const int codecCapability = 1 << 37;
  static const int maximumInputBytes = 128 * 1024 * 1024;
  static const int locatorDescriptorBytes = 23;
  static const int minimumPayloadBlockBytes = 26;

  static bool get isSupported => false;

  static bool get isCodecSupported => false;

  static CryptoNativeJpegProbeFacts probe(Uint8List input) {
    throw UnsupportedError('Native JPEG probe is unavailable.');
  }

  static CryptoNativeJpegCapacityFacts scanCoefficientCapacity(
    Uint8List input,
  ) {
    throw UnsupportedError('Native JPEG capacity scan is unavailable.');
  }

  static CryptoNativeJpegCandidateSession createCandidateSession({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
  }) {
    throw UnsupportedError('Native JPEG candidate selection is unavailable.');
  }

  static CryptoNativeJpegProtocolFacts scanProtocolCapacity(Uint8List input) {
    throw UnsupportedError('Native JPEG coefficient codec is unavailable.');
  }

  static CryptoNativeJpegEmbedResult embedSingle({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
    required Uint8List locatorDescriptor,
    required Uint8List payloadBlock,
    int maximumOutputBytes = maximumInputBytes,
  }) {
    throw UnsupportedError('Native JPEG coefficient codec is unavailable.');
  }

  static Uint8List extractLocator(Uint8List input) {
    throw UnsupportedError('Native JPEG coefficient codec is unavailable.');
  }

  static CryptoNativeJpegPayloadResult extractPayloadBlock({
    required Uint8List input,
    required CryptoNativeKeyHandle key,
    int maximumOutputBytes = maximumInputBytes,
  }) {
    throw UnsupportedError('Native JPEG coefficient codec is unavailable.');
  }
}
