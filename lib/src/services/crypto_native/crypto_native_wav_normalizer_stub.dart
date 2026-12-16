import 'dart:typed_data';

import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavNormalizer {
  static const int capability = 1 << 32;
  static const int nativeScratchBytes = (1536 * 1024) + 16;

  static bool get isSupported => false;

  static CryptoNativeWavConversionStats convertFloatToPcm16({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int bitsPerSample,
    required Uint8List output,
    required int outputOffset,
  }) {
    throw UnsupportedError('Native WAV normalization is unavailable.');
  }
}
