import 'dart:typed_data';

import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavG711Normalizer {
  static const int capability = 1 << 33;
  static const int nativeScratchBytes = 1536 * 1024;

  static bool get isSupported => false;

  static CryptoNativeWavConversionStats convertToPcm16({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required CryptoNativeWavG711Codec codec,
    required Uint8List output,
    required int outputOffset,
  }) {
    throw UnsupportedError('Native G.711 WAV normalization is unavailable.');
  }
}
