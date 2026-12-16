import 'dart:typed_data';

import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavMsAdpcmNormalizer {
  static const int capability = 1 << 35;
  static const int nativeScratchBytes = (2560 * 1024) + 128;

  static bool get isSupported => false;

  static CryptoNativeWavConversionStats convertToPcm16({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int channels,
    required int blockAlign,
    required int samplesPerBlock,
    required int decodedFrames,
    required List<int> coefficients,
    required Uint8List output,
    required int outputOffset,
  }) {
    throw UnsupportedError(
      'Native Microsoft ADPCM WAV normalization requires dart:ffi.',
    );
  }
}
