enum CryptoNativeWavG711Codec {
  aLaw(1),
  muLaw(2);

  const CryptoNativeWavG711Codec(this.nativeId);

  final int nativeId;
}

final class CryptoNativeWavConversionStats {
  CryptoNativeWavConversionStats({
    required this.convertedSamples,
    required this.nonFiniteSamples,
    required this.clippedSamples,
  }) {
    if (convertedSamples <= 0 ||
        nonFiniteSamples < 0 ||
        clippedSamples < 0 ||
        nonFiniteSamples > convertedSamples ||
        clippedSamples > convertedSamples) {
      throw ArgumentError('Native WAV conversion statistics are invalid.');
    }
  }

  final int convertedSamples;
  final int nonFiniteSamples;
  final int clippedSamples;
}
