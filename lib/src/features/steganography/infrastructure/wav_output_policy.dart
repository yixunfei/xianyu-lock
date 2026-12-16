import '../domain/steganography_wav_models.dart';

/// One output rule shared by WAV probing, writing, and postcondition checks.
final class SteganographyWavOutputPolicy {
  factory SteganographyWavOutputPolicy.fromDescriptor(
    SteganographyWavInputDescriptor descriptor,
  ) {
    final normalizesInput = descriptor.requiresPcm16Normalization;
    final outputBitsPerSample = descriptor.outputBitsPerSample;
    if (normalizesInput
        ? outputBitsPerSample != 16
        : !_pcmBits.contains(outputBitsPerSample)) {
      throw ArgumentError('WAV output bit-depth policy is invalid.');
    }
    return SteganographyWavOutputPolicy._(
      sourceCodecId: descriptor.codecId,
      sourceBitsPerSample: descriptor.bitsPerSample,
      outputBitsPerSample: outputBitsPerSample,
      normalizesInput: normalizesInput,
    );
  }

  const SteganographyWavOutputPolicy._({
    required this.sourceCodecId,
    required this.sourceBitsPerSample,
    required this.outputBitsPerSample,
    required this.normalizesInput,
  });

  static const int canonicalPcm16HeaderBytes = 44;
  static const Set<int> _pcmBits = <int>{8, 16, 24, 32};

  final SteganographyWavCodecId sourceCodecId;
  final int sourceBitsPerSample;
  final int outputBitsPerSample;
  final bool normalizesInput;

  bool get lossy => normalizesInput;

  String get encodingLabel => normalizesInput
      ? 'WAV/PCM16 from ${sourceCodecId.value}'
      : 'WAV/PCM$outputBitsPerSample';

  String get carrierLabel => normalizesInput
      ? 'WAV/PCM16 normalized from ${sourceCodecId.value}'
      : 'WAV/PCM $outputBitsPerSample-bit';

  bool matchesCanonicalNormalizedOutput({
    required SteganographyWavInputDescriptor source,
    required SteganographyWavInputDescriptor output,
  }) {
    return normalizesInput &&
        source.codecId == sourceCodecId &&
        source.bitsPerSample == sourceBitsPerSample &&
        output.codecId == SteganographyWavCodecId.pcm &&
        !output.extensible &&
        output.bitsPerSample == outputBitsPerSample &&
        output.channels == source.channels &&
        output.sampleRate == source.sampleRate &&
        output.decodedFrames == source.decodedFrames &&
        output.dataOffset == canonicalPcm16HeaderBytes &&
        output.dataLength == source.decodedPcm16Bytes &&
        output.chunkCount == 2;
  }
}
