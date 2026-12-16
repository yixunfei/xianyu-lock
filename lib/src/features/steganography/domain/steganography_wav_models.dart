/// Open identifier for an admitted WAVE format or extensible subformat.
final class SteganographyWavCodecId {
  const SteganographyWavCodecId(this.value)
    : assert(value.length > 0 && value.length <= 64);

  static const pcm = SteganographyWavCodecId('wav-pcm');
  static const ieeeFloat = SteganographyWavCodecId('wav-ieee-float');
  static const aLaw = SteganographyWavCodecId('wav-a-law');
  static const muLaw = SteganographyWavCodecId('wav-mu-law');
  static const imaAdpcm = SteganographyWavCodecId('wav-ima-adpcm');
  static const microsoftAdpcm = SteganographyWavCodecId('wav-ms-adpcm');

  final String value;

  @override
  bool operator ==(Object other) {
    return other is SteganographyWavCodecId && other.value == value;
  }

  @override
  int get hashCode => value.hashCode;

  @override
  String toString() => value;
}

/// One signed Q8 predictor pair declared by a Microsoft ADPCM format.
final class SteganographyWavMsAdpcmCoefficient {
  SteganographyWavMsAdpcmCoefficient({
    required this.first,
    required this.second,
  }) {
    if (first < -0x8000 ||
        first > 0x7fff ||
        second < -0x8000 ||
        second > 0x7fff) {
      throw ArgumentError('Microsoft ADPCM coefficient is outside int16.');
    }
  }

  final int first;
  final int second;
}

/// Strict RIFF/WAVE admission result produced without decoded-output allocation.
///
/// [decodedFrames] counts samples per channel. [decodedPcm16Bytes] is the
/// bounded normalization size used before a decoder may allocate output.
final class SteganographyWavInputDescriptor {
  SteganographyWavInputDescriptor({
    required this.carrierBytes,
    required this.containerFormatTag,
    required this.effectiveFormatTag,
    required this.codecId,
    required this.extensible,
    required this.channels,
    required this.sampleRate,
    required this.byteRate,
    required this.blockAlign,
    required this.bitsPerSample,
    required this.validBitsPerSample,
    required this.channelMask,
    required this.samplesPerBlock,
    required this.coefficientCount,
    required List<SteganographyWavMsAdpcmCoefficient>?
    microsoftAdpcmCoefficients,
    required this.factSampleFrames,
    required this.dataOffset,
    required this.dataLength,
    required this.decodedFrames,
    required this.decodedPcm16Bytes,
    required this.chunkCount,
  }) : microsoftAdpcmCoefficients = microsoftAdpcmCoefficients == null
           ? null
           : List<SteganographyWavMsAdpcmCoefficient>.unmodifiable(
               microsoftAdpcmCoefficients,
             ) {
    if (carrierBytes <= 0 ||
        containerFormatTag < 0 ||
        containerFormatTag > 0xffff ||
        effectiveFormatTag < 0 ||
        effectiveFormatTag > 0xffff ||
        channels <= 0 ||
        sampleRate <= 0 ||
        byteRate <= 0 ||
        blockAlign <= 0 ||
        bitsPerSample <= 0 ||
        (extensible ? channelMask == null : channelMask != null) ||
        (channelMask != null &&
            (channelMask! < 0 || channelMask! > 0xffffffff)) ||
        dataOffset < 0 ||
        dataLength <= 0 ||
        decodedFrames <= 0 ||
        decodedPcm16Bytes <= 0 ||
        chunkCount <= 0) {
      throw ArgumentError('WAV input descriptor is invalid.');
    }
    final precisionCodec =
        codecId == SteganographyWavCodecId.pcm ||
        codecId == SteganographyWavCodecId.ieeeFloat;
    if (extensible && precisionCodec
        ? validBitsPerSample == null || validBitsPerSample! <= 0
        : validBitsPerSample != null) {
      throw ArgumentError('WAV extensible precision is invalid.');
    }
    final blockCodec =
        codecId == SteganographyWavCodecId.imaAdpcm ||
        codecId == SteganographyWavCodecId.microsoftAdpcm;
    if (blockCodec
        ? samplesPerBlock == null || samplesPerBlock! <= 0
        : samplesPerBlock != null) {
      throw ArgumentError('WAV block sample count is invalid.');
    }
    final coefficients = this.microsoftAdpcmCoefficients;
    final declaredCoefficientCount = coefficientCount;
    if (codecId == SteganographyWavCodecId.microsoftAdpcm) {
      if (declaredCoefficientCount == null ||
          declaredCoefficientCount <= 0 ||
          coefficients == null ||
          coefficients.length != declaredCoefficientCount) {
        throw ArgumentError('Microsoft ADPCM coefficients are invalid.');
      }
    } else if (coefficientCount != null || coefficients != null) {
      throw ArgumentError('Unexpected Microsoft ADPCM coefficients.');
    }
  }

  final int carrierBytes;
  final int containerFormatTag;
  final int effectiveFormatTag;
  final SteganographyWavCodecId codecId;
  final bool extensible;
  final int channels;
  final int sampleRate;
  final int byteRate;
  final int blockAlign;
  final int bitsPerSample;
  final int? validBitsPerSample;
  final int? channelMask;
  final int? samplesPerBlock;
  final int? coefficientCount;
  final List<SteganographyWavMsAdpcmCoefficient>? microsoftAdpcmCoefficients;
  final int? factSampleFrames;
  final int dataOffset;
  final int dataLength;
  final int decodedFrames;
  final int decodedPcm16Bytes;
  final int chunkCount;

  bool get requiresPcm16Normalization => codecId != SteganographyWavCodecId.pcm;

  int get outputBitsPerSample =>
      requiresPcm16Normalization ? 16 : bitsPerSample;
}
