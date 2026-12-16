import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/crypto_native/crypto_native_wav_g711_normalizer.dart';
import '../../../services/crypto_native/crypto_native_wav_ima_adpcm_normalizer.dart';
import '../../../services/crypto_native/crypto_native_wav_ms_adpcm_normalizer.dart';
import '../../../services/crypto_native/crypto_native_wav_normalizer.dart';
import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_wav_models.dart';
import 'wav_input_inspector.dart';
import 'wav_output_policy.dart';

final class SteganographyWavSampleDecodeReport {
  SteganographyWavSampleDecodeReport({
    required this.convertedSamples,
    required this.nonFiniteSamples,
    required this.clippedSamples,
  }) {
    if (convertedSamples <= 0 ||
        nonFiniteSamples < 0 ||
        clippedSamples < 0 ||
        nonFiniteSamples > convertedSamples ||
        clippedSamples > convertedSamples) {
      throw ArgumentError('WAV sample decode report is invalid.');
    }
  }

  final int convertedSamples;
  final int nonFiniteSamples;
  final int clippedSamples;
}

final class SteganographyWavNormalizationResult {
  SteganographyWavNormalizationResult({
    required this.bytes,
    required this.source,
    required this.output,
    required this.decodeReport,
  }) {
    if (source.codecId == SteganographyWavCodecId.pcm ||
        output.codecId != SteganographyWavCodecId.pcm ||
        output.bitsPerSample != 16 ||
        bytes.length != output.carrierBytes ||
        source.channels != output.channels ||
        source.sampleRate != output.sampleRate ||
        source.decodedFrames != output.decodedFrames ||
        decodeReport.convertedSamples !=
            source.decodedFrames * source.channels) {
      throw ArgumentError('WAV normalization result is inconsistent.');
    }
  }

  final Uint8List bytes;
  final SteganographyWavInputDescriptor source;
  final SteganographyWavInputDescriptor output;
  final SteganographyWavSampleDecodeReport decodeReport;
}

abstract interface class SteganographyWavPcm16SampleDecoder {
  SteganographyWavCodecId get codecId;

  bool get isSupported;

  int get nativeScratchBytes;

  SteganographyWavSampleDecodeReport decode({
    required Uint8List source,
    required SteganographyWavInputDescriptor descriptor,
    required Uint8List output,
    required int outputOffset,
  });
}

/// Converts admitted non-PCM WAVE inputs to a canonical PCM16 RIFF/WAVE file.
///
/// Decoder strategies only fill the already bounded data region. Container
/// writing, metadata removal, postcondition inspection, and failure cleanup
/// remain centralized so later codecs cannot bypass the same safety boundary.
final class SteganographyWavPcm16Normalizer {
  SteganographyWavPcm16Normalizer({
    this._inspector = const SteganographyWavInputInspector(),
    Iterable<SteganographyWavPcm16SampleDecoder> decoders =
        const <SteganographyWavPcm16SampleDecoder>[
          SteganographyIeeeFloatWavDecoder(),
          SteganographyALawWavDecoder(),
          SteganographyMuLawWavDecoder(),
          SteganographyImaAdpcmWavDecoder(),
          SteganographyMicrosoftAdpcmWavDecoder(),
        ],
  }) : _decoders = _indexDecoders(decoders);

  static const int pcm16HeaderBytes =
      SteganographyWavOutputPolicy.canonicalPcm16HeaderBytes;
  static final List<int> _riffMagic = ascii.encode('RIFF');
  static final List<int> _waveMagic = ascii.encode('WAVE');
  static final List<int> _formatMagic = ascii.encode('fmt ');
  static final List<int> _dataMagic = ascii.encode('data');

  final SteganographyWavInputInspector _inspector;
  final Map<SteganographyWavCodecId, SteganographyWavPcm16SampleDecoder>
  _decoders;

  bool canNormalize(SteganographyWavCodecId codecId) {
    return _decoders[codecId]?.isSupported ?? false;
  }

  int nativeScratchBytesFor(SteganographyWavCodecId codecId) {
    final decoder = _decoders[codecId];
    return decoder != null && decoder.isSupported
        ? decoder.nativeScratchBytes
        : 0;
  }

  Set<SteganographyWavCodecId> get supportedCodecIds {
    return Set<SteganographyWavCodecId>.unmodifiable(
      _decoders.entries
          .where((entry) => entry.value.isSupported)
          .map((entry) => entry.key),
    );
  }

  SteganographyWavNormalizationResult normalize(
    Uint8List source, {
    int maxChunkScanCount = SteganographyLimits.maxWavChunkScanCount,
    int maxOutputBytes = SteganographyLimits.maxTailCarrierBytes,
  }) {
    if (maxOutputBytes <= pcm16HeaderBytes) {
      throw const ToolboxSteganographyException(
        'Normalized WAV exceeds its resource budget.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final effectiveOutputLimit =
        maxOutputBytes < SteganographyLimits.maxTailCarrierBytes
        ? maxOutputBytes
        : SteganographyLimits.maxTailCarrierBytes;
    final descriptor = _inspector.inspect(
      source,
      maxChunkScanCount: maxChunkScanCount,
      maxDecodedBytes: effectiveOutputLimit - pcm16HeaderBytes,
    );
    return normalizeInspected(
      source,
      descriptor,
      maxOutputBytes: effectiveOutputLimit,
    );
  }

  /// Normalizes a descriptor produced by the strict inspector for [source].
  /// Callers retain responsibility for keeping the descriptor and bytes in the
  /// same synchronous operation; postconditions are inspected independently.
  SteganographyWavNormalizationResult normalizeInspected(
    Uint8List source,
    SteganographyWavInputDescriptor descriptor, {
    int maxOutputBytes = SteganographyLimits.maxTailCarrierBytes,
  }) {
    final effectiveOutputLimit =
        maxOutputBytes < SteganographyLimits.maxTailCarrierBytes
        ? maxOutputBytes
        : SteganographyLimits.maxTailCarrierBytes;
    if (descriptor.carrierBytes != source.length ||
        effectiveOutputLimit <= pcm16HeaderBytes ||
        descriptor.decodedPcm16Bytes >
            effectiveOutputLimit - pcm16HeaderBytes) {
      throw const ToolboxSteganographyException(
        'Normalized WAV exceeds its resource budget.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    final decoder = _decoders[descriptor.codecId];
    if (decoder == null || !decoder.isSupported) {
      throw const ToolboxSteganographyException(
        'WAV decoder is unavailable.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    final output = Uint8List(pcm16HeaderBytes + descriptor.decodedPcm16Bytes);
    try {
      _writePcm16Header(output, descriptor);
      final report = decoder.decode(
        source: source,
        descriptor: descriptor,
        output: output,
        outputOffset: pcm16HeaderBytes,
      );
      final outputDescriptor = _inspectOutput(
        output,
        descriptor,
        SteganographyLimits.maxWavChunkScanCount,
        effectiveOutputLimit,
      );
      return SteganographyWavNormalizationResult(
        bytes: output,
        source: descriptor,
        output: outputDescriptor,
        decodeReport: report,
      );
    } catch (_) {
      wipeSensitiveListBestEffort(output);
      rethrow;
    }
  }

  SteganographyWavInputDescriptor _inspectOutput(
    Uint8List bytes,
    SteganographyWavInputDescriptor source,
    int maxChunkScanCount,
    int maxOutputBytes,
  ) {
    final output = _inspector.inspect(
      bytes,
      maxChunkScanCount: maxChunkScanCount,
      maxDecodedBytes: maxOutputBytes - pcm16HeaderBytes,
    );
    final policy = SteganographyWavOutputPolicy.fromDescriptor(source);
    if (!policy.matchesCanonicalNormalizedOutput(
      source: source,
      output: output,
    )) {
      throw const ToolboxSteganographyException(
        'Normalized WAV failed structural verification.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return output;
  }

  static void _writePcm16Header(
    Uint8List output,
    SteganographyWavInputDescriptor source,
  ) {
    output.setRange(0, 4, _riffMagic);
    output.setRange(8, 12, _waveMagic);
    output.setRange(12, 16, _formatMagic);
    output.setRange(36, 40, _dataMagic);
    final header = ByteData.sublistView(output);
    final blockAlign = source.channels * 2;
    header.setUint32(4, output.length - 8, Endian.little);
    header.setUint32(16, 16, Endian.little);
    header.setUint16(20, 1, Endian.little);
    header.setUint16(22, source.channels, Endian.little);
    header.setUint32(24, source.sampleRate, Endian.little);
    header.setUint32(28, source.sampleRate * blockAlign, Endian.little);
    header.setUint16(32, blockAlign, Endian.little);
    header.setUint16(34, 16, Endian.little);
    header.setUint32(40, source.decodedPcm16Bytes, Endian.little);
  }
}

final class SteganographyIeeeFloatWavDecoder
    implements SteganographyWavPcm16SampleDecoder {
  const SteganographyIeeeFloatWavDecoder();

  @override
  SteganographyWavCodecId get codecId => SteganographyWavCodecId.ieeeFloat;

  @override
  bool get isSupported => CryptoNativeWavNormalizer.isSupported;

  @override
  int get nativeScratchBytes => CryptoNativeWavNormalizer.nativeScratchBytes;

  @override
  SteganographyWavSampleDecodeReport decode({
    required Uint8List source,
    required SteganographyWavInputDescriptor descriptor,
    required Uint8List output,
    required int outputOffset,
  }) {
    if (descriptor.codecId != codecId ||
        !<int>{32, 64}.contains(descriptor.bitsPerSample)) {
      throw ArgumentError('IEEE float WAV descriptor is invalid.');
    }
    final result = CryptoNativeWavNormalizer.convertFloatToPcm16(
      source: source,
      sourceOffset: descriptor.dataOffset,
      sourceLength: descriptor.dataLength,
      bitsPerSample: descriptor.bitsPerSample,
      output: output,
      outputOffset: outputOffset,
    );
    return SteganographyWavSampleDecodeReport(
      convertedSamples: result.convertedSamples,
      nonFiniteSamples: result.nonFiniteSamples,
      clippedSamples: result.clippedSamples,
    );
  }
}

final class SteganographyALawWavDecoder extends _SteganographyG711WavDecoder {
  const SteganographyALawWavDecoder()
    : super(
        codecId: SteganographyWavCodecId.aLaw,
        nativeCodec: CryptoNativeWavG711Codec.aLaw,
      );
}

final class SteganographyMuLawWavDecoder extends _SteganographyG711WavDecoder {
  const SteganographyMuLawWavDecoder()
    : super(
        codecId: SteganographyWavCodecId.muLaw,
        nativeCodec: CryptoNativeWavG711Codec.muLaw,
      );
}

abstract base class _SteganographyG711WavDecoder
    implements SteganographyWavPcm16SampleDecoder {
  const _SteganographyG711WavDecoder({
    required this.codecId,
    required this.nativeCodec,
  });

  @override
  final SteganographyWavCodecId codecId;
  final CryptoNativeWavG711Codec nativeCodec;

  @override
  bool get isSupported => CryptoNativeWavG711Normalizer.isSupported;

  @override
  int get nativeScratchBytes =>
      CryptoNativeWavG711Normalizer.nativeScratchBytes;

  @override
  SteganographyWavSampleDecodeReport decode({
    required Uint8List source,
    required SteganographyWavInputDescriptor descriptor,
    required Uint8List output,
    required int outputOffset,
  }) {
    if (descriptor.codecId != codecId || descriptor.bitsPerSample != 8) {
      throw ArgumentError('G.711 WAV descriptor is invalid.');
    }
    final result = CryptoNativeWavG711Normalizer.convertToPcm16(
      source: source,
      sourceOffset: descriptor.dataOffset,
      sourceLength: descriptor.dataLength,
      codec: nativeCodec,
      output: output,
      outputOffset: outputOffset,
    );
    return SteganographyWavSampleDecodeReport(
      convertedSamples: result.convertedSamples,
      nonFiniteSamples: result.nonFiniteSamples,
      clippedSamples: result.clippedSamples,
    );
  }
}

final class SteganographyImaAdpcmWavDecoder
    implements SteganographyWavPcm16SampleDecoder {
  const SteganographyImaAdpcmWavDecoder();

  @override
  SteganographyWavCodecId get codecId => SteganographyWavCodecId.imaAdpcm;

  @override
  bool get isSupported => CryptoNativeWavImaAdpcmNormalizer.isSupported;

  @override
  int get nativeScratchBytes =>
      CryptoNativeWavImaAdpcmNormalizer.nativeScratchBytes;

  @override
  SteganographyWavSampleDecodeReport decode({
    required Uint8List source,
    required SteganographyWavInputDescriptor descriptor,
    required Uint8List output,
    required int outputOffset,
  }) {
    final samplesPerBlock = descriptor.samplesPerBlock;
    if (descriptor.codecId != codecId ||
        descriptor.bitsPerSample != 4 ||
        samplesPerBlock == null) {
      throw ArgumentError('IMA ADPCM WAV descriptor is invalid.');
    }
    final result = CryptoNativeWavImaAdpcmNormalizer.convertToPcm16(
      source: source,
      sourceOffset: descriptor.dataOffset,
      sourceLength: descriptor.dataLength,
      channels: descriptor.channels,
      blockAlign: descriptor.blockAlign,
      samplesPerBlock: samplesPerBlock,
      decodedFrames: descriptor.decodedFrames,
      output: output,
      outputOffset: outputOffset,
    );
    return SteganographyWavSampleDecodeReport(
      convertedSamples: result.convertedSamples,
      nonFiniteSamples: result.nonFiniteSamples,
      clippedSamples: result.clippedSamples,
    );
  }
}

final class SteganographyMicrosoftAdpcmWavDecoder
    implements SteganographyWavPcm16SampleDecoder {
  const SteganographyMicrosoftAdpcmWavDecoder();

  @override
  SteganographyWavCodecId get codecId => SteganographyWavCodecId.microsoftAdpcm;

  @override
  bool get isSupported => CryptoNativeWavMsAdpcmNormalizer.isSupported;

  @override
  int get nativeScratchBytes =>
      CryptoNativeWavMsAdpcmNormalizer.nativeScratchBytes;

  @override
  SteganographyWavSampleDecodeReport decode({
    required Uint8List source,
    required SteganographyWavInputDescriptor descriptor,
    required Uint8List output,
    required int outputOffset,
  }) {
    final samplesPerBlock = descriptor.samplesPerBlock;
    final coefficients = descriptor.microsoftAdpcmCoefficients;
    if (descriptor.codecId != codecId ||
        descriptor.bitsPerSample != 4 ||
        samplesPerBlock == null ||
        coefficients == null ||
        coefficients.isEmpty) {
      throw ArgumentError('Microsoft ADPCM WAV descriptor is invalid.');
    }
    final nativeCoefficients = <int>[
      for (final coefficient in coefficients) ...<int>[
        coefficient.first,
        coefficient.second,
      ],
    ];
    final result = CryptoNativeWavMsAdpcmNormalizer.convertToPcm16(
      source: source,
      sourceOffset: descriptor.dataOffset,
      sourceLength: descriptor.dataLength,
      channels: descriptor.channels,
      blockAlign: descriptor.blockAlign,
      samplesPerBlock: samplesPerBlock,
      decodedFrames: descriptor.decodedFrames,
      coefficients: nativeCoefficients,
      output: output,
      outputOffset: outputOffset,
    );
    return SteganographyWavSampleDecodeReport(
      convertedSamples: result.convertedSamples,
      nonFiniteSamples: result.nonFiniteSamples,
      clippedSamples: result.clippedSamples,
    );
  }
}

Map<SteganographyWavCodecId, SteganographyWavPcm16SampleDecoder> _indexDecoders(
  Iterable<SteganographyWavPcm16SampleDecoder> decoders,
) {
  final indexed =
      <SteganographyWavCodecId, SteganographyWavPcm16SampleDecoder>{};
  for (final decoder in decoders) {
    if (decoder.codecId == SteganographyWavCodecId.pcm ||
        indexed.containsKey(decoder.codecId)) {
      throw ArgumentError('WAV normalizer decoder registration is invalid.');
    }
    indexed[decoder.codecId] = decoder;
  }
  return Map<
    SteganographyWavCodecId,
    SteganographyWavPcm16SampleDecoder
  >.unmodifiable(indexed);
}
