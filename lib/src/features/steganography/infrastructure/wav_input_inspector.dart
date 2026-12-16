import 'dart:convert';
import 'dart:typed_data';

import '../domain/steganography_limits.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_wav_models.dart';
import 'steganography_binary_codec.dart';
import 'wav_extensible_format.dart';

/// Strict RIFF/WAVE structural admission before any decoder allocation.
final class SteganographyWavInputInspector {
  const SteganographyWavInputInspector();

  static final List<int> _riffMagic = ascii.encode('RIFF');
  static final List<int> _waveMagic = ascii.encode('WAVE');
  static final List<int> _formatMagic = ascii.encode('fmt ');
  static final List<int> _factMagic = ascii.encode('fact');
  static final List<int> _dataMagic = ascii.encode('data');
  SteganographyWavInputDescriptor inspect(
    Uint8List bytes, {
    int maxChunkScanCount = SteganographyLimits.maxWavChunkScanCount,
    int maxDecodedBytes = SteganographyLimits.maxTailCarrierBytes,
  }) {
    if (maxChunkScanCount <= 0 || maxDecodedBytes <= 0) {
      throw ArgumentError('WAV inspection budgets must be positive.');
    }
    _validateHeader(bytes);
    final chunks = _scanChunks(
      bytes,
      maxChunkScanCount < SteganographyLimits.maxWavChunkScanCount
          ? maxChunkScanCount
          : SteganographyLimits.maxWavChunkScanCount,
    );
    return _buildDescriptor(bytes.length, chunks, maxDecodedBytes);
  }

  void _validateHeader(Uint8List bytes) {
    if (bytes.length > SteganographyLimits.maxTailCarrierBytes) {
      _resourceLimit('Source media is too large.');
    }
    if (bytes.length < 12 ||
        !rangeEqualsBytes(bytes, 0, _riffMagic) ||
        !rangeEqualsBytes(bytes, 8, _waveMagic) ||
        readUint32LittleEndian(bytes, 4) != bytes.length - 8) {
      _invalid('Audio carrier is not a canonical RIFF/WAVE file.');
    }
  }

  _WavInputChunks _scanChunks(Uint8List bytes, int maximumChunks) {
    _WavInputFormat? format;
    int? factSampleFrames;
    int? dataOffset;
    int? dataLength;
    var offset = 12;
    var chunkCount = 0;
    while (offset + 8 <= bytes.length) {
      chunkCount += 1;
      if (chunkCount > maximumChunks) {
        _resourceLimit('Audio carrier structure is too complex.');
      }
      final chunkSize = readUint32LittleEndian(bytes, offset + 4);
      final chunkDataOffset = offset + 8;
      final paddedSize = chunkSize + (chunkSize.isOdd ? 1 : 0);
      final nextOffset = chunkDataOffset + paddedSize;
      if (chunkDataOffset + chunkSize > bytes.length ||
          nextOffset > bytes.length) {
        _invalid('Audio carrier chunk is truncated.');
      }
      if (rangeEqualsBytes(bytes, offset, _formatMagic)) {
        if (format != null) {
          _invalid('Audio carrier has duplicate format chunks.');
        }
        format = _parseFormat(bytes, chunkDataOffset, chunkSize);
      } else if (rangeEqualsBytes(bytes, offset, _factMagic)) {
        if (factSampleFrames != null || chunkSize < 4) {
          _invalid('Audio carrier has an invalid fact chunk.');
        }
        factSampleFrames = readUint32LittleEndian(bytes, chunkDataOffset);
        if (factSampleFrames <= 0) {
          _invalid('Audio carrier fact sample count is invalid.');
        }
      } else if (rangeEqualsBytes(bytes, offset, _dataMagic)) {
        if (dataOffset != null) {
          _invalid('Audio carrier has duplicate data chunks.');
        }
        dataOffset = chunkDataOffset;
        dataLength = chunkSize;
      }
      offset = nextOffset;
    }
    if (offset != bytes.length) {
      _invalid('Audio carrier has trailing or incomplete chunk bytes.');
    }
    return _WavInputChunks(
      format: format,
      factSampleFrames: factSampleFrames,
      dataOffset: dataOffset,
      dataLength: dataLength,
      chunkCount: chunkCount,
    );
  }

  _WavInputFormat _parseFormat(Uint8List bytes, int offset, int length) {
    if (length < 16 || (length > 16 && length < 18)) {
      _invalid('Audio carrier format chunk is truncated.');
    }
    final containerTag = readUint16LittleEndian(bytes, offset);
    final channels = readUint16LittleEndian(bytes, offset + 2);
    final sampleRate = readUint32LittleEndian(bytes, offset + 4);
    final byteRate = readUint32LittleEndian(bytes, offset + 8);
    final blockAlign = readUint16LittleEndian(bytes, offset + 12);
    final bitsPerSample = readUint16LittleEndian(bytes, offset + 14);
    final extensionSize = length == 16
        ? 0
        : readUint16LittleEndian(bytes, offset + 16);
    if (length > 16 && extensionSize != length - 18) {
      _invalid('Audio carrier format extension length is inconsistent.');
    }
    if (containerTag != _pcmTag && length == 16) {
      _invalid('Compressed WAV format requires WAVEFORMATEX data.');
    }
    var effectiveTag = containerTag;
    SteganographyWavExtensibleFormat? extensibleFormat;
    var extensible = false;
    if (containerTag == _extensibleTag) {
      if (extensionSize < SteganographyWavExtensibleFormat.extensionBytes ||
          length < 40) {
        _invalid('WAVE_FORMAT_EXTENSIBLE data is incomplete.');
      }
      extensible = true;
      extensibleFormat = SteganographyWavExtensibleFormat.parse(
        bytes: bytes,
        extensionOffset: offset + 18,
        extensionSize: extensionSize,
        channels: channels,
      );
      effectiveTag = extensibleFormat.subformatTag;
    }
    final codecId = _codecIdForTag(effectiveTag);
    final validBitsPerSample =
        extensible &&
            (codecId == SteganographyWavCodecId.pcm ||
                codecId == SteganographyWavCodecId.ieeeFloat)
        ? extensibleFormat!.unionValue
        : null;
    return _WavInputFormat(
      containerTag: containerTag,
      effectiveTag: effectiveTag,
      codecId: codecId,
      extensible: extensible,
      channels: channels,
      sampleRate: sampleRate,
      byteRate: byteRate,
      blockAlign: blockAlign,
      bitsPerSample: bitsPerSample,
      validBitsPerSample: validBitsPerSample,
      extensibleUnionValue: extensibleFormat?.unionValue,
      channelMask: extensibleFormat?.channelMask,
      extensionOffset: offset + 18,
      extensionSize: extensionSize,
      bytes: bytes,
    );
  }

  SteganographyWavInputDescriptor _buildDescriptor(
    int carrierBytes,
    _WavInputChunks chunks,
    int maximumDecodedBytes,
  ) {
    final format = chunks.format;
    final dataOffset = chunks.dataOffset;
    final dataLength = chunks.dataLength;
    if (format == null ||
        dataOffset == null ||
        dataLength == null ||
        dataLength <= 0) {
      _invalid(
        'Audio carrier requires one format and one non-empty data chunk.',
      );
    }
    _validateCommonFormat(format);
    final layout = _decodedLayout(format, chunks, dataLength);
    final decodedBytes = _boundedDecodedBytes(
      layout.frames,
      format.channels,
      maximumDecodedBytes,
    );
    return SteganographyWavInputDescriptor(
      carrierBytes: carrierBytes,
      containerFormatTag: format.containerTag,
      effectiveFormatTag: format.effectiveTag,
      codecId: format.codecId,
      extensible: format.extensible,
      channels: format.channels,
      sampleRate: format.sampleRate,
      byteRate: format.byteRate,
      blockAlign: format.blockAlign,
      bitsPerSample: format.bitsPerSample,
      validBitsPerSample: format.validBitsPerSample,
      channelMask: format.channelMask,
      samplesPerBlock: layout.samplesPerBlock,
      coefficientCount: layout.coefficientCount,
      microsoftAdpcmCoefficients: layout.microsoftAdpcmCoefficients,
      factSampleFrames: chunks.factSampleFrames,
      dataOffset: dataOffset,
      dataLength: dataLength,
      decodedFrames: layout.frames,
      decodedPcm16Bytes: decodedBytes,
      chunkCount: chunks.chunkCount,
    );
  }

  void _validateCommonFormat(_WavInputFormat format) {
    if (format.channels <= 0 ||
        format.channels > 32 ||
        format.sampleRate <= 0 ||
        format.sampleRate > 768000 ||
        format.byteRate <= 0 ||
        format.blockAlign <= 0 ||
        format.bitsPerSample <= 0) {
      _invalid('Audio carrier format values are outside supported bounds.');
    }
  }

  _DecodedLayout _decodedLayout(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength,
  ) {
    if (format.codecId == SteganographyWavCodecId.pcm) {
      return _fixedWidthLayout(
        format,
        chunks,
        dataLength,
        allowedBits: const <int>{8, 16, 24, 32},
        requireFact: false,
      );
    }
    if (format.codecId == SteganographyWavCodecId.ieeeFloat) {
      return _fixedWidthLayout(
        format,
        chunks,
        dataLength,
        allowedBits: const <int>{32, 64},
        requireFact: false,
      );
    }
    if (format.codecId == SteganographyWavCodecId.aLaw ||
        format.codecId == SteganographyWavCodecId.muLaw) {
      return _fixedWidthLayout(
        format,
        chunks,
        dataLength,
        allowedBits: const <int>{8},
        requireFact: true,
      );
    }
    if (format.codecId == SteganographyWavCodecId.imaAdpcm) {
      return _imaAdpcmLayout(format, chunks, dataLength);
    }
    return _microsoftAdpcmLayout(format, chunks, dataLength);
  }

  _DecodedLayout _fixedWidthLayout(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength, {
    required Set<int> allowedBits,
    required bool requireFact,
  }) {
    final extensibleBlockSamples = format.extensibleUnionValue;
    final compressedExtensible = format.extensible && requireFact;
    if (!allowedBits.contains(format.bitsPerSample) ||
        format.bitsPerSample % 8 != 0 ||
        (format.validBitsPerSample != null &&
            format.validBitsPerSample != format.bitsPerSample) ||
        (compressedExtensible && extensibleBlockSamples != 1)) {
      _invalid('Audio carrier sample width is inconsistent.');
    }
    final expectedBlockAlign = format.channels * (format.bitsPerSample ~/ 8);
    if (format.blockAlign != expectedBlockAlign ||
        format.byteRate != format.sampleRate * format.blockAlign ||
        dataLength % format.blockAlign != 0) {
      _invalid('Audio carrier fixed-width layout is inconsistent.');
    }
    final frames = dataLength ~/ format.blockAlign;
    final fact = chunks.factSampleFrames;
    if ((requireFact && fact == null) || (fact != null && fact != frames)) {
      _invalid('Audio carrier fact/data sample counts disagree.');
    }
    return _DecodedLayout(frames: frames);
  }

  _DecodedLayout _imaAdpcmLayout(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength,
  ) {
    if (format.bitsPerSample != 4 ||
        (!format.extensible && format.extensionSize != 2)) {
      _invalid('IMA ADPCM format extension is invalid.');
    }
    final samplesPerBlock = format.extensible
        ? format.extensibleUnionValue!
        : readUint16LittleEndian(chunks.bytes, format.extensionOffset);
    final headerBytes = 4 * format.channels;
    final payloadBytes = format.blockAlign - headerBytes;
    if (payloadBytes <= 0 || payloadBytes % (4 * format.channels) != 0) {
      _invalid('IMA ADPCM block alignment is invalid.');
    }
    final expectedSamples = 1 + ((payloadBytes * 2) ~/ format.channels);
    _validateBlockCodec(
      format,
      chunks,
      dataLength,
      samplesPerBlock: samplesPerBlock,
      expectedSamplesPerBlock: expectedSamples,
    );
    _validateImaBlockHeaders(format, chunks, dataLength);
    return _DecodedLayout(
      frames: chunks.factSampleFrames!,
      samplesPerBlock: samplesPerBlock,
    );
  }

  void _validateImaBlockHeaders(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength,
  ) {
    final dataOffset = chunks.dataOffset!;
    final dataEnd = dataOffset + dataLength;
    for (
      var blockOffset = dataOffset;
      blockOffset < dataEnd;
      blockOffset += format.blockAlign
    ) {
      for (var channel = 0; channel < format.channels; channel += 1) {
        final headerOffset = blockOffset + (channel * 4);
        if (chunks.bytes[headerOffset + 2] > 88 ||
            chunks.bytes[headerOffset + 3] != 0) {
          _invalid('IMA ADPCM block header is invalid.');
        }
      }
    }
  }

  _DecodedLayout _microsoftAdpcmLayout(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength,
  ) {
    if (format.channels > 2 ||
        format.bitsPerSample != 4 ||
        (!format.extensible && format.extensionSize < 4)) {
      _invalid('Microsoft ADPCM format extension is invalid.');
    }
    final samplesPerBlock = format.extensible
        ? format.extensibleUnionValue!
        : readUint16LittleEndian(chunks.bytes, format.extensionOffset);
    final coefficients = format.extensible
        ? _standardMicrosoftAdpcmCoefficients()
        : _parseMicrosoftAdpcmCoefficients(format, chunks.bytes);
    final coefficientCount = coefficients.length;
    final headerBytes = 7 * format.channels;
    final payloadBytes = format.blockAlign - headerBytes;
    if (payloadBytes <= 0 || (payloadBytes * 2) % format.channels != 0) {
      _invalid('Microsoft ADPCM block alignment is invalid.');
    }
    final expectedSamples = 2 + ((payloadBytes * 2) ~/ format.channels);
    _validateBlockCodec(
      format,
      chunks,
      dataLength,
      samplesPerBlock: samplesPerBlock,
      expectedSamplesPerBlock: expectedSamples,
    );
    _validateMicrosoftAdpcmBlockHeaders(
      format,
      chunks,
      dataLength,
      coefficientCount,
    );
    return _DecodedLayout(
      frames: chunks.factSampleFrames!,
      samplesPerBlock: samplesPerBlock,
      coefficientCount: coefficientCount,
      microsoftAdpcmCoefficients: coefficients,
    );
  }

  List<SteganographyWavMsAdpcmCoefficient> _parseMicrosoftAdpcmCoefficients(
    _WavInputFormat format,
    Uint8List bytes,
  ) {
    final coefficientCount = readUint16LittleEndian(
      bytes,
      format.extensionOffset + 2,
    );
    if (coefficientCount <= 0 ||
        coefficientCount > 32 ||
        format.extensionSize != 4 + (coefficientCount * 4)) {
      _invalid('Microsoft ADPCM coefficient table is invalid.');
    }
    final coefficients = <SteganographyWavMsAdpcmCoefficient>[
      for (var index = 0; index < coefficientCount; index += 1)
        SteganographyWavMsAdpcmCoefficient(
          first: _readInt16LittleEndian(
            bytes,
            format.extensionOffset + 4 + (index * 4),
          ),
          second: _readInt16LittleEndian(
            bytes,
            format.extensionOffset + 6 + (index * 4),
          ),
        ),
    ];
    return coefficients;
  }

  List<SteganographyWavMsAdpcmCoefficient>
  _standardMicrosoftAdpcmCoefficients() {
    return <SteganographyWavMsAdpcmCoefficient>[
      for (final pair in _standardMicrosoftAdpcmCoefficientPairs)
        SteganographyWavMsAdpcmCoefficient(first: pair.$1, second: pair.$2),
    ];
  }

  void _validateMicrosoftAdpcmBlockHeaders(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength,
    int coefficientCount,
  ) {
    final dataOffset = chunks.dataOffset!;
    final dataEnd = dataOffset + dataLength;
    for (
      var blockOffset = dataOffset;
      blockOffset < dataEnd;
      blockOffset += format.blockAlign
    ) {
      for (var channel = 0; channel < format.channels; channel += 1) {
        final predictor = chunks.bytes[blockOffset + channel];
        final deltaOffset = blockOffset + format.channels + (channel * 2);
        if (predictor >= coefficientCount ||
            readUint16LittleEndian(chunks.bytes, deltaOffset) == 0) {
          _invalid('Microsoft ADPCM block header is invalid.');
        }
      }
    }
  }

  void _validateBlockCodec(
    _WavInputFormat format,
    _WavInputChunks chunks,
    int dataLength, {
    required int samplesPerBlock,
    required int expectedSamplesPerBlock,
  }) {
    final fact = chunks.factSampleFrames;
    if (samplesPerBlock <= 0 ||
        samplesPerBlock != expectedSamplesPerBlock ||
        fact == null ||
        dataLength % format.blockAlign != 0) {
      _invalid('ADPCM samples-per-block or data alignment is invalid.');
    }
    final blocks = dataLength ~/ format.blockAlign;
    final maximumFrames = blocks * samplesPerBlock;
    final minimumFrames = ((blocks - 1) * samplesPerBlock) + 1;
    if (fact < minimumFrames || fact > maximumFrames) {
      _invalid('ADPCM fact sample count is outside encoded block bounds.');
    }
    final numerator = format.sampleRate * format.blockAlign;
    final floorRate = numerator ~/ samplesPerBlock;
    final ceilRate = (numerator + samplesPerBlock - 1) ~/ samplesPerBlock;
    if (format.byteRate != floorRate && format.byteRate != ceilRate) {
      _invalid('ADPCM average byte rate is inconsistent.');
    }
  }

  int _boundedDecodedBytes(int frames, int channels, int maximumBytes) {
    final bytesPerFrame = channels * 2;
    if (frames <= 0 || frames > maximumBytes ~/ bytesPerFrame) {
      _resourceLimit('Decoded WAV exceeds its resource budget.');
    }
    return frames * bytesPerFrame;
  }
}

final class _WavInputChunks {
  _WavInputChunks({
    required this.format,
    required this.factSampleFrames,
    required this.dataOffset,
    required this.dataLength,
    required this.chunkCount,
  });

  final _WavInputFormat? format;
  final int? factSampleFrames;
  final int? dataOffset;
  final int? dataLength;
  final int chunkCount;

  Uint8List get bytes => format!.bytes;
}

final class _WavInputFormat {
  _WavInputFormat({
    required this.containerTag,
    required this.effectiveTag,
    required this.codecId,
    required this.extensible,
    required this.channels,
    required this.sampleRate,
    required this.byteRate,
    required this.blockAlign,
    required this.bitsPerSample,
    required this.validBitsPerSample,
    required this.extensibleUnionValue,
    required this.channelMask,
    required this.extensionOffset,
    required this.extensionSize,
    required this.bytes,
  });

  final int containerTag;
  final int effectiveTag;
  final SteganographyWavCodecId codecId;
  final bool extensible;
  final int channels;
  final int sampleRate;
  final int byteRate;
  final int blockAlign;
  final int bitsPerSample;
  final int? validBitsPerSample;
  final int? extensibleUnionValue;
  final int? channelMask;
  final int extensionOffset;
  final int extensionSize;
  final Uint8List bytes;
}

final class _DecodedLayout {
  const _DecodedLayout({
    required this.frames,
    this.samplesPerBlock,
    this.coefficientCount,
    this.microsoftAdpcmCoefficients,
  });

  final int frames;
  final int? samplesPerBlock;
  final int? coefficientCount;
  final List<SteganographyWavMsAdpcmCoefficient>? microsoftAdpcmCoefficients;
}

int _readInt16LittleEndian(List<int> bytes, int offset) {
  final value = readUint16LittleEndian(bytes, offset);
  return value >= 0x8000 ? value - 0x10000 : value;
}

const int _pcmTag = 0x0001;
const int _microsoftAdpcmTag = 0x0002;
const int _ieeeFloatTag = 0x0003;
const int _aLawTag = 0x0006;
const int _muLawTag = 0x0007;
const int _imaAdpcmTag = 0x0011;
const int _extensibleTag = 0xfffe;
const List<(int, int)> _standardMicrosoftAdpcmCoefficientPairs = <(int, int)>[
  (256, 0),
  (512, -256),
  (0, 0),
  (192, 64),
  (240, 0),
  (460, -208),
  (392, -232),
];

SteganographyWavCodecId _codecIdForTag(int tag) {
  return switch (tag) {
    _pcmTag => SteganographyWavCodecId.pcm,
    _ieeeFloatTag => SteganographyWavCodecId.ieeeFloat,
    _aLawTag => SteganographyWavCodecId.aLaw,
    _muLawTag => SteganographyWavCodecId.muLaw,
    _imaAdpcmTag => SteganographyWavCodecId.imaAdpcm,
    _microsoftAdpcmTag => SteganographyWavCodecId.microsoftAdpcm,
    _ => _unsupported('WAV codec is unsupported.'),
  };
}

Never _invalid(String message) {
  throw ToolboxSteganographyException(
    message,
    code: ToolboxSteganographyErrorCode.invalidFormat,
  );
}

Never _unsupported(String message) {
  throw ToolboxSteganographyException(
    message,
    code: ToolboxSteganographyErrorCode.invalidFormat,
  );
}

Never _resourceLimit(String message) {
  throw ToolboxSteganographyException(
    message,
    code: ToolboxSteganographyErrorCode.resourceLimit,
  );
}
