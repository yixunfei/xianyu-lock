import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../application/media_reveal_budget.dart';
import '../domain/steganography_models.dart';
import '../domain/steganography_limits.dart';
import 'position_sequences.dart';
import 'steganography_binary_codec.dart';
import 'wav_extensible_format.dart';

/// Parsed layout of an admitted PCM WAV carrier.
final class SteganographyWavCarrier {
  const SteganographyWavCarrier({
    required this.carrierLength,
    required this.dataOffset,
    required this.dataLength,
    required this.channels,
    required this.sampleRate,
    required this.blockAlign,
    required this.bitsPerSample,
    required this.bytesPerSample,
    required this.sampleCount,
    required this.chunkCount,
  });

  final int carrierLength;
  final int dataOffset;
  final int dataLength;
  final int channels;
  final int sampleRate;
  final int blockAlign;
  final int bitsPerSample;
  final int bytesPerSample;
  final int sampleCount;
  final int chunkCount;
}

/// Content-derived sample eligibility for WAV LSB placement.
final class SteganographyWavProfile {
  const SteganographyWavProfile({
    required this.usableSamples,
    required this.evenUsableSamples,
    required this.oddUsableSamples,
    required this.eligibleBitmap,
  });

  final int usableSamples;
  final int evenUsableSamples;
  final int oddUsableSamples;
  final Uint8List eligibleBitmap;

  int usableSamplesForSlot(int slot) {
    return slot == 0 ? evenUsableSamples : oddUsableSamples;
  }
}

/// Validates PCM WAV structure and derives carrier-specific placement data.
final class SteganographyWavCarrierAdapter {
  const SteganographyWavCarrierAdapter();

  static const String unsupportedFormatMessage =
      'Unsupported audio format. Use WAV/PCM audio or ISO BMFF audio with existing free-space padding.';
  static final List<int> _riffMagic = ascii.encode('RIFF');
  static final List<int> _waveMagic = ascii.encode('WAVE');
  static final List<int> _formatMagic = ascii.encode('fmt ');
  static final List<int> _dataMagic = ascii.encode('data');
  SteganographyWavCarrier parse(
    Uint8List carrierBytes, {
    int maxChunkScanCount = SteganographyLimits.maxWavChunkScanCount,
  }) {
    if (maxChunkScanCount <= 0) {
      throw ArgumentError.value(maxChunkScanCount, 'maxChunkScanCount');
    }
    _validateContainerHeader(carrierBytes);
    final chunks = _scanChunks(
      carrierBytes,
      maxChunkScanCount < SteganographyLimits.maxWavChunkScanCount
          ? maxChunkScanCount
          : SteganographyLimits.maxWavChunkScanCount,
    );
    return _buildCarrier(carrierBytes.length, chunks);
  }

  SteganographyWavProfile createProfile(
    Uint8List carrierBytes,
    SteganographyWavCarrier wav, {
    SteganographyMediaRevealBudget? revealBudget,
    required int minimumUsableSamples,
  }) {
    var usable = 0;
    var evenUsable = 0;
    final bitmap = Uint8List((wav.sampleCount + 7) >> 3);
    revealBudget?.chargeScanBytes(wav.dataLength);
    for (var sample = 0; sample < wav.sampleCount; sample += 1) {
      if (_isEligibleSample(carrierBytes, wav, sample)) {
        _markPosition(bitmap, sample);
        usable += 1;
        if (sample.isEven) {
          evenUsable += 1;
        }
      }
      if ((sample & 0xffff) == 0) {
        revealBudget?.checkpoint();
      }
    }
    if (usable < minimumUsableSamples) {
      throw const ToolboxSteganographyException(
        'Audio carrier needs more non-silent PCM samples.',
      );
    }
    return SteganographyWavProfile(
      usableSamples: usable,
      evenUsableSamples: evenUsable,
      oddUsableSamples: usable - evenUsable,
      eligibleBitmap: bitmap,
    );
  }

  Iterable<int> selectSamples({
    required SteganographyWavCarrier wav,
    required SteganographyWavProfile profile,
    required int count,
    required int? slot,
    required Iterable<int> excluded,
    required SteganographyPositionSequence permutation,
    SteganographyMediaRevealBudget? revealBudget,
  }) {
    return _WavSamplePositionSequence(
      sampleCount: wav.sampleCount,
      count: count,
      slot: slot,
      eligibleBitmap: profile.eligibleBitmap,
      eligibleCount: slot == null
          ? profile.usableSamples
          : profile.usableSamplesForSlot(slot),
      excluded: excluded,
      revealBudget: revealBudget,
      permutation: permutation,
    );
  }

  void _validateContainerHeader(Uint8List bytes) {
    if (bytes.length > SteganographyLimits.maxTailCarrierBytes) {
      throw const ToolboxSteganographyException(
        'Source media is too large.',
        code: ToolboxSteganographyErrorCode.resourceLimit,
      );
    }
    if (bytes.length < 44 ||
        !rangeEqualsBytes(bytes, 0, _riffMagic) ||
        !rangeEqualsBytes(bytes, 8, _waveMagic) ||
        readUint32LittleEndian(bytes, 4) != bytes.length - 8) {
      throw const ToolboxSteganographyException(unsupportedFormatMessage);
    }
  }

  _WavChunks _scanChunks(Uint8List bytes, int maximumChunks) {
    _WavFormat? format;
    int? dataOffset;
    int? dataLength;
    var offset = 12;
    var chunkCount = 0;
    while (offset + 8 <= bytes.length) {
      chunkCount += 1;
      if (chunkCount > maximumChunks) {
        throw const ToolboxSteganographyException(
          'Audio carrier structure is too complex.',
          code: ToolboxSteganographyErrorCode.resourceLimit,
        );
      }
      final chunkSize = readUint32LittleEndian(bytes, offset + 4);
      final chunkDataOffset = offset + 8;
      final nextOffset =
          chunkDataOffset + chunkSize + (chunkSize.isOdd ? 1 : 0);
      if (chunkSize < 0 || chunkDataOffset + chunkSize > bytes.length) {
        throw const ToolboxSteganographyException(
          'Audio carrier is damaged or incomplete.',
        );
      }
      if (rangeEqualsBytes(bytes, offset, _formatMagic)) {
        if (format != null) {
          throw const ToolboxSteganographyException(
            'Audio carrier has ambiguous format chunks.',
            code: ToolboxSteganographyErrorCode.invalidFormat,
          );
        }
        format = _parseFormat(bytes, chunkDataOffset, chunkSize);
      } else if (rangeEqualsBytes(bytes, offset, _dataMagic)) {
        if (dataOffset != null) {
          throw const ToolboxSteganographyException(
            'Audio carrier has ambiguous data chunks.',
            code: ToolboxSteganographyErrorCode.invalidFormat,
          );
        }
        dataOffset = chunkDataOffset;
        dataLength = chunkSize;
      }
      offset = nextOffset;
    }
    if (offset != bytes.length) {
      throw const ToolboxSteganographyException(
        'Audio carrier is damaged or incomplete.',
      );
    }
    return _WavChunks(
      format: format,
      dataOffset: dataOffset,
      dataLength: dataLength,
      chunkCount: chunkCount,
    );
  }

  _WavFormat _parseFormat(Uint8List bytes, int offset, int length) {
    if (length < 16) {
      throw const ToolboxSteganographyException(
        'Audio carrier is damaged or incomplete.',
      );
    }
    var audioFormat = readUint16LittleEndian(bytes, offset);
    final channels = readUint16LittleEndian(bytes, offset + 2);
    final sampleRate = readUint32LittleEndian(bytes, offset + 4);
    final byteRate = readUint32LittleEndian(bytes, offset + 8);
    final blockAlign = readUint16LittleEndian(bytes, offset + 12);
    final bitsPerSample = readUint16LittleEndian(bytes, offset + 14);
    int? validBitsPerSample;
    if (audioFormat == 0xfffe) {
      if (length < 40) {
        throw const ToolboxSteganographyException(unsupportedFormatMessage);
      }
      final extensionBytes = readUint16LittleEndian(bytes, offset + 16);
      if (extensionBytes != length - 18) {
        throw const ToolboxSteganographyException(unsupportedFormatMessage);
      }
      final extensible = SteganographyWavExtensibleFormat.parse(
        bytes: bytes,
        extensionOffset: offset + 18,
        extensionSize: extensionBytes,
        channels: channels,
      );
      if (extensible.subformatTag != 1) {
        throw const ToolboxSteganographyException(unsupportedFormatMessage);
      }
      validBitsPerSample = extensible.unionValue;
      audioFormat = 1;
    } else if (audioFormat == 1 && length >= 18) {
      final extensionBytes = readUint16LittleEndian(bytes, offset + 16);
      if (extensionBytes > length - 18) {
        throw const ToolboxSteganographyException(
          'Audio carrier is damaged or incomplete.',
          code: ToolboxSteganographyErrorCode.invalidFormat,
        );
      }
    }
    return _WavFormat(
      audioFormat: audioFormat,
      channels: channels,
      sampleRate: sampleRate,
      byteRate: byteRate,
      blockAlign: blockAlign,
      bitsPerSample: bitsPerSample,
      validBitsPerSample: validBitsPerSample,
    );
  }

  SteganographyWavCarrier _buildCarrier(int length, _WavChunks chunks) {
    final format = chunks.format;
    final dataOffset = chunks.dataOffset;
    final dataLength = chunks.dataLength;
    if (format == null ||
        format.audioFormat != 1 ||
        format.channels <= 0 ||
        format.sampleRate <= 0 ||
        format.byteRate <= 0 ||
        format.blockAlign <= 0 ||
        format.bitsPerSample % 8 != 0 ||
        !<int>{8, 16, 24, 32}.contains(format.bitsPerSample) ||
        dataOffset == null ||
        dataLength == null ||
        dataLength <= 0) {
      throw const ToolboxSteganographyException(unsupportedFormatMessage);
    }
    final bytesPerSample = format.bitsPerSample ~/ 8;
    final expectedBlockAlign = format.channels * bytesPerSample;
    if (format.blockAlign != expectedBlockAlign ||
        format.byteRate != format.sampleRate * format.blockAlign ||
        (format.validBitsPerSample != null &&
            format.validBitsPerSample != format.bitsPerSample) ||
        dataLength % format.blockAlign != 0 ||
        dataLength < format.blockAlign) {
      throw const ToolboxSteganographyException(unsupportedFormatMessage);
    }
    if (dataLength < bytesPerSample) {
      throw const ToolboxSteganographyException('Audio carrier is too small.');
    }
    return SteganographyWavCarrier(
      carrierLength: length,
      dataOffset: dataOffset,
      dataLength: dataLength,
      channels: format.channels,
      sampleRate: format.sampleRate,
      blockAlign: format.blockAlign,
      bitsPerSample: format.bitsPerSample,
      bytesPerSample: bytesPerSample,
      sampleCount: dataLength ~/ bytesPerSample,
      chunkCount: chunks.chunkCount,
    );
  }

  bool _isEligibleSample(
    Uint8List bytes,
    SteganographyWavCarrier wav,
    int sample,
  ) {
    final offset = wav.dataOffset + (sample * wav.bytesPerSample);
    if (sample < 0 || offset < wav.dataOffset || offset >= bytes.length) {
      return false;
    }
    final magnitude = _sampleMagnitudeWithLsbCleared(
      bytes,
      offset,
      wav.bitsPerSample,
      wav.bytesPerSample,
    );
    final maxMagnitude = wav.bitsPerSample == 8
        ? 128
        : 1 << (wav.bitsPerSample - 1);
    final quietFloor = math.max(4, maxMagnitude ~/ 128);
    final clipGuard = math.max(4, maxMagnitude ~/ 256);
    return magnitude >= quietFloor && magnitude <= maxMagnitude - clipGuard;
  }

  int _sampleMagnitudeWithLsbCleared(
    Uint8List bytes,
    int offset,
    int bitsPerSample,
    int bytesPerSample,
  ) {
    if (bitsPerSample == 8) {
      return ((bytes[offset] & 0xfe) - 128).abs();
    }
    var value = 0;
    for (var index = 0; index < bytesPerSample; index += 1) {
      final byte = index == 0 ? bytes[offset] & 0xfe : bytes[offset + index];
      value |= byte << (8 * index);
    }
    final signBit = 1 << (bitsPerSample - 1);
    if ((value & signBit) != 0) {
      value -= 1 << bitsPerSample;
    }
    return value.abs();
  }
}

final class _WavChunks {
  const _WavChunks({
    this.format,
    this.dataOffset,
    this.dataLength,
    required this.chunkCount,
  });

  final _WavFormat? format;
  final int? dataOffset;
  final int? dataLength;
  final int chunkCount;
}

final class _WavFormat {
  const _WavFormat({
    required this.audioFormat,
    required this.channels,
    required this.sampleRate,
    required this.byteRate,
    required this.blockAlign,
    required this.bitsPerSample,
    required this.validBitsPerSample,
  });

  final int audioFormat;
  final int channels;
  final int sampleRate;
  final int byteRate;
  final int blockAlign;
  final int bitsPerSample;
  final int? validBitsPerSample;
}

final class _WavSamplePositionSequence extends SteganographyPositionSequence {
  factory _WavSamplePositionSequence({
    required int sampleCount,
    required int count,
    required int? slot,
    required Uint8List eligibleBitmap,
    required int eligibleCount,
    required Iterable<int> excluded,
    required SteganographyMediaRevealBudget? revealBudget,
    required SteganographyPositionSequence permutation,
  }) {
    _validateSelection(sampleCount: sampleCount, count: count, slot: slot);
    final excludedSet = _eligibleExclusions(
      sampleCount: sampleCount,
      slot: slot,
      eligibleBitmap: eligibleBitmap,
      excluded: excluded,
    );
    if (count > eligibleCount - excludedSet.length) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is damaged or incomplete.',
      );
    }
    final domain = slot == null
        ? sampleCount
        : (sampleCount + (slot == 0 ? 1 : 0)) ~/ 2;
    if (permutation.length != domain) {
      throw const ToolboxSteganographyException(
        'Native position permutation returned an invalid length.',
        code: ToolboxSteganographyErrorCode.invalidFormat,
      );
    }
    return _WavSamplePositionSequence._(
      sampleCount: sampleCount,
      count: count,
      slot: slot,
      eligibleBitmap: eligibleBitmap,
      excluded: Set<int>.unmodifiable(excludedSet),
      domain: domain,
      permutation: permutation,
      revealBudget: revealBudget,
    );
  }

  const _WavSamplePositionSequence._({
    required this.sampleCount,
    required this.count,
    required this.slot,
    required this.eligibleBitmap,
    required this.excluded,
    required this.domain,
    required this.permutation,
    required this.revealBudget,
  });

  final int sampleCount;
  final int count;
  final int? slot;
  final Uint8List eligibleBitmap;
  final Set<int> excluded;
  final int domain;
  final SteganographyPositionSequence permutation;
  final SteganographyMediaRevealBudget? revealBudget;

  @override
  int get length => count;

  @override
  Iterator<int> get iterator => _generate().iterator;

  Iterable<int> _generate() sync* {
    var selected = 0;
    var chargedThrough = 0;
    var visitedCount = 0;
    final permutationIterator = permutation.iterator;
    try {
      while (selected < count && permutationIterator.moveNext()) {
        final ordinal = permutationIterator.current;
        visitedCount += 1;
        if (visitedCount - chargedThrough >= 1024) {
          revealBudget?.chargePositionProbes(visitedCount - chargedThrough);
          chargedThrough = visitedCount;
        }
        final sample = slot == null ? ordinal : slot! + (ordinal * 2);
        if (_isSelectable(sample)) {
          selected += 1;
          if (selected == count && visitedCount > chargedThrough) {
            revealBudget?.chargePositionProbes(visitedCount - chargedThrough);
            chargedThrough = visitedCount;
          }
          yield sample;
        }
      }
    } finally {
      if (permutationIterator is DisposablePositionIterator) {
        permutationIterator.dispose();
      }
    }
    if (visitedCount > chargedThrough) {
      revealBudget?.chargePositionProbes(visitedCount - chargedThrough);
    }
    if (selected != count) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is damaged or incomplete.',
      );
    }
  }

  bool _isSelectable(int sample) {
    return sample >= 0 &&
        sample < sampleCount &&
        _isPositionMarked(eligibleBitmap, sample) &&
        !excluded.contains(sample);
  }

  static void _validateSelection({
    required int sampleCount,
    required int count,
    required int? slot,
  }) {
    if (sampleCount <= 0 ||
        count < 0 ||
        (slot != null && slot != 0 && slot != 1)) {
      throw const ToolboxSteganographyException(
        'Hidden audio payload is damaged or incomplete.',
      );
    }
  }

  static Set<int> _eligibleExclusions({
    required int sampleCount,
    required int? slot,
    required Uint8List eligibleBitmap,
    required Iterable<int> excluded,
  }) {
    final selected = <int>{};
    for (final sample in excluded) {
      if (sample < 0 || sample >= sampleCount) {
        throw const ToolboxSteganographyException(
          'Hidden audio payload is damaged or incomplete.',
        );
      }
      if ((slot == null || sample.isEven == (slot == 0)) &&
          _isPositionMarked(eligibleBitmap, sample)) {
        selected.add(sample);
      }
    }
    return selected;
  }
}

void _markPosition(Uint8List bitmap, int position) {
  bitmap[position >> 3] |= 1 << (position & 7);
}

bool _isPositionMarked(Uint8List bitmap, int position) {
  return bitmap[position >> 3] & (1 << (position & 7)) != 0;
}
