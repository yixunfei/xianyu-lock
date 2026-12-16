import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../core/security/sensitive_bytes.dart';
import 'crypto_native.dart';
import 'crypto_native_wav_chunk_buffers.dart';
import 'crypto_native_wav_models.dart';
import 'crypto_native_wav_ms_adpcm_bindings.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavMsAdpcmNormalizer {
  static const int capability = 1 << 35;
  static const int _maximumInputChunkBytes = 512 * 1024;
  static const int _maximumOutputChunkBytes = _maximumInputChunkBytes * 4;
  static const int _maximumCoefficientBytes = 32 * 2 * 2;
  static const int nativeScratchBytes =
      _maximumInputChunkBytes +
      _maximumOutputChunkBytes +
      _maximumCoefficientBytes;

  static bool get isSupported =>
      CryptoNative.isSupported &&
      CryptoNative.capabilities & capability == capability;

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
    final layout = _validateLayout(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      channels: channels,
      blockAlign: blockAlign,
      samplesPerBlock: samplesPerBlock,
      decodedFrames: decodedFrames,
      coefficients: coefficients,
      output: output,
      outputOffset: outputOffset,
    );
    if (!isSupported) {
      throw UnsupportedError(
        'Native Microsoft ADPCM WAV normalization is unavailable.',
      );
    }
    final coefficientBuffer = _MsAdpcmCoefficientBuffer(coefficients);
    try {
      _convertChunks(
        source: source,
        sourceOffset: sourceOffset,
        channels: channels,
        blockAlign: blockAlign,
        samplesPerBlock: samplesPerBlock,
        decodedFrames: decodedFrames,
        coefficients: coefficientBuffer.pointer,
        coefficientCount: coefficientBuffer.count,
        output: output,
        outputOffset: outputOffset,
        blockCount: layout.blockCount,
      );
    } finally {
      coefficientBuffer.dispose();
    }
    return CryptoNativeWavConversionStats(
      convertedSamples: decodedFrames * channels,
      nonFiniteSamples: 0,
      clippedSamples: 0,
    );
  }

  static _MsAdpcmConversionLayout _validateLayout({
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
    if (sourceOffset < 0 ||
        sourceLength <= 0 ||
        sourceOffset > source.length - sourceLength ||
        channels <= 0 ||
        channels > 2 ||
        blockAlign <= channels * 7 ||
        blockAlign > _maximumInputChunkBytes ||
        sourceLength % blockAlign != 0 ||
        outputOffset < 0 ||
        coefficients.length < 2 ||
        coefficients.length > 64 ||
        coefficients.length.isOdd ||
        coefficients.any((value) => value < -0x8000 || value > 0x7fff)) {
      throw RangeError(
        'Native Microsoft ADPCM WAV conversion range is invalid.',
      );
    }
    final payloadBytes = blockAlign - (channels * 7);
    final expectedSamplesPerBlock = 2 + ((payloadBytes * 2) ~/ channels);
    if ((payloadBytes * 2) % channels != 0 ||
        samplesPerBlock != expectedSamplesPerBlock) {
      throw ArgumentError('Microsoft ADPCM WAV block layout is invalid.');
    }
    final blockCount = sourceLength ~/ blockAlign;
    final minimumFrames = ((blockCount - 1) * samplesPerBlock) + 1;
    final maximumFrames = blockCount * samplesPerBlock;
    final outputLength = decodedFrames * channels * 2;
    if (decodedFrames < minimumFrames ||
        decodedFrames > maximumFrames ||
        outputOffset > output.length - outputLength) {
      throw RangeError('Native Microsoft ADPCM WAV output range is invalid.');
    }
    return _MsAdpcmConversionLayout(blockCount: blockCount);
  }

  static void _convertChunks({
    required Uint8List source,
    required int sourceOffset,
    required int channels,
    required int blockAlign,
    required int samplesPerBlock,
    required int decodedFrames,
    required Pointer<Int16> coefficients,
    required int coefficientCount,
    required Uint8List output,
    required int outputOffset,
    required int blockCount,
  }) {
    final buffers = CryptoNativeWavChunkBuffers(
      inputCapacity: _maximumInputChunkBytes,
      outputCapacity: _maximumOutputChunkBytes,
    );
    final blocksPerChunk = _maximumInputChunkBytes ~/ blockAlign;
    var consumedBlocks = 0;
    var producedFrames = 0;
    try {
      while (consumedBlocks < blockCount) {
        final chunkBlocks = math.min(
          blocksPerChunk,
          blockCount - consumedBlocks,
        );
        final inputLength = chunkBlocks * blockAlign;
        final lastChunk = consumedBlocks + chunkBlocks == blockCount;
        final outputFrames = lastChunk
            ? decodedFrames - producedFrames
            : chunkBlocks * samplesPerBlock;
        final outputLength = outputFrames * channels * 2;
        buffers.input
            .asTypedList(inputLength)
            .setRange(
              0,
              inputLength,
              source,
              sourceOffset + (consumedBlocks * blockAlign),
            );
        _check(
          cvtStegoWavMsAdpcmToPcm16(
            buffers.input,
            inputLength,
            channels,
            blockAlign,
            samplesPerBlock,
            outputFrames,
            coefficients,
            coefficientCount,
            buffers.output,
            outputLength,
          ),
        );
        final producedBytes = producedFrames * channels * 2;
        output.setRange(
          outputOffset + producedBytes,
          outputOffset + producedBytes + outputLength,
          buffers.output.asTypedList(outputLength),
        );
        consumedBlocks += chunkBlocks;
        producedFrames += outputFrames;
      }
    } finally {
      buffers.dispose();
    }
    if (producedFrames != decodedFrames) {
      throw const CryptoNativeException(
        operation: 'wav_ms_adpcm_to_pcm16_result',
        code: 5,
      );
    }
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(
        operation: 'wav_ms_adpcm_to_pcm16',
        code: code,
      );
    }
  }
}

final class _MsAdpcmCoefficientBuffer {
  factory _MsAdpcmCoefficientBuffer(List<int> values) {
    final pointer = calloc<Int16>(values.length);
    try {
      pointer.asTypedList(values.length).setAll(0, values);
      return _MsAdpcmCoefficientBuffer._(
        pointer: pointer,
        count: values.length ~/ 2,
      );
    } catch (_) {
      wipeSensitiveListBestEffort(pointer.asTypedList(values.length));
      calloc.free(pointer);
      rethrow;
    }
  }

  _MsAdpcmCoefficientBuffer._({required this.pointer, required this.count});

  final Pointer<Int16> pointer;
  final int count;
  bool _disposed = false;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final valueCount = count * 2;
    wipeSensitiveListBestEffort(pointer.asTypedList(valueCount));
    calloc.free(pointer);
  }
}

final class _MsAdpcmConversionLayout {
  const _MsAdpcmConversionLayout({required this.blockCount});

  final int blockCount;
}
