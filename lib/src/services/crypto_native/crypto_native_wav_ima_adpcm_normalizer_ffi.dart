import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'crypto_native.dart';
import 'crypto_native_wav_chunk_buffers.dart';
import 'crypto_native_wav_ima_adpcm_bindings.dart';
import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavImaAdpcmNormalizer {
  static const int capability = 1 << 34;
  static const int _maximumInputChunkBytes = 512 * 1024;
  static const int _maximumOutputChunkBytes = _maximumInputChunkBytes * 4;
  static const int nativeScratchBytes =
      _maximumInputChunkBytes + _maximumOutputChunkBytes;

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
      output: output,
      outputOffset: outputOffset,
    );
    if (!isSupported) {
      throw UnsupportedError(
        'Native IMA ADPCM WAV normalization is unavailable.',
      );
    }
    _convertChunks(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      channels: channels,
      blockAlign: blockAlign,
      samplesPerBlock: samplesPerBlock,
      decodedFrames: decodedFrames,
      output: output,
      outputOffset: outputOffset,
      blockCount: layout.blockCount,
    );
    return CryptoNativeWavConversionStats(
      convertedSamples: decodedFrames * channels,
      nonFiniteSamples: 0,
      clippedSamples: 0,
    );
  }

  static _ImaAdpcmConversionLayout _validateLayout({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int channels,
    required int blockAlign,
    required int samplesPerBlock,
    required int decodedFrames,
    required Uint8List output,
    required int outputOffset,
  }) {
    if (sourceOffset < 0 ||
        sourceLength <= 0 ||
        sourceOffset > source.length - sourceLength ||
        channels <= 0 ||
        channels > 32 ||
        blockAlign <= channels * 4 ||
        blockAlign > _maximumInputChunkBytes ||
        sourceLength % blockAlign != 0 ||
        outputOffset < 0) {
      throw RangeError('Native IMA ADPCM WAV conversion range is invalid.');
    }
    final payloadBytes = blockAlign - (channels * 4);
    final expectedSamplesPerBlock = 1 + ((payloadBytes * 2) ~/ channels);
    if (payloadBytes % (channels * 4) != 0 ||
        samplesPerBlock != expectedSamplesPerBlock) {
      throw ArgumentError('IMA ADPCM WAV block layout is invalid.');
    }
    final blockCount = sourceLength ~/ blockAlign;
    final minimumFrames = ((blockCount - 1) * samplesPerBlock) + 1;
    final maximumFrames = blockCount * samplesPerBlock;
    final outputLength = decodedFrames * channels * 2;
    if (decodedFrames < minimumFrames ||
        decodedFrames > maximumFrames ||
        outputOffset > output.length - outputLength) {
      throw RangeError('Native IMA ADPCM WAV output range is invalid.');
    }
    return _ImaAdpcmConversionLayout(blockCount: blockCount);
  }

  static void _convertChunks({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int channels,
    required int blockAlign,
    required int samplesPerBlock,
    required int decodedFrames,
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
          cvtStegoWavImaAdpcmToPcm16(
            buffers.input,
            inputLength,
            channels,
            blockAlign,
            samplesPerBlock,
            outputFrames,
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
        operation: 'wav_ima_adpcm_to_pcm16_result',
        code: 5,
      );
    }
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(
        operation: 'wav_ima_adpcm_to_pcm16',
        code: code,
      );
    }
  }
}

final class _ImaAdpcmConversionLayout {
  const _ImaAdpcmConversionLayout({required this.blockCount});

  final int blockCount;
}
