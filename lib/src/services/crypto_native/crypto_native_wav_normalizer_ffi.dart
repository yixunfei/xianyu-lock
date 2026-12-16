import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto_native.dart';
import 'crypto_native_wav_bindings.dart';
import 'crypto_native_wav_chunk_buffers.dart';
import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavNormalizer {
  static const int capability = 1 << 32;
  static const int _maximumInputChunkBytes = 1024 * 1024;
  static const int nativeScratchBytes = (1536 * 1024) + 16;

  static bool get isSupported =>
      CryptoNative.isSupported &&
      CryptoNative.capabilities & capability == capability;

  static CryptoNativeWavConversionStats convertFloatToPcm16({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int bitsPerSample,
    required Uint8List output,
    required int outputOffset,
  }) {
    final layout = _validateLayout(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      bitsPerSample: bitsPerSample,
      output: output,
      outputOffset: outputOffset,
    );
    if (!isSupported) {
      throw UnsupportedError('Native WAV normalization is unavailable.');
    }
    return _convertChunks(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      bitsPerSample: bitsPerSample,
      output: output,
      outputOffset: outputOffset,
      layout: layout,
    );
  }

  static _FloatConversionLayout _validateLayout({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int bitsPerSample,
    required Uint8List output,
    required int outputOffset,
  }) {
    final bytesPerSample = switch (bitsPerSample) {
      32 => 4,
      64 => 8,
      _ => throw ArgumentError.value(bitsPerSample, 'bitsPerSample'),
    };
    if (sourceOffset < 0 ||
        sourceLength <= 0 ||
        sourceOffset > source.length - sourceLength ||
        sourceLength % bytesPerSample != 0 ||
        outputOffset < 0) {
      throw RangeError('Native WAV conversion range is invalid.');
    }
    final sampleCount = sourceLength ~/ bytesPerSample;
    final outputLength = sampleCount * 2;
    if (outputOffset > output.length - outputLength) {
      throw RangeError('Native WAV conversion output is too small.');
    }
    return _FloatConversionLayout(
      bytesPerSample: bytesPerSample,
      sampleCount: sampleCount,
      outputLength: outputLength,
    );
  }

  static CryptoNativeWavConversionStats _convertChunks({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required int bitsPerSample,
    required Uint8List output,
    required int outputOffset,
    required _FloatConversionLayout layout,
  }) {
    final outputCapacity = _maximumInputChunkBytes ~/ 2;
    final buffers = CryptoNativeWavChunkBuffers(
      inputCapacity: _maximumInputChunkBytes,
      outputCapacity: outputCapacity,
    );
    final nonFinite = calloc<Uint64>();
    final clipped = calloc<Uint64>();
    var totalNonFinite = 0;
    var totalClipped = 0;
    var consumed = 0;
    var produced = 0;
    try {
      while (consumed < sourceLength) {
        final inputLength = math.min(
          _maximumInputChunkBytes,
          sourceLength - consumed,
        );
        final outputLength = (inputLength ~/ layout.bytesPerSample) * 2;
        buffers.input
            .asTypedList(inputLength)
            .setRange(0, inputLength, source, sourceOffset + consumed);
        _check(
          cvtStegoWavFloatToPcm16(
            buffers.input,
            inputLength,
            bitsPerSample,
            buffers.output,
            outputLength,
            nonFinite,
            clipped,
          ),
        );
        output.setRange(
          outputOffset + produced,
          outputOffset + produced + outputLength,
          buffers.output.asTypedList(outputLength),
        );
        totalNonFinite += nonFinite.value;
        totalClipped += clipped.value;
        consumed += inputLength;
        produced += outputLength;
      }
    } finally {
      buffers.dispose();
      nonFinite.value = 0;
      clipped.value = 0;
      calloc.free(nonFinite);
      calloc.free(clipped);
    }
    if (produced != layout.outputLength ||
        totalNonFinite > layout.sampleCount ||
        totalClipped > layout.sampleCount) {
      throw const CryptoNativeException(
        operation: 'wav_float_to_pcm16_result',
        code: 5,
      );
    }
    return CryptoNativeWavConversionStats(
      convertedSamples: layout.sampleCount,
      nonFiniteSamples: totalNonFinite,
      clippedSamples: totalClipped,
    );
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(operation: 'wav_float_to_pcm16', code: code);
    }
  }
}

final class _FloatConversionLayout {
  const _FloatConversionLayout({
    required this.bytesPerSample,
    required this.sampleCount,
    required this.outputLength,
  });

  final int bytesPerSample;
  final int sampleCount;
  final int outputLength;
}
