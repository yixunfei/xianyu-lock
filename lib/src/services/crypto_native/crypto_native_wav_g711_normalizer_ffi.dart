import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'crypto_native.dart';
import 'crypto_native_wav_chunk_buffers.dart';
import 'crypto_native_wav_g711_bindings.dart';
import 'crypto_native_wav_models.dart';

export 'crypto_native_wav_models.dart';

abstract final class CryptoNativeWavG711Normalizer {
  static const int capability = 1 << 33;
  static const int _maximumInputChunkBytes = 512 * 1024;
  static const int nativeScratchBytes = 1536 * 1024;

  static bool get isSupported =>
      CryptoNative.isSupported &&
      CryptoNative.capabilities & capability == capability;

  static CryptoNativeWavConversionStats convertToPcm16({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required CryptoNativeWavG711Codec codec,
    required Uint8List output,
    required int outputOffset,
  }) {
    _validateRanges(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      output: output,
      outputOffset: outputOffset,
    );
    if (!isSupported) {
      throw UnsupportedError('Native G.711 WAV normalization is unavailable.');
    }
    _convertChunks(
      source: source,
      sourceOffset: sourceOffset,
      sourceLength: sourceLength,
      codec: codec,
      output: output,
      outputOffset: outputOffset,
    );
    return CryptoNativeWavConversionStats(
      convertedSamples: sourceLength,
      nonFiniteSamples: 0,
      clippedSamples: 0,
    );
  }

  static void _validateRanges({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required Uint8List output,
    required int outputOffset,
  }) {
    if (sourceOffset < 0 ||
        sourceLength <= 0 ||
        sourceOffset > source.length - sourceLength ||
        outputOffset < 0 ||
        outputOffset > output.length - (sourceLength * 2)) {
      throw RangeError('Native G.711 WAV conversion range is invalid.');
    }
  }

  static void _convertChunks({
    required Uint8List source,
    required int sourceOffset,
    required int sourceLength,
    required CryptoNativeWavG711Codec codec,
    required Uint8List output,
    required int outputOffset,
  }) {
    final buffers = CryptoNativeWavChunkBuffers(
      inputCapacity: _maximumInputChunkBytes,
      outputCapacity: _maximumInputChunkBytes * 2,
    );
    var consumed = 0;
    try {
      while (consumed < sourceLength) {
        final inputLength = math.min(
          _maximumInputChunkBytes,
          sourceLength - consumed,
        );
        final outputLength = inputLength * 2;
        buffers.input
            .asTypedList(inputLength)
            .setRange(0, inputLength, source, sourceOffset + consumed);
        _check(
          cvtStegoWavG711ToPcm16(
            buffers.input,
            inputLength,
            codec.nativeId,
            buffers.output,
            outputLength,
          ),
        );
        output.setRange(
          outputOffset + (consumed * 2),
          outputOffset + (consumed * 2) + outputLength,
          buffers.output.asTypedList(outputLength),
        );
        consumed += inputLength;
      }
    } finally {
      buffers.dispose();
    }
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(operation: 'wav_g711_to_pcm16', code: code);
    }
  }
}
