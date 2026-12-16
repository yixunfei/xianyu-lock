import 'dart:ffi';

import 'package:ffi/ffi.dart';

final class CryptoNativeWavChunkBuffers {
  factory CryptoNativeWavChunkBuffers({
    required int inputCapacity,
    required int outputCapacity,
  }) {
    if (inputCapacity <= 0 || outputCapacity <= 0) {
      throw ArgumentError('Native WAV chunk capacities must be positive.');
    }
    final input = calloc<Uint8>(inputCapacity);
    try {
      return CryptoNativeWavChunkBuffers._(
        inputCapacity: inputCapacity,
        outputCapacity: outputCapacity,
        input: input,
        output: calloc<Uint8>(outputCapacity),
      );
    } catch (_) {
      input.asTypedList(inputCapacity).fillRange(0, inputCapacity, 0);
      calloc.free(input);
      rethrow;
    }
  }

  CryptoNativeWavChunkBuffers._({
    required this.inputCapacity,
    required this.outputCapacity,
    required this.input,
    required this.output,
  });

  final int inputCapacity;
  final int outputCapacity;
  final Pointer<Uint8> input;
  final Pointer<Uint8> output;
  bool _disposed = false;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    if (input != nullptr) {
      input.asTypedList(inputCapacity).fillRange(0, inputCapacity, 0);
      calloc.free(input);
    }
    if (output != nullptr) {
      output.asTypedList(outputCapacity).fillRange(0, outputCapacity, 0);
      calloc.free(output);
    }
  }
}
