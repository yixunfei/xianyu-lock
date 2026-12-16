import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../application/text_steganography_session.dart';
import '../domain/text_steganography_models.dart';
import 'text_steganography_batch_codec.dart';
import 'text_steganography_native_bindings.dart';

typedef TextSteganographyNativeInspectionCall = int Function(
  Pointer<Uint8> input,
  int inputLength,
  int profileId,
  Pointer<Uint64> output,
  int outputCapacity,
  Pointer<IntPtr> outputLength,
);

final class TextSteganographyNativePublicBuffer {
  TextSteganographyNativePublicBuffer._(this.pointer, this.length);

  factory TextSteganographyNativePublicBuffer.fromBytes(Uint8List bytes) {
    final pointer = calloc<Uint8>(bytes.length);
    pointer.asTypedList(bytes.length).setAll(0, bytes);
    return TextSteganographyNativePublicBuffer._(pointer, bytes.length);
  }

  final Pointer<Uint8> pointer;
  final int length;

  void dispose() => calloc.free(pointer);
}

void validateTextSteganographyEncodedBound(int inputLength, int bound) {
  if (bound < inputLength ||
      bound > TextSteganographyBatchCodec.maximumEncodedWireBound) {
    throw const TextSteganographyNativeException(
      operation: 'text_steganography_encoded_bound',
      code: 5,
    );
  }
}

Uint64List inspectTextSteganographyCarriers(
  List<String> carriers,
  TextSteganographyProfileId profile, {
  TextSteganographyNativeInspectionCall inspect = cvtStegoTextInspectCarriers,
}) {
  final input = TextSteganographyNativePublicBuffer.fromBytes(
    TextSteganographyBatchCodec.encode(carriers),
  );
  final output = calloc<Uint64>(carriers.length);
  final outputLength = calloc<IntPtr>();
  try {
    checkTextSteganographyNative(
      inspect(
        input.pointer,
        input.length,
        profile.nativeId,
        output,
        carriers.length,
        outputLength,
      ),
      'text_steganography_inspect_carriers',
    );
    if (outputLength.value != carriers.length) {
      throw const TextSteganographyNativeException(
        operation: 'text_steganography_inspect_carriers_facts',
        code: 5,
      );
    }
    return Uint64List.fromList(output.asTypedList(outputLength.value));
  } finally {
    input.dispose();
    calloc.free(output);
    calloc.free(outputLength);
  }
}

void checkTextSteganographyNative(int code, String operation) {
  if (code != 0) {
    throw TextSteganographyNativeException(operation: operation, code: code);
  }
}
