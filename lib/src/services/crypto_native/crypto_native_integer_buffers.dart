import 'dart:ffi';
import 'dart:math' as math;

import 'package:ffi/ffi.dart';
import 'package:meta/meta.dart';

import 'crypto_native_bindings.dart';
import 'crypto_native_models.dart';

@internal
final class CryptoNativeUint32Buffer {
  CryptoNativeUint32Buffer(List<int> values)
    : length = values.length,
      pointer = calloc<Uint32>(math.max(1, values.length)) {
    pointer.asTypedList(length).setAll(0, values);
  }

  final int length;
  final Pointer<Uint32> pointer;
  bool _disposed = false;

  List<int> get values {
    if (_disposed) {
      throw StateError('Native crypto buffer is disposed.');
    }
    return List<int>.of(pointer.asTypedList(length));
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final bytes = pointer.cast<Uint8>();
    try {
      _checkSecureZero(cvtCryptoSecureZero(bytes, length * sizeOf<Uint32>()));
    } finally {
      calloc.free(pointer);
    }
  }
}

@internal
final class CryptoNativeUint64Buffer {
  CryptoNativeUint64Buffer(List<int> values)
    : length = values.length,
      pointer = calloc<Uint64>(math.max(1, values.length)) {
    pointer.asTypedList(length).setAll(0, values);
  }

  final int length;
  final Pointer<Uint64> pointer;
  bool _disposed = false;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    final bytes = pointer.cast<Uint8>();
    try {
      _checkSecureZero(cvtCryptoSecureZero(bytes, length * sizeOf<Uint64>()));
    } finally {
      calloc.free(pointer);
    }
  }
}

void _checkSecureZero(int code) {
  if (code != 0) {
    throw CryptoNativeException(operation: 'secure_zero', code: code);
  }
}
