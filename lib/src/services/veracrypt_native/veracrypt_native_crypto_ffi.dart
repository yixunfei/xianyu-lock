import 'dart:ffi';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../crypto_native/native_background_call.dart';
import '../crypto_native/veracrypt_background_bindings.dart';
import 'veracrypt_native_bindings.dart';

final class VeraCryptNativeCrypto {
  const VeraCryptNativeCrypto._();

  static const int _expectedAbiVersion = 1;

  static bool get isSupported => abiVersion == _expectedAbiVersion;

  static int get abiVersion => cvtVeraCryptCoreAbiVersion();

  static Uint8List randomBytes(int length) {
    if (length <= 0) {
      throw ArgumentError.value(length, 'length');
    }
    final buffer = VeraCryptNativeBuffer(length);
    try {
      _check(cvtVeraCryptRandomFill(buffer.pointer, length), 'random_fill');
      return Uint8List.fromList(buffer.bytes);
    } finally {
      buffer.dispose();
    }
  }

  static Future<void> fillRandomAsync(VeraCryptNativeBuffer buffer) async {
    if (buffer.length == 0) return;
    _check(
      await runNativeBackgroundCall(
        (status) => vcRandomFillStart(buffer.pointer, buffer.length, status),
      ),
      'random_fill',
    );
  }

  static void fillRandom(VeraCryptNativeBuffer buffer) {
    if (buffer.length == 0) {
      return;
    }
    _check(
      cvtVeraCryptRandomFill(buffer.pointer, buffer.length),
      'random_fill',
    );
  }

  static void _check(int code, String operation) {
    if (code != 0) {
      throw VeraCryptNativeException(operation: operation, code: code);
    }
  }
}

final class VeraCryptNativeBuffer {
  VeraCryptNativeBuffer(this.length)
    : _pointer = calloc<Uint8>(math.max(1, length)) {
    if (length < 0) {
      calloc.free(_pointer);
      throw ArgumentError.value(length, 'length');
    }
  }

  final int length;
  final Pointer<Uint8> _pointer;
  bool _disposed = false;

  Pointer<Uint8> get pointer {
    if (_disposed) {
      throw StateError('Native VeraCrypt buffer is disposed.');
    }
    return _pointer;
  }

  Uint8List get bytes => pointer.asTypedList(length);

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    try {
      VeraCryptNativeCrypto._check(
        cvtVeraCryptSecureZero(_pointer, length),
        'secure_zero',
      );
    } finally {
      calloc.free(_pointer);
    }
  }
}

final class VeraCryptNativeException implements Exception {
  const VeraCryptNativeException({required this.operation, required this.code});

  final String operation;
  final int code;

  @override
  String toString() => 'Native VeraCrypt $operation failed (code $code).';
}
