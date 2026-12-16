import 'dart:math' as math;
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';
import 'crypto_native.dart';

/// A [math.Random] adapter backed exclusively by the Rust operating-system
/// CSPRNG. Small scalar reads are buffered to avoid one FFI call per byte.
final class CryptoNativeRandom implements math.Random {
  CryptoNativeRandom({int bufferBytes = 4096}) : _bufferBytes = bufferBytes {
    if (bufferBytes <= 0) {
      throw ArgumentError.value(bufferBytes, 'bufferBytes', 'must be positive');
    }
  }

  static const int _maximumNextInt = 1 << 32;
  static const int _maximumRejectionAttempts = 128;
  static const int _uint32Range = 1 << 32;
  static const double _doubleUnit = 9007199254740992.0; // 2^53.

  final int _bufferBytes;
  Uint8List _buffer = Uint8List(0);
  int _offset = 0;
  bool _disposed = false;

  /// Returns a freshly allocated native-random byte array without using the
  /// scalar-read buffer.
  Uint8List nextBytes(int length) {
    _ensureActive();
    if (length < 0) {
      throw ArgumentError.value(length, 'length', 'must not be negative');
    }
    return length == 0 ? Uint8List(0) : CryptoNative.randomBytes(length);
  }

  @override
  bool nextBool() => (_nextByte() & 1) != 0;

  @override
  double nextDouble() {
    final high21 = _nextUint32() & 0x001fffff;
    final low32 = _nextUint32();
    return (high21 * _uint32Range + low32) / _doubleUnit;
  }

  @override
  int nextInt(int max) {
    if (max <= 0 || max > _maximumNextInt) {
      throw RangeError.range(max, 1, _maximumNextInt, 'max');
    }
    final acceptedRange = _uint32Range - (_uint32Range % max);
    for (var attempt = 0; attempt < _maximumRejectionAttempts; attempt += 1) {
      final candidate = _nextUint32();
      if (candidate < acceptedRange) {
        return candidate % max;
      }
    }
    throw StateError('Native random rejection sampling did not converge.');
  }

  int _nextUint32() {
    final first = _nextByte();
    final second = _nextByte();
    final third = _nextByte();
    final fourth = _nextByte();
    return (first << 24) | (second << 16) | (third << 8) | fourth;
  }

  int _nextByte() {
    _ensureActive();
    if (_offset >= _buffer.length) {
      if (_buffer.isNotEmpty) {
        wipeSensitiveListBestEffort(_buffer);
      }
      _buffer = CryptoNative.randomBytes(_bufferBytes);
      _offset = 0;
    }
    return _buffer[_offset++];
  }

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    wipeSensitiveListBestEffort(_buffer);
    _buffer = Uint8List(0);
    _offset = 0;
  }

  void _ensureActive() {
    if (_disposed) {
      throw StateError('CryptoNativeRandom is disposed.');
    }
  }
}
