import 'dart:convert';
import 'dart:typed_data';

import 'crypto_native.dart';

/// Small compatibility surface for SHA-256 call sites that need one-shot and
/// chunked hashing without keeping a Dart cryptographic implementation alive.
final CryptoNativeSha256 sha256 = CryptoNativeSha256._();

final class CryptoNativeDigest {
  CryptoNativeDigest._(this.bytes);

  final Uint8List bytes;

  @override
  String toString() {
    final output = StringBuffer();
    for (final byte in bytes) {
      output.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return output.toString();
  }

  @override
  bool operator ==(Object other) {
    if (other is! CryptoNativeDigest || other.bytes.length != bytes.length) {
      return false;
    }
    var difference = 0;
    for (var index = 0; index < bytes.length; index += 1) {
      difference |= bytes[index] ^ other.bytes[index];
    }
    return difference == 0;
  }

  @override
  int get hashCode => Object.hashAll(bytes);
}

typedef Digest = CryptoNativeDigest;

final class CryptoNativeSha256 {
  const CryptoNativeSha256._();

  CryptoNativeDigest convert(List<int> input) {
    final owned = input is Uint8List ? input : Uint8List.fromList(input);
    if (owned.length > _CryptoNativeSha256Sink._maximumNativeUpdateBytes) {
      final session = CryptoNative.createHashSession(
        CryptoNativeHashAlgorithm.sha256,
      );
      try {
        for (var offset = 0; offset < owned.length;) {
          final end =
              (offset + _CryptoNativeSha256Sink._maximumNativeUpdateBytes)
                  .clamp(offset, owned.length);
          session.update(Uint8List.sublistView(owned, offset, end));
          offset = end;
        }
        return CryptoNativeDigest._(session.finish());
      } finally {
        session.dispose();
      }
    }
    return CryptoNativeDigest._(
      CryptoNative.hash(
        algorithm: CryptoNativeHashAlgorithm.sha256,
        input: owned,
      ),
    );
  }

  ByteConversionSink startChunkedConversion(Sink<CryptoNativeDigest> output) {
    return _CryptoNativeSha256Sink(output);
  }
}

final class _CryptoNativeSha256Sink implements ByteConversionSink {
  _CryptoNativeSha256Sink(this._output)
    : _session = CryptoNative.createHashSession(
        CryptoNativeHashAlgorithm.sha256,
      );

  static const int _maximumNativeUpdateBytes = 16 * 1024 * 1024;

  final Sink<CryptoNativeDigest> _output;
  final CryptoNativeHashSession _session;
  bool _closed = false;

  @override
  void add(List<int> chunk) {
    addSlice(chunk, 0, chunk.length, false);
  }

  @override
  void addSlice(List<int> chunk, int start, int end, bool isLast) {
    if (_closed) {
      throw StateError('SHA-256 input is already closed.');
    }
    RangeError.checkValidRange(start, end, chunk.length);
    var offset = start;
    while (offset < end) {
      final next = (offset + _maximumNativeUpdateBytes).clamp(offset, end);
      _session.update(
        chunk is Uint8List
            ? Uint8List.sublistView(chunk, offset, next)
            : Uint8List.fromList(chunk.sublist(offset, next)),
      );
      offset = next;
    }
    if (isLast) {
      close();
    }
  }

  @override
  void close() {
    if (_closed) {
      return;
    }
    _closed = true;
    final digest = _session.finish();
    _output
      ..add(CryptoNativeDigest._(digest))
      ..close();
  }
}
