import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'veracrypt_container_access.dart';

/// Adapts an explicit-offset native container lease to the asynchronous
/// [RandomAccessFile] surface already used by the VeraCrypt crypto session.
///
/// The adapter owns [lease]. Synchronous operations are deliberately rejected
/// because a method-channel-backed native handle cannot implement them without
/// blocking the Flutter platform thread.
final class VeraCryptLeasedRandomAccessFile implements RandomAccessFile {
  VeraCryptLeasedRandomAccessFile._({
    required this._lease,
    required this._originalLength,
  });

  static Future<VeraCryptLeasedRandomAccessFile> open(
    VeraCryptContainerAccessLease lease,
  ) async {
    final length = await lease.length();
    return VeraCryptLeasedRandomAccessFile._(
      lease: lease,
      originalLength: length,
    );
  }

  final VeraCryptContainerAccessLease _lease;
  final int _originalLength;
  Future<void> _operationTail = Future<void>.value();
  int _position = 0;
  bool _closed = false;

  VeraCryptContainerAccessLease get lease => _lease;

  @override
  String get path => _lease.absolutePath;

  @override
  Future<void> close() {
    if (_closed) {
      return _operationTail;
    }
    _closed = true;
    return _serializeAllowClosed(_lease.close);
  }

  @override
  void closeSync() => _unsupportedSync('closeSync');

  @override
  Future<int> readByte() async {
    final bytes = await read(1);
    return bytes.isEmpty ? -1 : bytes.single;
  }

  @override
  int readByteSync() => _unsupportedSync('readByteSync');

  @override
  Future<Uint8List> read(int bytes) {
    RangeError.checkNotNegative(bytes, 'bytes');
    return _serialize(() async {
      final readable = math.min(bytes, _originalLength - _position);
      if (readable == 0) {
        return Uint8List(0);
      }
      final result = await _lease.readAt(_position, readable);
      _position += result.length;
      return result;
    });
  }

  @override
  Uint8List readSync(int bytes) => _unsupportedSync('readSync');

  @override
  Future<int> readInto(List<int> buffer, [int start = 0, int? end]) async {
    final checkedEnd = RangeError.checkValidRange(
      start,
      end,
      buffer.length,
      'start',
      'end',
    );
    final bytes = await read(checkedEnd - start);
    buffer.setRange(start, start + bytes.length, bytes);
    return bytes.length;
  }

  @override
  int readIntoSync(List<int> buffer, [int start = 0, int? end]) =>
      _unsupportedSync('readIntoSync');

  @override
  Future<RandomAccessFile> writeByte(int value) {
    RangeError.checkValueInInterval(value, 0, 255, 'value');
    return writeFrom(<int>[value]);
  }

  @override
  int writeByteSync(int value) => _unsupportedSync('writeByteSync');

  @override
  Future<RandomAccessFile> writeFrom(
    List<int> buffer, [
    int start = 0,
    int? end,
  ]) {
    final checkedEnd = RangeError.checkValidRange(
      start,
      end,
      buffer.length,
      'start',
      'end',
    );
    final bytes = Uint8List(checkedEnd - start)
      ..setRange(0, checkedEnd - start, buffer, start);
    return _serialize(() async {
      _ensureRange(_position, bytes.length);
      await _lease.writeAt(_position, bytes);
      _position += bytes.length;
      return this;
    });
  }

  @override
  void writeFromSync(List<int> buffer, [int start = 0, int? end]) =>
      _unsupportedSync('writeFromSync');

  @override
  Future<RandomAccessFile> writeString(
    String string, {
    Encoding encoding = utf8,
  }) => writeFrom(encoding.encode(string));

  @override
  void writeStringSync(String string, {Encoding encoding = utf8}) =>
      _unsupportedSync('writeStringSync');

  @override
  Future<int> position() => _serialize(() async => _position);

  @override
  int positionSync() => _unsupportedSync('positionSync');

  @override
  Future<RandomAccessFile> setPosition(int position) {
    if (position < 0 || position > _originalLength) {
      throw RangeError.range(position, 0, _originalLength, 'position');
    }
    return _serialize(() async {
      _position = position;
      return this;
    });
  }

  @override
  void setPositionSync(int position) => _unsupportedSync('setPositionSync');

  @override
  Future<RandomAccessFile> truncate(int length) {
    if (length != _originalLength) {
      throw UnsupportedError('A VeraCrypt container lease has a fixed length.');
    }
    return _serialize(() async => this);
  }

  @override
  void truncateSync(int length) => _unsupportedSync('truncateSync');

  @override
  Future<int> length() => _serialize(_lease.length);

  @override
  int lengthSync() => _unsupportedSync('lengthSync');

  @override
  Future<RandomAccessFile> flush() {
    return _serialize(() async {
      await _lease.flush();
      return this;
    });
  }

  @override
  void flushSync() => _unsupportedSync('flushSync');

  @override
  Future<RandomAccessFile> lock([
    FileLock mode = FileLock.exclusive,
    int start = 0,
    int end = -1,
  ]) => throw UnsupportedError(
    'The native VeraCrypt lease owns the stable file lock.',
  );

  @override
  void lockSync([
    FileLock mode = FileLock.exclusive,
    int start = 0,
    int end = -1,
  ]) => _unsupportedSync('lockSync');

  @override
  Future<RandomAccessFile> unlock([int start = 0, int end = -1]) =>
      throw UnsupportedError(
        'The native VeraCrypt lease lock lives until the lease is closed.',
      );

  @override
  void unlockSync([int start = 0, int end = -1]) =>
      _unsupportedSync('unlockSync');

  void _ensureRange(int offset, int length) {
    if (length > _originalLength - offset) {
      throw RangeError('The write crosses the fixed container boundary.');
    }
  }

  Future<T> _serialize<T>(Future<T> Function() operation) {
    if (_closed) {
      throw StateError('The VeraCrypt container lease is closed.');
    }
    return _enqueue(operation);
  }

  Future<void> _serializeAllowClosed(Future<void> Function() operation) =>
      _enqueue(operation);

  Future<T> _enqueue<T>(Future<T> Function() operation) {
    final previous = _operationTail;
    final complete = Completer<void>();
    _operationTail = complete.future;
    return (() async {
      await previous;
      try {
        return await operation();
      } finally {
        complete.complete();
      }
    })();
  }

  Never _unsupportedSync(String operation) =>
      throw UnsupportedError('$operation is unavailable for a native lease.');
}
