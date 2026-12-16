import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_random_access_adapter.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('adapts cursor operations to explicit-offset lease I/O', () async {
    final lease = _MemoryContainerLease(<int>[0, 1, 2, 3, 4, 5]);
    final file = await VeraCryptLeasedRandomAccessFile.open(lease);

    await file.setPosition(2);
    expect(await file.read(3), Uint8List.fromList(<int>[2, 3, 4]));
    expect(await file.position(), 5);

    await file.setPosition(1);
    await file.writeFrom(<int>[9, 8, 7]);
    await file.flush();

    expect(lease.bytes, <int>[0, 9, 8, 7, 4, 5]);
    expect(lease.flushCount, 1);
    await file.close();
    expect(lease.isClosed, isTrue);
  });

  test(
    'serializes concurrent cursor operations and rejects resizing',
    () async {
      final lease = _MemoryContainerLease(<int>[0, 1, 2, 3, 4, 5]);
      final file = await VeraCryptLeasedRandomAccessFile.open(lease);

      await Future.wait(<Future<Object?>>[
        file.setPosition(1),
        file.read(2),
        file.writeFrom(<int>[8, 9]),
      ]);

      expect(lease.bytes, <int>[0, 1, 2, 8, 9, 5]);
      expect(() => file.truncate(5), throwsUnsupportedError);
      expect(() => file.setPosition(7), throwsRangeError);
      await file.close();
    },
  );

  test('rejects synchronous access and operations after close', () async {
    final lease = _MemoryContainerLease(<int>[1, 2, 3]);
    final file = await VeraCryptLeasedRandomAccessFile.open(lease);

    expect(file.lengthSync, throwsUnsupportedError);
    await file.close();
    await file.close();

    expect(() => file.read(1), throwsStateError);
    expect(lease.closeCount, 1);
  });

  test('owns queued write bytes before caller mutation', () async {
    final lease = _MemoryContainerLease(<int>[0, 0, 0, 0]);
    final file = await VeraCryptLeasedRandomAccessFile.open(lease);
    addTearDown(file.close);
    final source = <int>[1, 2, 3, 4];
    lease.blockNextWrite();

    final write = file.writeFrom(source, 1, 3);
    await lease.writeStarted.timeout(const Duration(seconds: 2));
    source[1] = 8;
    source[2] = 9;
    lease.releaseWrite();
    await write.timeout(const Duration(seconds: 2));

    expect(lease.bytes, <int>[2, 3, 0, 0]);
  });
}

final class _MemoryContainerLease implements VeraCryptContainerAccessLease {
  _MemoryContainerLease(List<int> bytes) : bytes = Uint8List.fromList(bytes);

  final Uint8List bytes;
  int flushCount = 0;
  int closeCount = 0;
  Completer<void>? _writeGate;
  Completer<void>? _writeStarted;

  Future<void> get writeStarted =>
      _writeStarted?.future ?? Future<void>.value();

  void blockNextWrite() {
    _writeGate = Completer<void>();
    _writeStarted = Completer<void>();
  }

  void releaseWrite() {
    final gate = _writeGate;
    if (gate != null && !gate.isCompleted) {
      gate.complete();
    }
  }

  @override
  String get absolutePath => r'C:\test\container.hc';

  @override
  VeraCryptContainerIdentity get identity => const VeraCryptContainerIdentity(
    volumeSerial: '000000001234abcd',
    fileIndex: '00112233445566778899aabbccddeeff',
  );

  @override
  bool isClosed = false;

  @override
  Future<void> close() async {
    if (isClosed) {
      return;
    }
    isClosed = true;
    closeCount += 1;
  }

  @override
  Future<VeraCryptContainerAccessState> captureState() async {
    _ensureOpen();
    return VeraCryptContainerAccessState(
      identity: identity,
      length: bytes.length,
      modifiedMicrosUtc: 123456789,
    );
  }

  @override
  Future<void> flush() async {
    _ensureOpen();
    flushCount += 1;
  }

  @override
  Future<int> length() async {
    _ensureOpen();
    return bytes.length;
  }

  @override
  Future<Uint8List> readAt(int offset, int length) async {
    _ensureOpen();
    return Uint8List.fromList(bytes.sublist(offset, offset + length));
  }

  @override
  Future<VeraCryptContainerIdentity> verifyIdentity() async {
    _ensureOpen();
    return identity;
  }

  @override
  Future<void> writeAt(int offset, Uint8List source) async {
    _ensureOpen();
    final started = _writeStarted;
    final gate = _writeGate;
    if (started != null && !started.isCompleted) {
      started.complete();
    }
    await gate?.future;
    if (identical(_writeStarted, started)) {
      _writeStarted = null;
    }
    if (identical(_writeGate, gate)) {
      _writeGate = null;
    }
    _ensureOpen();
    bytes.setRange(offset, offset + source.length, source);
  }

  void _ensureOpen() {
    if (isClosed) {
      throw StateError('closed');
    }
  }
}
