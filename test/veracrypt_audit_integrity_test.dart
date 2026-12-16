import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_data_area_session.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_boot.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_errors.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_types.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/service/veracrypt_hidden_protection.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  _registerNameTests();
  _registerWriteProtectionTests();
  _registerRecoveryTests();
}

void _registerNameTests() {
  test('replacement name avoids a sibling short-name alias', () async {
    final session = _MemorySession(
      veraCryptTestSyntheticFat32DataAreaWithFiles(),
    );
    final volume = await openVeraCryptFat32Volume(session);
    final sibling = (await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: 'a long sibling filename.txt',
      size: 0,
      expectedSha256: sha256.convert([]).toString(),
      readChunk: (_, _) async => Uint8List(0),
    )).entry!;
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final original = root.entries.firstWhere((entry) => entry.size > 0);
    final replacement = await volume.replaceFileContents(
      entry: original,
      newName: sibling.name,
      newSize: 0,
      readChunk: (_, _) async => Uint8List(0),
    );
    expect(replacement.entry!.displayName, isNot(sibling.name));
    await volume.veracryptValidateForMutation();
  });

  for (final longName in [false, true]) {
    test('directory insertion preserves end marker (LFN: $longName)', () async {
      final session = _MemorySession(
        veraCryptTestSyntheticFat32DataAreaWithFiles(),
      );
      final volume = await openVeraCryptFat32Volume(session);
      final before = await volume.listDirectory(dirCluster: volume.rootCluster);
      final rootOffset = volume.clusterToDataAreaOffset(volume.rootCluster);
      var endOffset = rootOffset;
      while (session.bytes[endOffset] != 0) {
        endOffset += 32;
      }
      // Bytes beyond a FAT end marker are unspecified. A stale short entry
      // there must never become visible when the marker is consumed.
      final name = longName ? 'a newly inserted long filename.txt' : 'NEW.TXT';
      final slotCount = longName ? (name.length + 12) ~/ 13 + 1 : 1;
      final staleOffset = endOffset + slotCount * 32;
      session.bytes.setRange(
        staleOffset,
        staleOffset + 11,
        'GHOST   TXT'.codeUnits,
      );
      session.bytes[staleOffset + 11] = 0x20;
      final created = await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: name,
        size: 0,
        expectedSha256: sha256.convert([]).toString(),
        readChunk: (_, _) async => Uint8List(0),
      );
      expect(created.committed, isTrue);
      final after = await volume.listDirectory(dirCluster: volume.rootCluster);
      expect(after.entries.length, before.entries.length + 1);
      expect(after.entries.any((e) => e.name == 'GHOST.TXT'), isFalse);
      expect(session.bytes[staleOffset], 0);
    });
  }
}

void _registerWriteProtectionTests() {
  test('second FAT copy read failure latches indeterminate writes', () async {
    final session = _MemorySession(
      veraCryptTestSyntheticFat32DataAreaWithFiles(),
    );
    final volume = await openVeraCryptFat32Volume(session);
    session.failReadOffset =
        volume.fat0Offset +
        volume.sectorsPerFat * volume.bytesPerSector +
        7 * 4;
    await expectLater(
      volume.veracryptWriteFatEntryMirrored(7, 0x0fffffff),
      throwsStateError,
    );
    final writes = session.writes;
    expect(writes, 1);
    await expectLater(
      volume.veracryptWriteFatEntryMirrored(7, 0),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (e) => e.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
        ),
      ),
    );
    expect(session.writes, writes);
    expect(
      ByteData.sublistView(session.bytes)
          .getUint32(volume.fat0Offset + 7 * 4, Endian.little),
      0x0fffffff,
    );
  });
  test('protected range uses half-open interval boundaries', () {
    const range = VeraCryptProtectedRange(1024, 512);
    expect(range.intersects(1023, 1), isFalse);
    expect(range.intersects(1024, 1), isTrue);
    expect(range.intersects(1200, 1), isTrue);
    expect(range.intersects(1535, 1), isTrue);
    expect(range.intersects(1536, 1), isFalse);
    expect(range.intersects(1023, 2), isTrue);
    expect(range.intersects(1024, 0), isFalse);
  });

  test(
    'shared file chains reject deletion without changing any bytes',
    () async {
      final session = _MemorySession(
        veraCryptTestSyntheticFat32DataAreaWithFiles(),
      );
      final volume = await openVeraCryptFat32Volume(session);
      await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'SECOND.TXT',
        size: 1,
        expectedSha256: sha256.convert([42]).toString(),
        readChunk: (_, _) async => Uint8List.fromList([42]),
      );
      session.writes = 0;
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final files = root.entries.where((e) => !e.isDirectory).toList();
      expect(files.length, greaterThanOrEqualTo(2));
      final data = ByteData.sublistView(session.bytes);
      final offset = files[1].location!.shortEntryOffset;
      data.setUint16(
        offset + 26,
        files[0].firstCluster & 0xffff,
        Endian.little,
      );
      data.setUint16(offset + 20, files[0].firstCluster >> 16, Endian.little);
      final before = Uint8List.fromList(session.bytes);
      await expectLater(
        volume.deleteFile(entry: files[0]),
        throwsA(isA<ToolboxVeraCryptFat32Exception>()),
      );
      expect(session.bytes, before);
      expect(session.writes, 0);
    },
  );
}

void _registerRecoveryTests() {
  test(
    'short entry applied then flush fails retains published chain',
    () async {
      final session = _MemorySession(
        veraCryptTestSyntheticFat32DataAreaWithFiles(),
      );
      final volume = await openVeraCryptFat32Volume(session);
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final original = root.entries.firstWhere(
        (e) => !e.isDirectory && e.size > 0,
      );
      session.failOffset = original.location!.shortEntryOffset;
      final payload = Uint8List.fromList(List.filled(700, 0x5a));
      await expectLater(
        volume.replaceFileContents(
          entry: original,
          newSize: payload.length,
          expectedSha256: sha256.convert(payload).toString(),
          readChunk: (offset, length) async =>
              Uint8List.fromList(payload.sublist(offset, offset + length)),
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (e) => e.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.commitIndeterminate,
          ),
        ),
      );
      final writesAfterFailure = session.writes;
      final reopened = await openVeraCryptFat32Volume(session);
      final updated = (await reopened.listDirectory(
        dirCluster: reopened.rootCluster,
      )).entries.firstWhere((e) => e.displayName == original.displayName);
      expect((await reopened.readFile(entry: updated)).bytes, payload);
      await expectLater(
        volume.deleteFile(entry: updated),
        throwsA(isA<ToolboxVeraCryptFat32Exception>()),
      );
      expect(session.writes, writesAfterFailure);
    },
  );

  test('forged dotdot blocks moves into an actual descendant', () async {
    final session = _MemorySession(
      veraCryptTestSyntheticFat32DataAreaWithFiles(),
    );
    final volume = await openVeraCryptFat32Volume(session);
    final a = (await volume.createDirectory(
      parentDirectoryCluster: volume.rootCluster,
      name: 'A',
    )).entry!;
    final b = (await volume.createDirectory(
      parentDirectoryCluster: a.firstCluster,
      name: 'B',
    )).entry!;
    final offset = volume.clusterToDataAreaOffset(b.firstCluster) + 32;
    final data = ByteData.sublistView(session.bytes);
    data.setUint16(offset + 26, 0, Endian.little);
    data.setUint16(offset + 20, 0, Endian.little);
    final before = Uint8List.fromList(session.bytes);
    await expectLater(
      volume.moveEntry(entry: a, targetDirectoryCluster: b.firstCluster),
      throwsA(isA<ToolboxVeraCryptFat32Exception>()),
    );
    expect(session.bytes, before);
  });
}

final class _MemorySession implements VeraCryptDataAreaSession {
  _MemorySession(this.bytes);
  final Uint8List bytes;
  int writes = 0;
  int? failOffset;
  int? failReadOffset;
  @override
  bool get hasByteSource => true;
  @override
  bool get isClosed => false;
  @override
  bool get isWritable => true;
  @override
  int get encryptedAreaLength => bytes.length;
  @override
  void veracryptEnsureLifecycleAccess() {}
  @override
  Future<void> veracryptVerifyBackingLength() async {}
  @override
  Future<T> veracryptRunLifecycleScope<T>(Future<T> Function() action) =>
      action();
  @override
  Uint8List readDataAreaBytesSync({
    required int offsetInDataArea,
    required int length,
  }) => Uint8List.fromList(
    bytes.sublist(offsetInDataArea, offsetInDataArea + length),
  );
  @override
  Future<Uint8List> readDataAreaBytes({
    required int offsetInDataArea,
    required int length,
  }) async {
    if (offsetInDataArea == failReadOffset && writes > 0) {
      failReadOffset = null;
      throw StateError('injected read failure after first FAT write');
    }
    return readDataAreaBytesSync(
      offsetInDataArea: offsetInDataArea,
      length: length,
    );
  }

  @override
  Future<ToolboxVeraCryptDataWriteResult> writeDataAreaBytes({
    required int offsetInDataArea,
    required Uint8List bytes,
  }) async {
    writes++;
    this.bytes.setRange(
      offsetInDataArea,
      offsetInDataArea + bytes.length,
      bytes,
    );
    if (offsetInDataArea == failOffset) {
      failOffset = null;
      throw StateError('injected flush failure after the write completed');
    }
    return ToolboxVeraCryptDataWriteResult(
      offsetInDataArea: offsetInDataArea,
      bytesWritten: bytes.length,
      sectorSize: 512,
      sectorStart: offsetInDataArea ~/ 512,
      sectorCount: (bytes.length + 511) ~/ 512,
    );
  }
}
