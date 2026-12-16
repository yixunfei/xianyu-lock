import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_data_area_session.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_boot.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_errors.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_types.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat32_volume.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  _registerStaleDirectoryTests();
  _registerReservationFailureTests();
}

void _registerStaleDirectoryTests() {
  for (final operation in ['create file', 'create directory', 'move file']) {
    test('$operation rejects a directory cluster reused by a file', () async {
      final session = _MemorySession();
      final volume = await openVeraCryptFat32Volume(session);
      final directory = (await volume.createDirectory(
        parentDirectoryCluster: volume.rootCluster,
        name: 'REMOVED',
      )).entry!;
      await volume.deleteEmptyDirectory(entry: directory);
      final reused = (await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'PAYLOAD.BIN',
        size: volume.bytesPerCluster,
        expectedSha256: sha256
            .convert(Uint8List(volume.bytesPerCluster))
            .toString(),
        readChunk: (_, length) async => Uint8List(length),
      )).entry!;
      expect(reused.firstCluster, directory.firstCluster);
      final source = (await volume.listDirectory(
        dirCluster: volume.rootCluster,
      )).entries.firstWhere((entry) => entry.name == 'README.TXT');
      final before = Uint8List.fromList(session.bytes);
      session.writes = 0;
      final mutation = switch (operation) {
        'create file' => volume.createFile(
          parentDirectoryCluster: directory.firstCluster,
          name: 'NEW.TXT',
          size: 0,
          expectedSha256: sha256.convert([]).toString(),
          readChunk: (_, _) async => Uint8List(0),
        ),
        'create directory' => volume.createDirectory(
          parentDirectoryCluster: directory.firstCluster,
          name: 'CHILD',
        ),
        _ => volume.moveEntry(
          entry: source,
          targetDirectoryCluster: directory.firstCluster,
        ),
      };
      await expectLater(
        mutation,
        throwsA(isA<ToolboxVeraCryptFat32Exception>()),
      );
      expect(session.writes, 0);
      expect(session.bytes, before);
    });
  }
}

void _registerReservationFailureTests() {
  for (final operation in ['create file', 'create directory', 'replace file']) {
    test(
      '$operation releases directory extension on allocation failure',
      () async {
        final session = _MemorySession();
        final volume = await openVeraCryptFat32Volume(session);
        await _fillRoot(volume);
        _leaveOneFreeCluster(session, volume);
        final original = (await volume.listDirectory(
          dirCluster: volume.rootCluster,
        )).entries.firstWhere((entry) => entry.name == 'README.TXT');
        final fatBefore = _fatBytes(session, volume);
        final mutation = switch (operation) {
          'create file' => volume.createFile(
            parentDirectoryCluster: volume.rootCluster,
            name: 'NEW.TXT',
            size: 1,
            expectedSha256: sha256.convert([42]).toString(),
            readChunk: (_, _) async => Uint8List.fromList([42]),
          ),
          'create directory' => volume.createDirectory(
            parentDirectoryCluster: volume.rootCluster,
            name: 'CHILD',
          ),
          _ => volume.replaceFileContents(
            entry: original,
            newName: 'RENAMED.TXT',
            newSize: 1,
            readChunk: (_, _) async => Uint8List.fromList([42]),
          ),
        };
        await expectLater(
          mutation,
          throwsA(
            isA<ToolboxVeraCryptFat32Exception>().having(
              (error) => error.code,
              'code',
              ToolboxVeraCryptFat32ErrorCode.insufficientSpace,
            ),
          ),
        );
        expect(_fatBytes(session, volume), fatBefore);
        await volume.veracryptValidateForRecovery();
      },
    );
  }
}

Future<void> _fillRoot(ToolboxVeraCryptFat32Volume volume) async {
  for (var index = 0; index < 14; index++) {
    await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: 'F$index.TXT',
      size: 0,
      expectedSha256: sha256.convert([]).toString(),
      readChunk: (_, _) async => Uint8List(0),
    );
  }
}

void _leaveOneFreeCluster(
  _MemorySession session,
  ToolboxVeraCryptFat32Volume volume,
) {
  final data = ByteData.sublistView(session.bytes);
  for (var copy = 0; copy < volume.numFats; copy++) {
    final base =
        volume.fat0Offset + copy * volume.sectorsPerFat * volume.bytesPerSector;
    // Clusters 2..5 belong to the fixture, 6 remains free, others are bad.
    for (var cluster = 7; cluster < volume.clusterCount + 2; cluster++) {
      data.setUint32(base + cluster * 4, 0x0ffffff7, Endian.little);
    }
  }
}

Uint8List _fatBytes(
  _MemorySession session,
  ToolboxVeraCryptFat32Volume volume,
) => Uint8List.fromList(
  session.bytes.sublist(
    volume.fat0Offset,
    volume.fat0Offset +
        volume.numFats * volume.sectorsPerFat * volume.bytesPerSector,
  ),
);

final class _MemorySession implements VeraCryptDataAreaSession {
  final bytes = veraCryptTestSyntheticFat32DataAreaWithFiles();
  int writes = 0;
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
  }) async =>
      readDataAreaBytesSync(offsetInDataArea: offsetInDataArea, length: length);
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
    return ToolboxVeraCryptDataWriteResult(
      offsetInDataArea: offsetInDataArea,
      bytesWritten: bytes.length,
      sectorSize: 512,
      sectorStart: offsetInDataArea ~/ 512,
      sectorCount: (bytes.length + 511) ~/ 512,
    );
  }
}
