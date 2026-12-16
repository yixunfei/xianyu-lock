import 'package:crypto/crypto.dart' show sha256;

import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptFatResizeMutationTests(ToolboxVeraCryptService service) {
  _registerReplacesFileContentsWithCopyOnWrite(service);
  _registerReplacesFileContentsWithZeroLength(service);
  _registerReplacesFileContentsWithNewName(service);
  _registerRejectsChangedReplacementSource(service);
  _registerDeletesFileAndReclaimsItsChain(service);
  _registerRejectsAStaleDirectoryEntry(service);
  _registerRejectsInsufficientSpaceBeforeWriting(service);
  _registerCreatesAStreamedLongNameFile(service);
  _registerCreatesAnEmptyFile(service);
  _registerRejectsNameConflicts(service);
  _registerRejectsChangedImportSourceAndReclaimsClusters(service);
  _registerCancellationDoesNotPublishOrLeakAFile(service);
  _registerRollsBackDirectoryExtensionOnFailedCreate(service);
  _registerCreatesRenamesAndDeletesDirectories(service);
  _registerMovesFilesAndDirectoriesAcrossParents(service);
  _registerCreatesAFileInAFat12FixedRoot(service);
  _registerCreatesAFileInAFat16FixedRoot(service);
}

void _registerRollsBackDirectoryExtensionOnFailedCreate(
  ToolboxVeraCryptService service,
) {
  test(
    'rolls back a directory extension when file publication fails',
    () async {
      final session = _openWritableSyntheticFat32(
        service,
        'directory rollback',
      );
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final emptyDigest = sha256.convert(const <int>[]).toString();
      for (var index = 0; index < 13; index += 1) {
        await volume.createFile(
          parentDirectoryCluster: volume.rootCluster,
          name: 'F${index.toString().padLeft(2, '0')}.TXT',
          size: 0,
          expectedSha256: emptyDigest,
          readChunk: (offset, length) async => Uint8List(0),
        );
      }
      final payload = Uint8List.fromList(const <int>[0x41]);
      await expectLater(
        volume.createFile(
          parentDirectoryCluster: volume.rootCluster,
          name: 'extension failure.bin',
          size: payload.length,
          expectedSha256: sha256.convert(const <int>[0x42]).toString(),
          readChunk: (offset, length) async => Uint8List.fromList(payload),
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (error) => error.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.sourceChanged,
          ),
        ),
      );
      final retry = await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'LAST.TXT',
        size: payload.length,
        expectedSha256: sha256.convert(payload).toString(),
        readChunk: (offset, length) async => Uint8List.fromList(payload),
      );
      expect(retry.entry!.firstCluster, 6);

      final maximumLengthName = '${List<String>.filled(251, 'a').join()}.txt';
      final expanded = await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: maximumLengthName,
        size: 0,
        expectedSha256: emptyDigest,
        readChunk: (offset, length) async => Uint8List(0),
      );
      expect(expanded.entry!.displayName, maximumLengthName);
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      expect(
        root.entries.map((entry) => entry.displayName),
        contains(maximumLengthName),
      );
    },
  );
}

void _registerMovesFilesAndDirectoriesAcrossParents(
  ToolboxVeraCryptService service,
) {
  test('moves files and directories across FAT parents safely', () async {
    final session = _openWritableSyntheticFat32(
      service,
      'cross directory move',
    );
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final source = (await volume.createDirectory(
      parentDirectoryCluster: volume.rootCluster,
      name: 'SOURCE',
    )).entry!;
    final target = (await volume.createDirectory(
      parentDirectoryCluster: volume.rootCluster,
      name: 'TARGET',
    )).entry!;
    final nested = (await volume.createDirectory(
      parentDirectoryCluster: source.firstCluster,
      name: 'NESTED',
    )).entry!;
    final payload = Uint8List.fromList(utf8.encode('move me'));
    final file = (await volume.createFile(
      parentDirectoryCluster: source.firstCluster,
      name: 'MOVE.TXT',
      size: payload.length,
      expectedSha256: sha256.convert(payload).toString(),
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(payload, offset, offset + length),
      ),
    )).entry!;

    final movedFile = await volume.moveEntry(
      entry: file,
      targetDirectoryCluster: target.firstCluster,
      newName: 'MOVED.TXT',
    );
    expect(movedFile.cleanupPending, isFalse);
    final movedDirectory = await volume.moveEntry(
      entry: nested,
      targetDirectoryCluster: target.firstCluster,
    );
    expect(movedDirectory.cleanupPending, isFalse);
    expect(
      (await volume.listDirectory(dirCluster: source.firstCluster)).entries,
      isEmpty,
    );
    final targetEntries = (await volume.listDirectory(
      dirCluster: target.firstCluster,
    )).entries;
    expect(
      targetEntries.map((entry) => entry.displayName),
      containsAll(<String>['MOVED.TXT', 'NESTED']),
    );

    await expectLater(
      volume.moveEntry(
        entry: target,
        targetDirectoryCluster: movedDirectory.entry!.firstCluster,
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.invalidMove,
        ),
      ),
    );
  });
}

void _registerRejectsChangedReplacementSource(ToolboxVeraCryptService service) {
  test(
    'rejects a changed replacement source before switching entries',
    () async {
      final session = _openWritableSyntheticFat32(
        service,
        'replacement digest',
      );
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final original = root.entries.singleWhere(
        (entry) => entry.displayName == 'README.TXT',
      );
      final originalBytes = (await volume.readFile(entry: original)).bytes;
      final replacement = Uint8List.fromList(List<int>.filled(700, 0x77));

      await expectLater(
        volume.replaceFileContents(
          entry: original,
          newSize: replacement.length,
          expectedSha256: sha256
              .convert(List<int>.filled(700, 0x66))
              .toString(),
          readChunk: (offset, length) async => Uint8List.fromList(
            Uint8List.sublistView(replacement, offset, offset + length),
          ),
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (error) => error.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.sourceChanged,
          ),
        ),
      );
      final refreshed = (await volume.listDirectory(
        dirCluster: volume.rootCluster,
      )).entries.singleWhere((entry) => entry.displayName == 'README.TXT');
      expect(refreshed.firstCluster, original.firstCluster);
      expect((await volume.readFile(entry: refreshed)).bytes, originalBytes);
    },
  );
}

void _registerCreatesAStreamedLongNameFile(ToolboxVeraCryptService service) {
  test('creates a streamed FAT file with collision-safe LFN and SFN', () async {
    final session = _openWritableSyntheticFat32(service, 'create lfn');
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final payload = Uint8List.fromList(
      List<int>.generate(volume.bytesPerCluster + 37, (index) => index & 0xff),
    );

    final result = await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: '季度报告 2026.txt',
      size: payload.length,
      expectedSha256: sha256.convert(payload).toString(),
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(payload, offset, offset + length),
      ),
    );

    expect(result.committed, isTrue);
    expect(result.allocatedClusters, 2);
    expect(result.entry!.displayName, '季度报告 2026.txt');
    expect(result.entry!.name, contains('~'));
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    expect(
      root.entries.map((entry) => entry.displayName),
      contains('季度报告 2026.txt'),
    );
    final created = root.entries.singleWhere(
      (entry) => entry.displayName == '季度报告 2026.txt',
    );
    expect((await volume.readFile(entry: created)).bytes, payload);
  });
}

void _registerCreatesAnEmptyFile(ToolboxVeraCryptService service) {
  test('creates an empty FAT file without allocating a cluster', () async {
    final session = _openWritableSyntheticFat32(service, 'create empty');
    addTearDown(session.close);
    final volume = await session.openFat32Volume();

    final result = await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: 'EMPTY.NEW',
      size: 0,
      expectedSha256: sha256.convert(const <int>[]).toString(),
      readChunk: (offset, length) async => Uint8List(0),
    );

    expect(result.allocatedClusters, 0);
    expect(result.entry!.firstCluster, 0);
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final created = root.entries.singleWhere(
      (entry) => entry.displayName == 'EMPTY.NEW',
    );
    expect((await volume.readFile(entry: created)).bytes, isEmpty);
  });
}

void _registerRejectsNameConflicts(ToolboxVeraCryptService service) {
  test('rejects an existing FAT name with a typed conflict', () async {
    final session = _openWritableSyntheticFat32(service, 'name conflict');
    addTearDown(session.close);
    final volume = await session.openFat32Volume();

    await expectLater(
      volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'readme.txt',
        size: 0,
        expectedSha256: sha256.convert(const <int>[]).toString(),
        readChunk: (offset, length) async => Uint8List(0),
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.nameConflict,
        ),
      ),
    );
  });
}

void _registerRejectsChangedImportSourceAndReclaimsClusters(
  ToolboxVeraCryptService service,
) {
  test('rejects a changed import source before publishing its entry', () async {
    final session = _openWritableSyntheticFat32(service, 'source changed');
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final payload = Uint8List.fromList(List<int>.filled(700, 0x61));

    await expectLater(
      volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'CHANGED.BIN',
        size: payload.length,
        expectedSha256: sha256.convert(List<int>.filled(700, 0x62)).toString(),
        readChunk: (offset, length) async => Uint8List.fromList(
          Uint8List.sublistView(payload, offset, offset + length),
        ),
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.sourceChanged,
        ),
      ),
    );
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    expect(
      root.entries.any((entry) => entry.displayName == 'CHANGED.BIN'),
      isFalse,
    );

    final retry = await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: 'RETRY.BIN',
      size: payload.length,
      expectedSha256: sha256.convert(payload).toString(),
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(payload, offset, offset + length),
      ),
    );
    expect(retry.allocatedClusters, 2);
    expect(retry.entry!.firstCluster, 6);
  });
}

void _registerCancellationDoesNotPublishOrLeakAFile(
  ToolboxVeraCryptService service,
) {
  test(
    'cancellation does not publish or leak a partially imported file',
    () async {
      final session = _openWritableSyntheticFat32(service, 'cancel import');
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final payload = Uint8List(volume.bytesPerCluster + 1);
      final cancellation = ToolboxVeraCryptCancellationToken();

      await expectLater(
        volume.createFile(
          parentDirectoryCluster: volume.rootCluster,
          name: 'CANCEL.BIN',
          size: payload.length,
          expectedSha256: sha256.convert(payload).toString(),
          cancellationToken: cancellation,
          readChunk: (offset, length) async {
            cancellation.cancel();
            return Uint8List.fromList(
              Uint8List.sublistView(payload, offset, offset + length),
            );
          },
        ),
        throwsA(isA<ToolboxVeraCryptOperationCancelledException>()),
      );
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      expect(
        root.entries.any((entry) => entry.displayName == 'CANCEL.BIN'),
        isFalse,
      );
      final retry = await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'AFTER.BIN',
        size: payload.length,
        expectedSha256: sha256.convert(payload).toString(),
        readChunk: (offset, length) async => Uint8List.fromList(
          Uint8List.sublistView(payload, offset, offset + length),
        ),
      );
      expect(retry.entry!.firstCluster, 6);
    },
  );
}

void _registerCreatesRenamesAndDeletesDirectories(
  ToolboxVeraCryptService service,
) {
  test('creates, renames, validates and deletes a FAT directory', () async {
    final session = _openWritableSyntheticFat32(service, 'directory lifecycle');
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final created = await volume.createDirectory(
      parentDirectoryCluster: volume.rootCluster,
      name: 'Project Files',
    );
    final directory = created.entry!;
    expect(
      (await volume.listDirectory(dirCluster: directory.firstCluster)).entries,
      isEmpty,
    );

    final childPayload = Uint8List.fromList(utf8.encode('child'));
    final child = await volume.createFile(
      parentDirectoryCluster: directory.firstCluster,
      name: 'child.txt',
      size: childPayload.length,
      expectedSha256: sha256.convert(childPayload).toString(),
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(childPayload, offset, offset + length),
      ),
    );
    await expectLater(
      volume.deleteEmptyDirectory(entry: directory),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.directoryNotEmpty,
        ),
      ),
    );
    await volume.deleteFile(entry: child.entry!);
    final renamed = await volume.renameEntry(
      entry: directory,
      newName: 'Archive 归档',
    );
    expect(renamed.entry!.displayName, 'Archive 归档');
    expect(
      renamed.entry!.location!.slotOffsets.toSet().intersection(
        directory.location!.slotOffsets.toSet(),
      ),
      isEmpty,
    );
    final deleted = await volume.deleteEmptyDirectory(entry: renamed.entry!);
    expect(deleted.releasedClusters, 1);
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    expect(
      root.entries.any(
        (entry) => entry.isDirectory && entry.displayName == 'Archive 归档',
      ),
      isFalse,
    );
  });
}

void _registerCreatesAFileInAFat12FixedRoot(ToolboxVeraCryptService service) {
  test('creates a long-name file in a FAT12 fixed root', () async {
    final dataArea = veraCryptTestSyntheticFat12DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('fat12 create'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: veraCryptTestCredential('fat12 create'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final payload = Uint8List.fromList(utf8.encode('fat12 imported'));

    await volume.createFile(
      parentDirectoryCluster: volume.rootCluster,
      name: 'FAT12 imported file.txt',
      size: payload.length,
      expectedSha256: sha256.convert(payload).toString(),
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(payload, offset, offset + length),
      ),
    );

    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final imported = root.entries.singleWhere(
      (entry) => entry.displayName == 'FAT12 imported file.txt',
    );
    expect((await volume.readFile(entry: imported)).bytes, payload);
  });
}

void _registerCreatesAFileInAFat16FixedRoot(ToolboxVeraCryptService service) {
  test(
    'creates and links a multi-cluster file in a FAT16 fixed root',
    () async {
      final dataArea = veraCryptTestSyntheticFat16DataAreaWithFiles();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('fat16 create'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: dataArea,
        pim: 1,
      );
      final open = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('fat16 create'),
        pim: 1,
      );
      final session = open.session!;
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      expect(volume.fatType, ToolboxVeraCryptFatType.fat16);
      final payload = Uint8List.fromList(
        List<int>.generate(volume.bytesPerCluster + 9, (index) => index & 0xff),
      );

      final result = await volume.createFile(
        parentDirectoryCluster: volume.rootCluster,
        name: 'FAT16 import.bin',
        size: payload.length,
        expectedSha256: sha256.convert(payload).toString(),
        readChunk: (offset, length) async => Uint8List.fromList(
          Uint8List.sublistView(payload, offset, offset + length),
        ),
      );

      expect(result.allocatedClusters, 2);
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final imported = root.entries.singleWhere(
        (entry) => entry.displayName == 'FAT16 import.bin',
      );
      expect((await volume.readFile(entry: imported)).bytes, payload);
    },
  );
}

ToolboxVeraCryptUnlockedSession _openWritableSyntheticFat32(
  ToolboxVeraCryptService service,
  String password,
) {
  final container = service.buildSyntheticAesXtsContainerForTesting(
    credential: veraCryptTestCredential(password),
    kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
    plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
    pim: 1,
  );
  return service
      .openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential(password),
        pim: 1,
      )
      .session!;
}

void _registerReplacesFileContentsWithCopyOnWrite(
  ToolboxVeraCryptService service,
) {
  test('replaces a FAT file with copy-on-write allocation', () async {
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('mutation password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: veraCryptTestCredential('mutation password'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );
    final replacement = Uint8List.fromList(
      List<int>.generate(volume.bytesPerCluster + 17, (index) => index & 0xff),
    );

    final result = await volume.replaceFileContents(
      entry: readme,
      newSize: replacement.length,
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(replacement, offset, offset + length),
      ),
    );

    expect(result.committed, isTrue);
    expect(result.cleanupPending, isFalse);
    expect(result.bytesWritten, replacement.length);
    expect(result.allocatedClusters, 2);
    final refreshedRoot = await volume.listDirectory(
      dirCluster: volume.rootCluster,
    );
    final refreshed = refreshedRoot.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );
    expect(refreshed.firstCluster, isNot(readme.firstCluster));
    expect((await volume.readFile(entry: refreshed)).bytes, replacement);
  });
}

void _registerReplacesFileContentsWithZeroLength(
  ToolboxVeraCryptService service,
) {
  test(
    'replaces a FAT file with an empty file and releases its chain',
    () async {
      final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('empty mutation password'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: dataArea,
        pim: 1,
      );
      final open = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('empty mutation password'),
        pim: 1,
      );
      final session = open.session!;
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final readme = root.entries.singleWhere(
        (entry) => entry.displayName == 'README.TXT',
      );

      final result = await volume.replaceFileContents(
        entry: readme,
        newSize: 0,
        readChunk: (offset, length) async => Uint8List(0),
      );

      expect(result.committed, isTrue);
      expect(result.allocatedClusters, 0);
      expect(result.releasedClusters, 1);
      final refreshedRoot = await volume.listDirectory(
        dirCluster: volume.rootCluster,
      );
      final refreshed = refreshedRoot.entries.singleWhere(
        (entry) => entry.displayName == 'README.TXT',
      );
      expect(refreshed.size, 0);
      expect(refreshed.firstCluster, 0);
      expect((await volume.readFile(entry: refreshed)).bytes, isEmpty);
    },
  );
}

void _registerReplacesFileContentsWithNewName(ToolboxVeraCryptService service) {
  test(
    'replaces a FAT file and republishes it under the source name',
    () async {
      final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('rename replace password'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: dataArea,
        pim: 1,
      );
      final open = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('rename replace password'),
        pim: 1,
      );
      final session = open.session!;
      addTearDown(session.close);
      final volume = await session.openFat32Volume();
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final readme = root.entries.singleWhere(
        (entry) => entry.displayName == 'README.TXT',
      );
      final replacement = Uint8List.fromList(
        List<int>.generate(37, (index) => (index * 3) & 0xff),
      );

      final result = await volume.replaceFileContents(
        entry: readme,
        newSize: replacement.length,
        newName: 'RENAMED.BIN',
        readChunk: (offset, length) async => Uint8List.fromList(
          Uint8List.sublistView(replacement, offset, offset + length),
        ),
      );

      expect(result.committed, isTrue);
      expect(result.cleanupPending, isFalse);
      expect(result.entry?.displayName, 'RENAMED.BIN');
      final refreshedRoot = await volume.listDirectory(
        dirCluster: volume.rootCluster,
      );
      expect(
        refreshedRoot.entries.any((entry) => entry.displayName == 'README.TXT'),
        isFalse,
      );
      final refreshed = refreshedRoot.entries.singleWhere(
        (entry) => entry.displayName == 'RENAMED.BIN',
      );
      expect(refreshed.firstCluster, isNot(readme.firstCluster));
      expect((await volume.readFile(entry: refreshed)).bytes, replacement);
    },
  );
}

void _registerDeletesFileAndReclaimsItsChain(ToolboxVeraCryptService service) {
  test('deletes a FAT file and reclaims its cluster chain', () async {
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('delete mutation password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: veraCryptTestCredential('delete mutation password'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final docs = await volume.listDirectory(dirCluster: 4);
    final note = docs.entries.singleWhere(
      (entry) => entry.displayName == 'NOTE.TXT',
    );

    final result = await volume.deleteFile(entry: note);

    expect(result.committed, isTrue);
    expect(result.releasedClusters, 1);
    final refreshedDocs = await volume.listDirectory(dirCluster: 4);
    expect(
      refreshedDocs.entries.any((entry) => entry.displayName == 'NOTE.TXT'),
      isFalse,
    );
  });
}

void _registerRejectsAStaleDirectoryEntry(ToolboxVeraCryptService service) {
  test('rejects a stale FAT directory entry with compare-and-swap', () async {
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('cas mutation password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: veraCryptTestCredential('cas mutation password'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );
    final replacement = Uint8List.fromList(List<int>.filled(readme.size, 0x42));
    await volume.replaceFileContents(
      entry: readme,
      newSize: replacement.length,
      readChunk: (offset, length) async => Uint8List.fromList(
        Uint8List.sublistView(replacement, offset, offset + length),
      ),
    );

    await expectLater(
      volume.replaceFileContents(
        entry: readme,
        newSize: replacement.length,
        readChunk: (offset, length) async => Uint8List.fromList(
          Uint8List.sublistView(replacement, offset, offset + length),
        ),
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.entryChanged,
        ),
      ),
    );
  });
}

void _registerRejectsInsufficientSpaceBeforeWriting(
  ToolboxVeraCryptService service,
) {
  test('rejects a replacement larger than the FAT cluster capacity', () async {
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('space mutation password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: veraCryptTestCredential('space mutation password'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.singleWhere(
      (entry) => entry.displayName == 'README.TXT',
    );

    await expectLater(
      volume.replaceFileContents(
        entry: readme,
        newSize: volume.clusterCount * volume.bytesPerCluster + 1,
        readChunk: (offset, length) async => Uint8List(length),
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.insufficientSpace,
        ),
      ),
    );
  });
}
