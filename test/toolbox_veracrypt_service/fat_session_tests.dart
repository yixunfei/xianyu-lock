import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptFatSessionTests(ToolboxVeraCryptService service) {
  _registerSanitizesFATExportNamesForSaveDialogsAndFallbackPaths(service);
  _registerMarksTruncatedExportNamesAsPartial(service);
  _registerExportTransactionNeverOverwritesAnExistingTarget(service);
  _registerExportTransactionNeverTruncatesARacedNonEmptySymlinkVictim(service);
  _registerExportTransactionPreservesATargetThatAppearsBeforeCommit(service);
  _registerExportTransactionAbortRemovesItsRandomPendingFile(service);
  _registerStalePendingCleanupIsCanonicalAgeBoundedAndNonRecursive(service);
  _registerExportTransactionCommitsOnlyTheVerifiedByteLength(service);
  _registerExportTransactionDeletesPendingDataOnLengthMismatch(service);
  _registerExportTransactionDeletesPendingDataWhenCommitIsCancelled(service);
  _registerOpensASessionAndListsTheFAT32RootDirectory(service);
  _registerCancelledFATRootOpenReadsZeroBootSectorPlaintext(service);
  _registerSerializesConcurrentReadsOnOneSeekableSessionHandle(service);
  _registerDoesNotLeakDecryptedBootBytesInFATOpenErrors(service);
  _registerOpensAFAT12SessionAndListsTheFixedRootDirectory(service);
}

void _registerSanitizesFATExportNamesForSaveDialogsAndFallbackPaths(
  ToolboxVeraCryptService service,
) {
  test('sanitizes FAT export names for save dialogs and fallback paths', () {
    final cases = <String, String>{
      '../secret.txt': '.._secret.txt',
      r'..\windows\win.ini': '.._windows_win.ini',
      '/absolute/path.txt': '_absolute_path.txt',
      r'C:\Users\owner\vault.txt': 'C_Users_owner_vault.txt',
      'bad\u0000name\u001f.txt': 'bad_name_.txt',
      'NUL.txt': 'NUL_.txt',
      ' ... ': 'fat_file',
    };

    for (final MapEntry(key: rawName, value: safeName) in cases.entries) {
      final entry = ToolboxVeraCryptFat32Entry(
        name: 'SAFE.TXT',
        longName: rawName,
        isDirectory: false,
        size: 1,
        firstCluster: 2,
      );

      expect(entry.safeExportName, safeName, reason: rawName);
      expect(entry.safeExportName, isNot(contains('/')));
      expect(entry.safeExportName, isNot(contains(r'\')));
      expect(
        entry.safeExportName.codeUnits.any((unit) => unit < 0x20),
        isFalse,
      );
    }
  });
}

void _registerMarksTruncatedExportNamesAsPartial(
  ToolboxVeraCryptService service,
) {
  test('marks truncated export names as partial', () {
    final entry = const ToolboxVeraCryptFat32Entry(
      name: 'README.TXT',
      longName: '',
      isDirectory: false,
      size: 128,
      firstCluster: 3,
    );
    final full = ToolboxVeraCryptFat32FileResult(
      entry: entry,
      bytes: Uint8List(0),
      notes: const <String>[],
      truncated: false,
    );
    final truncated = ToolboxVeraCryptFat32FileResult(
      entry: entry,
      bytes: Uint8List(0),
      notes: const <String>[],
      truncated: true,
    );

    expect(full.safeExportName, 'README.TXT');
    expect(truncated.safeExportName, 'README.TXT.partial');
  });
}

void _registerExportTransactionNeverOverwritesAnExistingTarget(
  ToolboxVeraCryptService service,
) {
  test('export transaction never overwrites an existing target', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_conflict_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination = File(
      '${directory.path}${Platform.pathSeparator}existing.bin',
    );
    final original = Uint8List.fromList(<int>[7, 6, 5, 4]);
    await destination.writeAsBytes(original, flush: true);

    await expectLater(
      ToolboxVeraCryptFat32ExportTransaction.begin(destination: destination),
      throwsStateError,
    );

    expect(await destination.readAsBytes(), original);
    expect(
      await directory
          .list()
          .where((entity) => entity.path.endsWith('.pending'))
          .isEmpty,
      isTrue,
    );
  });
}

void _registerExportTransactionNeverTruncatesARacedNonEmptySymlinkVictim(
  ToolboxVeraCryptService service,
) {
  test(
    'export transaction never truncates a raced non-empty symlink victim',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'toolbox_veracrypt_export_symlink_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final victim = File(
        '${directory.path}${Platform.pathSeparator}victim.bin',
      );
      final victimSnapshot = Uint8List.fromList(
        List<int>.generate(4097, (index) => (index * 29 + 3) & 0xff),
      );
      await victim.writeAsBytes(victimSnapshot, flush: true);
      final probe = Link(
        '${directory.path}${Platform.pathSeparator}symlink-probe',
      );
      try {
        await probe.create(victim.path);
        await probe.delete();
      } on FileSystemException {
        return;
      }
      final destination = File(
        '${directory.path}${Platform.pathSeparator}safe-export.bin',
      );
      String? racedPendingPath;

      await expectLater(
        ToolboxVeraCryptFat32ExportTransaction.begin(
          destination: destination,
          beforePendingOpenForTesting: (pending) async {
            racedPendingPath = pending.path;
            await pending.delete();
            await Link(pending.path).create(victim.path);
          },
        ),
        throwsStateError,
      );

      expect(await victim.readAsBytes(), victimSnapshot);
      expect(await destination.exists(), isFalse);
      expect(racedPendingPath, isNotNull);
      expect(
        await FileSystemEntity.type(racedPendingPath!, followLinks: false),
        FileSystemEntityType.notFound,
      );
    },
  );
}

void _registerExportTransactionPreservesATargetThatAppearsBeforeCommit(
  ToolboxVeraCryptService service,
) {
  test(
    'export transaction preserves a target that appears before commit',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'toolbox_veracrypt_export_commit_conflict_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final destination = File(
        '${directory.path}${Platform.pathSeparator}appeared.bin',
      );
      final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
        destination: destination,
      );
      final pending = File(transaction.pendingPathForTesting);
      await transaction.writeChunk(Uint8List.fromList(<int>[1, 2, 3]));
      final concurrentTarget = Uint8List.fromList(<int>[9, 9, 9]);
      await destination.writeAsBytes(concurrentTarget, flush: true);

      await expectLater(
        transaction.commit(expectedLength: 3),
        throwsStateError,
      );

      expect(await destination.readAsBytes(), concurrentTarget);
      expect(await pending.exists(), isFalse);
    },
  );
}

void _registerExportTransactionAbortRemovesItsRandomPendingFile(
  ToolboxVeraCryptService service,
) {
  test('export transaction abort removes its random pending file', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_abort_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination = File(
      '${directory.path}${Platform.pathSeparator}cancelled.bin',
    );
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
    );
    final pending = File(transaction.pendingPathForTesting);
    await transaction.writeChunk(Uint8List.fromList(<int>[1, 2, 3]));
    expect(await pending.exists(), !Platform.isLinux);

    await transaction.abort();
    await transaction.abort();

    expect(await pending.exists(), isFalse);
    expect(await destination.exists(), isFalse);
  });
}

void _registerStalePendingCleanupIsCanonicalAgeBoundedAndNonRecursive(
  ToolboxVeraCryptService service,
) {
  test('stale pending cleanup is canonical, age-bounded, and non-recursive', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_pending_cleanup_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final oldCanonical = File(
      '${directory.path}${Platform.pathSeparator}'
      '.cvt-veracrypt-export-00000000000000000000000000000000.pending',
    );
    final recentCanonical = File(
      '${directory.path}${Platform.pathSeparator}'
      '.cvt-veracrypt-export-11111111111111111111111111111111.pending',
    );
    final unrelated = File(
      '${directory.path}${Platform.pathSeparator}user.pending',
    );
    final nestedDirectory = Directory(
      '${directory.path}${Platform.pathSeparator}'
      '.cvt-veracrypt-export-22222222222222222222222222222222.pending',
    );
    await oldCanonical.writeAsBytes(<int>[1, 2, 3], flush: true);
    await recentCanonical.writeAsBytes(<int>[4, 5, 6], flush: true);
    await unrelated.writeAsBytes(<int>[7, 8, 9], flush: true);
    await nestedDirectory.create();
    await oldCanonical.setLastModified(
      DateTime.now().subtract(const Duration(hours: 2)),
    );

    final alias = Link('${directory.path}-alias');
    await alias.create(directory.path);
    addTearDown(alias.delete);
    expect(
      await ToolboxVeraCryptFat32ExportTransaction.cleanupStalePendingExports(
        directory: Directory(alias.path),
        minimumAge: Duration.zero,
      ),
      0,
    );
    expect(await oldCanonical.exists(), isTrue);

    final deleted =
        await ToolboxVeraCryptFat32ExportTransaction.cleanupStalePendingExports(
          directory: directory,
          minimumAge: const Duration(hours: 1),
        );

    expect(deleted, 1);
    expect(await oldCanonical.exists(), isFalse);
    expect(await recentCanonical.exists(), isTrue);
    expect(await unrelated.exists(), isTrue);
    expect(await nestedDirectory.exists(), isTrue);
  });
}

void _registerExportTransactionCommitsOnlyTheVerifiedByteLength(
  ToolboxVeraCryptService service,
) {
  test('export transaction commits only the verified byte length', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_commit_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination = File(
      '${directory.path}${Platform.pathSeparator}committed.bin',
    );
    final bytes = Uint8List.fromList(<int>[9, 8, 7, 6, 5]);
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
    );
    final pending = File(transaction.pendingPathForTesting);
    await transaction.writeChunk(bytes);

    await transaction.commit(expectedLength: bytes.length);

    expect(await pending.exists(), isFalse);
    expect(await destination.readAsBytes(), bytes);
    await transaction.abort();
    expect(await destination.readAsBytes(), bytes);
  });
}

void _registerExportTransactionDeletesPendingDataOnLengthMismatch(
  ToolboxVeraCryptService service,
) {
  test('export transaction deletes pending data on length mismatch', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_length_mismatch_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final destination = File(
      '${directory.path}${Platform.pathSeparator}mismatch.bin',
    );
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
    );
    final pending = File(transaction.pendingPathForTesting);
    await transaction.writeChunk(Uint8List.fromList(<int>[1, 2, 3]));

    await expectLater(transaction.commit(expectedLength: 4), throwsStateError);

    expect(await pending.exists(), isFalse);
    expect(await destination.exists(), isFalse);
  });
}

void _registerExportTransactionDeletesPendingDataWhenCommitIsCancelled(
  ToolboxVeraCryptService service,
) {
  test(
    'export transaction deletes pending data when commit is cancelled',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'toolbox_veracrypt_export_commit_cancel_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final destination = File(
        '${directory.path}${Platform.pathSeparator}cancelled.bin',
      );
      final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
        destination: destination,
      );
      final pending = File(transaction.pendingPathForTesting);
      await transaction.writeChunk(Uint8List.fromList(<int>[4, 5, 6]));
      final cancellation = ToolboxVeraCryptCancellationToken()..cancel();

      await expectLater(
        transaction.commit(expectedLength: 3, cancellationToken: cancellation),
        throwsA(isA<ToolboxVeraCryptOperationCancelledException>()),
      );

      expect(await pending.exists(), isFalse);
      expect(await destination.exists(), isFalse);
    },
  );
}

void _registerOpensASessionAndListsTheFAT32RootDirectory(
  ToolboxVeraCryptService service,
) {
  test('opens a session and lists the FAT32 root directory', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );
    expect(open.success, isTrue);
    expect(open.status, ToolboxVeraCryptSessionStatus.success);
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    expect(volume.bytesPerSector, 512);
    expect(volume.sectorsPerCluster, 1);
    expect(volume.rootCluster, 2);
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final names = root.entries.map((e) => e.displayName).toSet();
    expect(names, contains('README.TXT'));
    expect(names, contains('DOCS'));
  });
}

void _registerCancelledFATRootOpenReadsZeroBootSectorPlaintext(
  ToolboxVeraCryptService service,
) {
  test('cancelled FAT root open reads zero boot-sector plaintext', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final cancellation = ToolboxVeraCryptCancellationToken()..cancel();

    await expectLater(
      session.openFat32Volume(cancellationToken: cancellation),
      throwsA(isA<ToolboxVeraCryptOperationCancelledException>()),
    );

    // A pre-cancelled open never cached a partial volume. A fresh admitted
    // attempt can still open and list the same session normally.
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    expect(root.entries, isNotEmpty);
  });
}

void _registerSerializesConcurrentReadsOnOneSeekableSessionHandle(
  ToolboxVeraCryptService service,
) {
  test('serializes concurrent reads on one seekable session handle', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_concurrent_reads_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final source = File(
      '${directory.path}${Platform.pathSeparator}concurrent.hc',
    );
    await source.writeAsBytes(container, flush: true);
    final session = (await service.openSession(
      file: source,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    )).session!;
    addTearDown(session.close);
    final offsets = List<int>.generate(
      48,
      (index) => (index % 8) * veraCryptTestFat32BytesPerSector,
    );

    final reads = await Future.wait(
      offsets.map(
        (offset) => session.readDataAreaBytes(
          offsetInDataArea: offset,
          length: veraCryptTestFat32BytesPerSector,
        ),
      ),
    );

    for (var index = 0; index < offsets.length; index += 1) {
      expect(
        reads[index],
        Uint8List.sublistView(
          plaintextDataArea,
          offsets[index],
          offsets[index] + veraCryptTestFat32BytesPerSector,
        ),
      );
    }

    final volume = await session.openFat32Volume();
    final expectedPayload = veraCryptTestSyntheticFat32FilePayload();
    final entry = ToolboxVeraCryptFat32Entry(
      name: 'CONCURRENT.BIN',
      longName: '',
      isDirectory: false,
      size: expectedPayload.length,
      firstCluster: 3,
    );
    final concurrentFileReads = await Future.wait(
      List<Future<ToolboxVeraCryptFat32FileResult>>.generate(
        12,
        (_) => volume.readFile(entry: entry),
      ),
    );
    for (final result in concurrentFileReads) {
      expect(result.bytes, expectedPayload);
    }
    expect(volume.fatSectorCacheEntryCountForTesting, 1);
    expect(
      volume.fatSectorCacheBytesForTesting,
      veraCryptTestFat32BytesPerSector,
    );
    expect(volume.fatSectorCacheRaceDiscardsForTesting, greaterThan(0));
  });
}

void _registerDoesNotLeakDecryptedBootBytesInFATOpenErrors(
  ToolboxVeraCryptService service,
) {
  test('does not leak decrypted boot bytes in FAT open errors', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    plaintextDataArea[510] = 0x00;
    plaintextDataArea[511] = 0x00;
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);

    await expectLater(
      session.openFat32Volume,
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>()
            .having(
              (e) => e.code,
              'code',
              ToolboxVeraCryptFat32ErrorCode.missingBootSector,
            )
            .having((e) => e.message, 'message', isNull)
            .having(
              (e) => e.toString(),
              'toString',
              allOf(
                isNot(contains('decrypted')),
                isNot(contains('first 32')),
                isNot(contains('encryptedAreaStart')),
              ),
            ),
      ),
    );
  });
}

void _registerOpensAFAT12SessionAndListsTheFixedRootDirectory(
  ToolboxVeraCryptService service,
) {
  test('opens a FAT12 session and lists the fixed root directory', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat12DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    expect(volume.fatType, ToolboxVeraCryptFatType.fat12);
    expect(volume.rootCluster, 0);
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final names = root.entries.map((e) => e.displayName).toSet();
    expect(names, contains('ROOT.TXT'));
  });
}
