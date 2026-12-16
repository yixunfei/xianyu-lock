import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptFatValidationTests(ToolboxVeraCryptService service) {
  _registerEnforcesTheGlobalClusterChainBudgetBeforeAllocation(service);
  _registerBoundsFATSectorCacheAndZeroesEvictionsAndCloseState(service);
  _registerFailsClosedWhenScatteredFATMissesExceedTheWorkBudget(service);
  _registerFailsClosedWhenAFileSizeExceedsItsClusterChainCapacity(service);
  _registerFailsClosedWhenAFileClusterShortReads(service);
  _registerRecursesIntoASubdirectoryAndListsItsEntries(service);
  _registerFailsToOpenASessionWithAWrongPassphrase(service);
  _registerDoesNotFollowACyclicFATTailBeyondDeclaredFileSize(service);
  _registerBoundsDirectoryClusterChainBytesBeforeAllocation(service);
  _registerReconstructsLongFileNamesFromLFNEntries(service);
  _registerDiscardsLFNSequencesWhoseSlotCountExceedsFATLimits(service);
  _registerDiscardsLFNSequencesWithNonContiguousOrdinals(service);
  _registerOverwritesAnExistingFileThroughEncryptedDataAreaWrites(service);
}

void _registerEnforcesTheGlobalClusterChainBudgetBeforeAllocation(
  ToolboxVeraCryptService service,
) {
  test('enforces the global cluster-chain budget before allocation', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final session = service
        .openSessionFromBytes(
          containerBytes: container,
          credential: veraCryptTestCredential('correct horse'),
          pim: 1,
        )
        .session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();

    await expectLater(
      volume.readFile(
        entry: const ToolboxVeraCryptFat32Entry(
          name: 'OVERSIZE.BIN',
          longName: '',
          isDirectory: false,
          size: ToolboxVeraCryptService.maxFat32ReadBytes + 1,
          firstCluster: 3,
        ),
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
        ),
      ),
    );
    expect(volume.dataExtentReadsForTesting, 0);
  });
}

void _registerBoundsFATSectorCacheAndZeroesEvictionsAndCloseState(
  ToolboxVeraCryptService service,
) {
  test(
    'bounds FAT sector cache and zeroes evictions and close state',
    () async {
      final plaintextDataArea =
          veraCryptTestSyntheticFat32ScatteredChainDataArea();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        pim: 1,
      );
      final session = service
          .openSessionFromBytes(
            containerBytes: container,
            credential: veraCryptTestCredential('correct horse'),
            pim: 1,
          )
          .session!;
      final volume = await session.openFat32VolumeForTesting(
        fatSectorCacheBudgetBytes: veraCryptTestFat32BytesPerSector,
      );
      await volume.listDirectory(dirCluster: volume.rootCluster);
      final firstCachedSector = volume.cachedFatSectorsForTesting.single;

      final result = await volume.readFile(
        entry: const ToolboxVeraCryptFat32Entry(
          name: 'SCATTER.BIN',
          longName: '',
          isDirectory: false,
          size: 3 * veraCryptTestFat32BytesPerCluster,
          firstCluster: 3,
        ),
      );
      expect(result.bytes.length, 3 * veraCryptTestFat32BytesPerCluster);
      expect(
        volume.fatSectorCacheBytesForTesting,
        lessThanOrEqualTo(veraCryptTestFat32BytesPerSector),
      );
      expect(volume.fatSectorCacheEntryCountForTesting, 1);
      expect(volume.fatSectorCacheMissesForTesting, 3);
      expect(firstCachedSector.every((value) => value == 0), isTrue);
      final finalCachedSector = volume.cachedFatSectorsForTesting.single;

      await session.close();

      expect(volume.fatSectorCacheBytesForTesting, 0);
      expect(volume.fatSectorCacheEntryCountForTesting, 0);
      expect(finalCachedSector.every((value) => value == 0), isTrue);
      await expectLater(
        volume.readFile(
          entry: const ToolboxVeraCryptFat32Entry(
            name: 'CLOSED.BIN',
            longName: '',
            isDirectory: false,
            size: 1,
            firstCluster: 3,
          ),
        ),
        throwsStateError,
      );
    },
  );
}

void _registerFailsClosedWhenScatteredFATMissesExceedTheWorkBudget(
  ToolboxVeraCryptService service,
) {
  test(
    'fails closed when scattered FAT misses exceed the work budget',
    () async {
      final plaintextDataArea =
          veraCryptTestSyntheticFat32ScatteredChainDataArea();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        pim: 1,
      );
      final session = service
          .openSessionFromBytes(
            containerBytes: container,
            credential: veraCryptTestCredential('correct horse'),
            pim: 1,
          )
          .session!;
      addTearDown(session.close);
      final volume = await session.openFat32VolumeForTesting(
        fatSectorCacheBudgetBytes: veraCryptTestFat32BytesPerSector,
        maxFatSectorReadsPerOperation: 2,
      );
      var callbacks = 0;

      await expectLater(
        volume.readFileChunks(
          entry: const ToolboxVeraCryptFat32Entry(
            name: 'SCATTER.BIN',
            longName: '',
            isDirectory: false,
            size: 3 * veraCryptTestFat32BytesPerCluster,
            firstCluster: 3,
          ),
          onChunk: (chunk) async {
            callbacks += 1;
          },
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (error) => error.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.fatChainTooLong,
          ),
        ),
      );
      expect(callbacks, 0);
      expect(volume.dataExtentReadsForTesting, 0);
    },
  );
}

void _registerFailsClosedWhenAFileSizeExceedsItsClusterChainCapacity(
  ToolboxVeraCryptService service,
) {
  test(
    'fails closed when a file size exceeds its cluster-chain capacity',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final rootOffset = veraCryptTestClusterToOffset(2);
      final declaredSize = veraCryptTestFat32BytesPerCluster + 1;
      plaintextDataArea[rootOffset + 28] = declaredSize & 0xff;
      plaintextDataArea[rootOffset + 29] = (declaredSize >> 8) & 0xff;
      plaintextDataArea[rootOffset + 30] = (declaredSize >> 16) & 0xff;
      plaintextDataArea[rootOffset + 31] = (declaredSize >> 24) & 0xff;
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
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final readme = root.entries.firstWhere(
        (e) => e.displayName == 'README.TXT',
      );

      await expectLater(
        () => volume.readFile(entry: readme),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (e) => e.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.ioFailure,
          ),
        ),
      );
    },
  );
}

void _registerFailsClosedWhenAFileClusterShortReads(
  ToolboxVeraCryptService service,
) {
  test('fails closed when a file cluster short-reads', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_short_read_',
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
    final file = File(
      '${directory.path}${Platform.pathSeparator}short_read.hc',
    );
    await file.writeAsBytes(container, flush: true);

    final open = await service.openSession(
      file: file,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.firstWhere(
      (e) => e.displayName == 'README.TXT',
    );
    final truncationLength =
        ToolboxVeraCryptService.dataAreaOffset +
        veraCryptTestClusterToOffset(3) +
        100;
    await file.writeAsBytes(
      Uint8List.sublistView(container, 0, truncationLength),
      flush: true,
    );

    await expectLater(
      () => volume.readFile(entry: readme),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (e) => e.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
        ),
      ),
    );
  });
}

void _registerRecursesIntoASubdirectoryAndListsItsEntries(
  ToolboxVeraCryptService service,
) {
  test('recurses into a subdirectory and lists its entries', () async {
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
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final docs = root.entries.firstWhere((e) => e.displayName == 'DOCS');
    expect(docs.isDirectory, isTrue);
    final inner = await volume.listDirectory(dirCluster: docs.firstCluster);
    final names = inner.entries.map((e) => e.displayName).toSet();
    expect(names, contains('NOTE.TXT'));
  });
}

void _registerFailsToOpenASessionWithAWrongPassphrase(
  ToolboxVeraCryptService service,
) {
  test('fails to open a session with a wrong passphrase', () {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('wrong passphrase'),
      pim: 1,
    );
    expect(open.success, isFalse);
    expect(open.status, ToolboxVeraCryptSessionStatus.unlockFailed);
    expect(open.session, isNull);
  });
}

void _registerDoesNotFollowACyclicFATTailBeyondDeclaredFileSize(
  ToolboxVeraCryptService service,
) {
  test('does not follow a cyclic FAT tail beyond declared file size', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles(
      cyclicChain: true,
    );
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
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.firstWhere(
      (e) => e.displayName == 'README.TXT',
    );
    final result = await volume.readFile(entry: readme);
    expect(result.bytes, veraCryptTestSyntheticFat32FilePayload());
  });
}

void _registerBoundsDirectoryClusterChainBytesBeforeAllocation(
  ToolboxVeraCryptService service,
) {
  test('bounds directory cluster-chain bytes before allocation', () async {
    final plaintextDataArea =
        veraCryptTestSyntheticFat32OversizedDirectoryDataArea();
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

    await expectLater(
      () => volume.listDirectory(dirCluster: volume.rootCluster),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (e) => e.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.directoryTooLarge,
        ),
      ),
    );
  });
}

void _registerReconstructsLongFileNamesFromLFNEntries(
  ToolboxVeraCryptService service,
) {
  test('reconstructs long file names from LFN entries', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles(
      longNames: true,
    );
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
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final readme = root.entries.firstWhere((e) => e.name == 'README.TXT');
    expect(readme.longName, 'read me notes.txt');
    expect(readme.displayName, 'read me notes.txt');
  });
}

void _registerDiscardsLFNSequencesWhoseSlotCountExceedsFATLimits(
  ToolboxVeraCryptService service,
) {
  test('discards LFN sequences whose slot count exceeds FAT limits', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final rootOffset = veraCryptTestClusterToOffset(2);
    final insertOffset = rootOffset + 64;
    veraCryptTestWriteLfnEntries(
      plaintextDataArea,
      insertOffset,
      'discarded name.txt',
      veraCryptTestLfnChecksum('OTHER   TXT'),
    );
    plaintextDataArea[insertOffset] =
        0x40 | (ToolboxVeraCryptService.maxFat32LongFileNameSlots + 1);
    veraCryptTestWriteShortDirEntry(
      plaintextDataArea,
      insertOffset + 32,
      'OTHER',
      'TXT',
      0x20,
      5,
      veraCryptTestSyntheticFat32NotePayload().length,
    );
    plaintextDataArea[insertOffset + 64] = 0x00;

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
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final other = root.entries.firstWhere((e) => e.name == 'OTHER.TXT');

    expect(other.longName, isEmpty);
    expect(other.displayName, 'OTHER.TXT');
  });
}

void _registerDiscardsLFNSequencesWithNonContiguousOrdinals(
  ToolboxVeraCryptService service,
) {
  test('discards LFN sequences with non-contiguous ordinals', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final rootOffset = veraCryptTestClusterToOffset(2);
    final insertOffset = rootOffset + 64;
    final lfnSlots = veraCryptTestWriteLfnEntries(
      plaintextDataArea,
      insertOffset,
      'two slot name.txt',
      veraCryptTestLfnChecksum('OTHER   TXT'),
    );
    expect(lfnSlots, greaterThan(1));
    plaintextDataArea[insertOffset + 32] = 0x03;
    veraCryptTestWriteShortDirEntry(
      plaintextDataArea,
      insertOffset + lfnSlots * 32,
      'OTHER',
      'TXT',
      0x20,
      5,
      veraCryptTestSyntheticFat32NotePayload().length,
    );
    plaintextDataArea[insertOffset + (lfnSlots + 1) * 32] = 0x00;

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
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final other = root.entries.firstWhere((e) => e.name == 'OTHER.TXT');

    expect(other.longName, isEmpty);
    expect(other.displayName, 'OTHER.TXT');
  });
}

void _registerOverwritesAnExistingFileThroughEncryptedDataAreaWrites(
  ToolboxVeraCryptService service,
) {
  test(
    'overwrites an existing file through encrypted data-area writes',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final originalPayload = veraCryptTestSyntheticFat32FilePayload();
      final replacement = Uint8List.fromList(
        List<int>.generate(
          originalPayload.length,
          (index) => 0x41 + (index % 26),
        ),
      );
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        pim: 1,
      );
      final encryptedClusterOffset =
          ToolboxVeraCryptService.dataAreaOffset +
          veraCryptTestClusterToOffset(3);
      final encryptedBefore = Uint8List.fromList(
        container.sublist(
          encryptedClusterOffset,
          encryptedClusterOffset + veraCryptTestFat32BytesPerCluster,
        ),
      );

      final open = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      final session = open.session!;
      addTearDown(session.close);
      expect(session.isWritable, isTrue);
      final volume = await session.openFat32Volume();
      final root = await volume.listDirectory(dirCluster: volume.rootCluster);
      final readme = root.entries.firstWhere(
        (e) => e.displayName == 'README.TXT',
      );
      expect((await volume.readFile(entry: readme)).bytes, originalPayload);

      final write = await volume.overwriteFileSameSize(
        entry: readme,
        bytes: replacement,
      );
      expect(write.bytesWritten, replacement.length);
      expect(write.clustersTouched, 1);
      expect((await volume.readFile(entry: readme)).bytes, replacement);

      final encryptedAfter = Uint8List.fromList(
        container.sublist(
          encryptedClusterOffset,
          encryptedClusterOffset + veraCryptTestFat32BytesPerCluster,
        ),
      );
      expect(encryptedAfter, isNot(encryptedBefore));

      await session.close();
      final reopened = service.openSessionFromBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      final readOnlySession = reopened.session!;
      addTearDown(readOnlySession.close);
      final reopenedVolume = await readOnlySession.openFat32Volume();
      final reopenedRoot = await reopenedVolume.listDirectory(
        dirCluster: reopenedVolume.rootCluster,
      );
      final reopenedReadme = reopenedRoot.entries.firstWhere(
        (e) => e.displayName == 'README.TXT',
      );
      expect(
        (await reopenedVolume.readFile(entry: reopenedReadme)).bytes,
        replacement,
      );
    },
  );
}
