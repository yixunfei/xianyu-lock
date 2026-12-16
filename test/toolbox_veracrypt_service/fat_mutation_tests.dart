import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptFatMutationTests(ToolboxVeraCryptService service) {
  _registerRejectsWritesFromAReadOnlyUnlockedSession(service);
  _registerRejectsSameFileOverwriteWhenTheSizeWouldChange(service);
  _registerWritesThroughASeekableFileSessionWithoutTruncatingTheContainer(
    service,
  );
  _registerRejectsABPBWhoseTotalSectorsExceedTheUnlockedDataArea(service);
  _registerCloseZeroesTheSessionAndRejectsFurtherReads(service);
  _registerReadsAZeroLengthFileAsEmptyBytes(service);
  _registerReportsABadClusterMarker0x0FFFFFF7AsADistinctError(service);
  _registerAppliesTheNTLowercaseCaseInfoFlagTo83Names(service);
  _registerDiscardsLFNSlotsWhoseChecksumDoesNotMatchTheShortEntry(service);
}

void _registerRejectsWritesFromAReadOnlyUnlockedSession(
  ToolboxVeraCryptService service,
) {
  test('rejects writes from a read-only unlocked session', () async {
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
    expect(session.isWritable, isFalse);
    await expectLater(
      () => session.writeDataAreaBytes(
        offsetInDataArea: veraCryptTestClusterToOffset(3),
        bytes: Uint8List.fromList(<int>[1, 2, 3]),
      ),
      throwsA(isA<StateError>()),
    );
  });
}

void _registerRejectsSameFileOverwriteWhenTheSizeWouldChange(
  ToolboxVeraCryptService service,
) {
  test('rejects same-file overwrite when the size would change', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final open = service.openWritableSessionFromBytesForTesting(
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
      () => volume.overwriteFileSameSize(
        entry: readme,
        bytes: Uint8List(readme.size + 1),
      ),
      throwsA(isA<ArgumentError>()),
    );
  });
}

void _registerWritesThroughASeekableFileSessionWithoutTruncatingTheContainer(
  ToolboxVeraCryptService service,
) {
  test(
    'writes through a seekable file session without truncating the container',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'toolbox_veracrypt_write_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final originalPayload = veraCryptTestSyntheticFat32FilePayload();
      final replacement = Uint8List.fromList(
        List<int>.generate(
          originalPayload.length,
          (index) => 0x7a - (index % 26),
        ),
      );
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        pim: 1,
      );
      final file = File('${directory.path}/writable.hc');
      await file.writeAsBytes(container, flush: true);
      final originalLength = await file.length();

      final open = await service.openWritableSessionForTesting(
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
      await volume.overwriteFileSameSize(entry: readme, bytes: replacement);
      await session.close();
      expect(await file.length(), originalLength);

      final reopened = await service.openSession(
        file: file,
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

void _registerRejectsABPBWhoseTotalSectorsExceedTheUnlockedDataArea(
  ToolboxVeraCryptService service,
) {
  test(
    'rejects a BPB whose total sectors exceed the unlocked data area',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final tooLarge = veraCryptTestFat32TotalSectors + 1;
      plaintextDataArea[32] = tooLarge & 0xff;
      plaintextDataArea[33] = (tooLarge >> 8) & 0xff;
      plaintextDataArea[34] = (tooLarge >> 16) & 0xff;
      plaintextDataArea[35] = (tooLarge >> 24) & 0xff;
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
          isA<ToolboxVeraCryptFat32Exception>().having(
            (e) => e.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.implausibleBpb,
          ),
        ),
      );
    },
  );
}

void _registerCloseZeroesTheSessionAndRejectsFurtherReads(
  ToolboxVeraCryptService service,
) {
  test('close zeroes the session and rejects further reads', () async {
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
    await session.close();
    expect(session.isClosed, isTrue);
    expect(
      () => session.readDataAreaBytes(offsetInDataArea: 0, length: 512),
      throwsA(isA<StateError>()),
    );
  });
}

void _registerReadsAZeroLengthFileAsEmptyBytes(
  ToolboxVeraCryptService service,
) {
  test('reads a zero-length file as empty bytes', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles(
      zeroLengthFile: true,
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
    final empty = root.entries.firstWhere((e) => e.displayName == 'EMPTY.TXT');
    expect(empty.size, 0);
    // A zero-length file must short-circuit and return empty bytes rather
    // than treating firstCluster=0 as an out-of-range error.
    final result = await volume.readFile(entry: empty);
    expect(result.bytes, isEmpty);
    expect(result.truncated, isFalse);
  });
}

void _registerReportsABadClusterMarker0x0FFFFFF7AsADistinctError(
  ToolboxVeraCryptService service,
) {
  test(
    'reports a bad-cluster marker (0x0FFFFFF7) as a distinct error',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles(
        badCluster: true,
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
      // The bad-cluster sentinel must surface as badCluster, NOT the
      // pre-fix fatChainCycle misclassification.
      await expectLater(
        () => volume.readFile(entry: readme),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (e) => e.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.badCluster,
          ),
        ),
      );
    },
  );
}

void _registerAppliesTheNTLowercaseCaseInfoFlagTo83Names(
  ToolboxVeraCryptService service,
) {
  test('applies the NT lowercase case-info flag to 8.3 names', () async {
    final plaintextDataArea = Uint8List(
      veraCryptTestFat32TotalSectors * veraCryptTestFat32BytesPerSector,
    );
    veraCryptTestWriteFat32BootSector(plaintextDataArea);
    veraCryptTestSetFat32Entry(plaintextDataArea, 0, 0x0ffffff8);
    veraCryptTestSetFat32Entry(plaintextDataArea, 1, 0x0fffffff);
    veraCryptTestSetFat32Entry(plaintextDataArea, 2, 0x0fffffff);
    // Mirror into FAT #1.
    for (var cluster = 0; cluster <= 2; cluster++) {
      final base =
          veraCryptTestFat32ReservedSectors * veraCryptTestFat32BytesPerSector;
      final value =
          plaintextDataArea[base + cluster * 4] |
          (plaintextDataArea[base + cluster * 4 + 1] << 8) |
          (plaintextDataArea[base + cluster * 4 + 2] << 16) |
          (plaintextDataArea[base + cluster * 4 + 3] << 24);
      final mirror = base + veraCryptTestFat32BytesPerSector + cluster * 4;
      plaintextDataArea[mirror] = value & 0xff;
      plaintextDataArea[mirror + 1] = (value >> 8) & 0xff;
      plaintextDataArea[mirror + 2] = (value >> 16) & 0xff;
      plaintextDataArea[mirror + 3] = (value >> 24) & 0xff;
    }
    // Root dir: one short-only entry "lower.TXT" with both base + ext
    // lowercase flags set (0x08 | 0x10 = 0x18), no LFN.
    final rootOffset = veraCryptTestClusterToOffset(2);
    veraCryptTestWriteShortDirEntry(
      plaintextDataArea,
      rootOffset,
      'LOWER',
      'TXT',
      0x20,
      0,
      0,
      ntCase: 0x18,
    );
    plaintextDataArea[rootOffset + 32] = 0x00;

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
    final entry = root.entries.single;
    // Without the NT flag the parser returned "LOWER.TXT"; with 0x18 it
    // must render as the lowercase form.
    expect(entry.name, 'lower.txt');
    expect(entry.displayName, 'lower.txt');
  });
}

void _registerDiscardsLFNSlotsWhoseChecksumDoesNotMatchTheShortEntry(
  ToolboxVeraCryptService service,
) {
  test(
    'discards LFN slots whose checksum does not match the short entry',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      // Append a stray LFN sequence with a deliberately wrong checksum right
      // before a fresh short entry, simulating leftover LFN slots that were
      // not cleaned up. The parser must drop them and fall back to the short
      // name rather than emitting a contaminated long name.
      final docsOffset = veraCryptTestClusterToOffset(4);
      // NOTE.TXT short entry currently lives at docsOffset + 64. Move the
      // end-of-directory marker and insert a second short entry with orphan
      // LFN slots after it.
      final orphanOffset = docsOffset + 96; // first free slot in docs dir
      veraCryptTestWriteLfnEntries(
        plaintextDataArea,
        orphanOffset,
        'poisoned wrong.txt',
        veraCryptTestLfnChecksum('NOTE     TXT') ^
            0xff, // intentionally wrong checksum
      );
      veraCryptTestWriteShortDirEntry(
        plaintextDataArea,
        orphanOffset + 32,
        'OTHER',
        'TXT',
        0x20,
        5,
        veraCryptTestSyntheticFat32NotePayload().length,
      );
      plaintextDataArea[orphanOffset + 64] = 0x00;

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
      final docs = await volume.listDirectory(
        dirCluster: volume.rootCluster == 2 ? 4 : 4,
      );
      final other = docs.entries.firstWhere((e) => e.name == 'OTHER.TXT');
      // The orphaned LFN sequence (checksum mismatch) must NOT leak into the
      // short entry's longName.
      expect(other.longName, isEmpty);
      expect(other.displayName, 'OTHER.TXT');
    },
  );
}
