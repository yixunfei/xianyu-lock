import 'package:crypto/crypto.dart' as crypto;

import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptFatFileIoTests(ToolboxVeraCryptService service) {
  _registerReadsAndOverwritesAFAT12RootFileWithoutResizing(service);
  _registerReadsASingleFileBackToItsPlaintextBytes(service);
  _registerCoalescesContiguousFileClustersIntoOneBoundedExtent(service);
  _registerKeepsFragmentedFileReadsOrderedAndExplicitlyBounded(service);
  _registerRejectsFragmentedExtentsBeforeAnyPlaintextCallback(service);
  _registerStreamsExportChunksAndOverwritesEachConsumedBuffer(service);
  _registerStreamsAVerifiedExportDirectlyToAFileSink(service);
  _registerDetectsContainerLengthChangesDuringStreamedExport(service);
  _registerBindsStreamedExportToThePreviewDigest(service);
  _registerCancelsAChunkedReadBetweenBoundedExtents(service);
}

void _registerReadsAndOverwritesAFAT12RootFileWithoutResizing(
  ToolboxVeraCryptService service,
) {
  test('reads and overwrites a FAT12 root file without resizing', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat12DataAreaWithFiles();
    final expectedPayload = veraCryptTestSyntheticFat12FilePayload();
    final replacement = Uint8List.fromList(
      List<int>.generate(
        expectedPayload.length,
        (index) => 0x30 + (index % 10),
      ),
    );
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
    final rootFile = root.entries.firstWhere(
      (e) => e.displayName == 'ROOT.TXT',
    );
    expect((await volume.readFile(entry: rootFile)).bytes, expectedPayload);

    final write = await volume.overwriteFileSameSize(
      entry: rootFile,
      bytes: replacement,
    );
    expect(write.bytesWritten, replacement.length);
    expect(write.clustersTouched, 1);
    expect((await volume.readFile(entry: rootFile)).bytes, replacement);
  });
}

void _registerReadsASingleFileBackToItsPlaintextBytes(
  ToolboxVeraCryptService service,
) {
  test('reads a single file back to its plaintext bytes', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final expectedPayload = veraCryptTestSyntheticFat32FilePayload();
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
    expect(result.bytes, equals(expectedPayload));
    expect(result.truncated, isFalse);
  });
}

void _registerCoalescesContiguousFileClustersIntoOneBoundedExtent(
  ToolboxVeraCryptService service,
) {
  test('coalesces contiguous file clusters into one bounded extent', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 0x0fffffff);
    final expected = veraCryptTestFillSyntheticFat32Clusters(
      plaintextDataArea,
      <int>[3, 4, 5],
    );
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
    final before = volume.dataExtentReadsForTesting;
    final result = await volume.readFile(
      entry: const ToolboxVeraCryptFat32Entry(
        name: 'EXTENT.BIN',
        longName: '',
        isDirectory: false,
        size: 3 * veraCryptTestFat32BytesPerCluster,
        firstCluster: 3,
      ),
    );

    expect(result.bytes, expected);
    expect(volume.dataExtentReadsForTesting - before, 1);
    expect(volume.fatSectorCacheMissesForTesting, 1);
    expect(volume.fatSectorCacheHitsForTesting, 2);
  });
}

void _registerKeepsFragmentedFileReadsOrderedAndExplicitlyBounded(
  ToolboxVeraCryptService service,
) {
  test('keeps fragmented file reads ordered and explicitly bounded', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 0x0fffffff);
    final expected = veraCryptTestFillSyntheticFat32Clusters(
      plaintextDataArea,
      <int>[3, 5, 4],
    );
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
      maxExtentReadsPerOperation: 3,
    );
    final result = await volume.readFile(
      entry: const ToolboxVeraCryptFat32Entry(
        name: 'FRAGMENT.BIN',
        longName: '',
        isDirectory: false,
        size: 3 * veraCryptTestFat32BytesPerCluster,
        firstCluster: 3,
      ),
    );

    expect(result.bytes, expected);
    expect(volume.dataExtentReadsForTesting, 3);
  });
}

void _registerRejectsFragmentedExtentsBeforeAnyPlaintextCallback(
  ToolboxVeraCryptService service,
) {
  test('rejects fragmented extents before any plaintext callback', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 0x0fffffff);
    veraCryptTestFillSyntheticFat32Clusters(plaintextDataArea, <int>[3, 5, 4]);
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
      maxExtentReadsPerOperation: 2,
    );
    var callbacks = 0;

    await expectLater(
      volume.readFileChunks(
        entry: const ToolboxVeraCryptFat32Entry(
          name: 'FRAGMENT.BIN',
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
  });
}

void _registerStreamsExportChunksAndOverwritesEachConsumedBuffer(
  ToolboxVeraCryptService service,
) {
  test('streams export chunks and overwrites each consumed buffer', () async {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 0x0fffffff);
    final expected = veraCryptTestFillSyntheticFat32Clusters(
      plaintextDataArea,
      <int>[3, 4, 5],
    );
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
      maxExtentReadBytes: veraCryptTestFat32BytesPerCluster,
    );
    final retainedChunkViews = <Uint8List>[];
    final exported = BytesBuilder(copy: true);
    final summary = await volume.readFileChunks(
      entry: const ToolboxVeraCryptFat32Entry(
        name: 'STREAM.BIN',
        longName: '',
        isDirectory: false,
        size: 3 * veraCryptTestFat32BytesPerCluster,
        firstCluster: 3,
      ),
      onChunk: (chunk) async {
        retainedChunkViews.add(chunk);
        exported.add(chunk);
      },
    );

    expect(exported.takeBytes(), expected);
    expect(summary.bytesRead, expected.length);
    expect(summary.sha256, crypto.sha256.convert(expected).toString());
    expect(retainedChunkViews, hasLength(3));
    expect(
      retainedChunkViews.every((chunk) => chunk.every((value) => value == 0)),
      isTrue,
    );
  });
}

void _registerStreamsAVerifiedExportDirectlyToAFileSink(
  ToolboxVeraCryptService service,
) {
  test('streams a verified export directly to a file sink', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_stream_export_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 0x0fffffff);
    final expected = veraCryptTestFillSyntheticFat32Clusters(
      plaintextDataArea,
      <int>[3, 4, 5],
    );
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final source = File('${directory.path}${Platform.pathSeparator}source.hc');
    final destination = File(
      '${directory.path}${Platform.pathSeparator}export.bin',
    );
    await source.writeAsBytes(container, flush: true);
    final session = (await service.openSession(
      file: source,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    )).session!;
    addTearDown(session.close);
    final volume = await session.openFat32VolumeForTesting(
      maxExtentReadBytes: veraCryptTestFat32BytesPerCluster,
    );
    const entry = ToolboxVeraCryptFat32Entry(
      name: 'EXPORT.BIN',
      longName: '',
      isDirectory: false,
      size: 3 * veraCryptTestFat32BytesPerCluster,
      firstCluster: 3,
    );
    final preview = await volume.readFileChunks(
      entry: entry,
      onChunk: (chunk) async {},
    );
    final writer = await destination.open(mode: FileMode.write);
    ToolboxVeraCryptFat32FileStreamResult summary;
    try {
      summary = await volume.readFileChunks(
        entry: entry,
        expectedSha256: preview.sha256,
        onChunk: (chunk) => writer.writeFrom(chunk),
      );
      await writer.flush();
    } finally {
      await writer.close();
    }

    expect(summary.bytesRead, expected.length);
    expect(summary.sha256, preview.sha256);
    expect(await destination.readAsBytes(), expected);
  });
}

void _registerDetectsContainerLengthChangesDuringStreamedExport(
  ToolboxVeraCryptService service,
) {
  test('detects container length changes during streamed export', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_stream_source_change_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 0x0fffffff);
    veraCryptTestFillSyntheticFat32Clusters(plaintextDataArea, <int>[3, 4, 5]);
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );
    final source = File('${directory.path}${Platform.pathSeparator}source.hc');
    await source.writeAsBytes(container, flush: true);
    final session = (await service.openSession(
      file: source,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    )).session!;
    addTearDown(session.close);
    final volume = await session.openFat32VolumeForTesting(
      maxExtentReadBytes: veraCryptTestFat32BytesPerCluster,
    );
    const entry = ToolboxVeraCryptFat32Entry(
      name: 'MUTATE.BIN',
      longName: '',
      isDirectory: false,
      size: 3 * veraCryptTestFat32BytesPerCluster,
      firstCluster: 3,
    );
    final preview = await volume.readFileChunks(
      entry: entry,
      onChunk: (chunk) async {},
    );
    var callbacks = 0;

    await expectLater(
      volume.readFileChunks(
        entry: entry,
        expectedSha256: preview.sha256,
        onChunk: (chunk) async {
          callbacks += 1;
          if (callbacks == 1) {
            await source.writeAsBytes(
              const <int>[0xa5],
              mode: FileMode.append,
              flush: true,
            );
          }
        },
      ),
      throwsA(
        isA<ToolboxVeraCryptFat32Exception>().having(
          (error) => error.code,
          'code',
          ToolboxVeraCryptFat32ErrorCode.ioFailure,
        ),
      ),
    );
    expect(callbacks, greaterThan(0));
  });
}

void _registerBindsStreamedExportToThePreviewDigest(
  ToolboxVeraCryptService service,
) {
  test('binds streamed export to the preview digest', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_digest_mismatch_',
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
    final session = service
        .openSessionFromBytes(
          containerBytes: container,
          credential: veraCryptTestCredential('correct horse'),
          pim: 1,
        )
        .session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final entry = root.entries.firstWhere(
      (candidate) => candidate.displayName == 'README.TXT',
    );
    final preview = await volume.readFileChunks(
      entry: entry,
      onChunk: (chunk) async {},
    );
    final encryptedPayloadOffset =
        ToolboxVeraCryptService.dataAreaOffset +
        veraCryptTestClusterToOffset(3);
    container[encryptedPayloadOffset] ^= 0x01;
    final destination = File(
      '${directory.path}${Platform.pathSeparator}mismatch.bin',
    );
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
    );
    final pending = File(transaction.pendingPathForTesting);
    var exportedBytes = 0;

    try {
      await expectLater(
        volume.readFileChunks(
          entry: entry,
          expectedSha256: preview.sha256,
          onChunk: (chunk) async {
            exportedBytes += chunk.length;
            await transaction.writeChunk(chunk);
          },
        ),
        throwsA(
          isA<ToolboxVeraCryptFat32Exception>().having(
            (error) => error.code,
            'code',
            ToolboxVeraCryptFat32ErrorCode.ioFailure,
          ),
        ),
      );
    } finally {
      await transaction.abort();
    }
    expect(exportedBytes, entry.size);
    expect(await pending.exists(), isFalse);
    expect(await destination.exists(), isFalse);
  });
}

void _registerCancelsAChunkedReadBetweenBoundedExtents(
  ToolboxVeraCryptService service,
) {
  test('cancels a chunked read between bounded extents', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_export_cancel_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    veraCryptTestSetFat32Entry(plaintextDataArea, 3, 4);
    veraCryptTestSetFat32Entry(plaintextDataArea, 4, 5);
    veraCryptTestSetFat32Entry(plaintextDataArea, 5, 0x0fffffff);
    veraCryptTestFillSyntheticFat32Clusters(plaintextDataArea, <int>[3, 4, 5]);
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
      maxExtentReadBytes: veraCryptTestFat32BytesPerCluster,
    );
    final cancellation = ToolboxVeraCryptCancellationToken();
    final destination = File(
      '${directory.path}${Platform.pathSeparator}cancelled.bin',
    );
    final transaction = await ToolboxVeraCryptFat32ExportTransaction.begin(
      destination: destination,
    );
    final pending = File(transaction.pendingPathForTesting);
    Uint8List? consumedChunk;
    var callbacks = 0;

    try {
      await expectLater(
        volume.readFileChunks(
          entry: const ToolboxVeraCryptFat32Entry(
            name: 'CANCEL.BIN',
            longName: '',
            isDirectory: false,
            size: 3 * veraCryptTestFat32BytesPerCluster,
            firstCluster: 3,
          ),
          cancellationToken: cancellation,
          onChunk: (chunk) async {
            callbacks += 1;
            consumedChunk = chunk;
            await transaction.writeChunk(chunk);
            cancellation.cancel();
          },
        ),
        throwsA(isA<ToolboxVeraCryptOperationCancelledException>()),
      );
    } finally {
      await transaction.abort();
    }
    expect(callbacks, 1);
    expect(consumedChunk, isNotNull);
    expect(consumedChunk!.every((value) => value == 0), isTrue);
    expect(volume.dataExtentReadsForTesting, 1);
    expect(await pending.exists(), isFalse);
    expect(await destination.exists(), isFalse);
  });
}
