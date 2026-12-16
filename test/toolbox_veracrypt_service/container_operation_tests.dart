import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptContainerOperationTests(ToolboxVeraCryptService service) {
  _registerCreatesAnEmptyEncryptedFatContainer(service);
  _registerCreatesAnEncryptedFATContainerWithARootFile(service);
  _registerUnlockOptionsBoundCompatibilityAndBackupWork(service);
  _registerCreatesLargerRootFileContainersWithWiderFATClusters(service);
  _registerKeepsSystemMountOutOfTheSupportMatrix(service);
  _registerFallsBackToTheStandardBackupHeaderWhenThePrimaryIsCorrupted(service);
  _registerHeaderUnlockFallbackExposesBackupSuccessWithoutOpeningASession(
    service,
  );
  _registerCancelledFileUnlockDoesNotEnterAKDFWorker(service);
}

void _registerUnlockOptionsBoundCompatibilityAndBackupWork(
  ToolboxVeraCryptService service,
) {
  test(
    'unlock options bound compatibility scanning and backup recovery',
    () async {
      final directory = Directory.systemTemp.createTempSync(
        'cvt_veracrypt_unlock_options_',
      );
      addTearDown(() {
        if (directory.existsSync()) {
          directory.deleteSync(recursive: true);
        }
      });
      final created = service.createContainerBytes(
        credential: veraCryptTestCredential('unlock options'),
        files: const <ToolboxVeraCryptCreateFileInput>[],
        cipherChain: ToolboxVeraCryptCipherChain.serpent,
        pim: 1,
      );
      final file = File('${directory.path}/options.hc')
        ..writeAsBytesSync(created.containerBytes, flush: true);

      final fast = await service.openSession(
        file: file,
        credential: veraCryptTestCredential('unlock options'),
        unlockOptions: ToolboxVeraCryptUnlockOptions.fast,
        pim: 1,
      );
      expect(fast.success, isFalse);

      final compatible = await service.openSession(
        file: file,
        credential: veraCryptTestCredential('unlock options'),
        unlockOptions: ToolboxVeraCryptUnlockOptions.compatible
            .withBackupHeader(false),
        pim: 1,
      );
      expect(compatible.success, isTrue);
      await compatible.session!.close();

      final corrupted = Uint8List.fromList(created.containerBytes);
      for (
        var index = 0;
        index < ToolboxVeraCryptService.headerSize;
        index += 1
      ) {
        corrupted[index] ^= 0xa5;
      }
      file.writeAsBytesSync(corrupted, flush: true);
      final withoutBackup = await service.openSession(
        file: file,
        credential: veraCryptTestCredential('unlock options'),
        unlockOptions: ToolboxVeraCryptUnlockOptions.compatible
            .withBackupHeader(false),
        pim: 1,
      );
      expect(withoutBackup.success, isFalse);

      final withBackup = await service.openSession(
        file: file,
        credential: veraCryptTestCredential('unlock options'),
        unlockOptions: ToolboxVeraCryptUnlockOptions.compatible,
        pim: 1,
      );
      expect(withBackup.success, isTrue);
      expect(
        withBackup.headerUnlockResult.headerWindowKind,
        ToolboxVeraCryptHeaderWindowKind.backup,
      );
      await withBackup.session!.close();
      corrupted.fillRange(0, corrupted.length, 0);
      created.containerBytes.fillRange(0, created.containerBytes.length, 0);
    },
  );
}

void _registerCreatesAnEmptyEncryptedFatContainer(
  ToolboxVeraCryptService service,
) {
  test('creates and unlocks an empty encrypted FAT container', () async {
    final created = service.createContainerBytes(
      credential: veraCryptTestCredential('empty container'),
      files: const <ToolboxVeraCryptCreateFileInput>[],
      pim: 1,
    );

    expect(created.files, isEmpty);
    expect(created.fatType, ToolboxVeraCryptFatType.fat12);
    final open = service.openSessionFromBytes(
      containerBytes: created.containerBytes,
      credential: veraCryptTestCredential('empty container'),
      pim: 1,
    );
    expect(open.success, isTrue);
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    expect(root.entries, isEmpty);
  });
}

void _registerCreatesAnEncryptedFATContainerWithARootFile(
  ToolboxVeraCryptService service,
) {
  test('creates an encrypted FAT container with a root file', () async {
    final payload = Uint8List.fromList(
      utf8.encode('created container payload'),
    );
    final secondPayload = Uint8List.fromList(utf8.encode('second file'));
    final created = service.createContainerBytes(
      credential: veraCryptTestCredential('create me'),
      files: <ToolboxVeraCryptCreateFileInput>[
        ToolboxVeraCryptCreateFileInput(name: 'hello.txt', bytes: payload),
        ToolboxVeraCryptCreateFileInput(name: 'notes.md', bytes: secondPayload),
      ],
      pim: 1,
    );
    _expectCreatedContainerLayout(service, created, payload, secondPayload);
    await _expectCreatedContainerRoundTrip(
      service,
      created,
      payload,
      secondPayload,
    );
  });
}

void _expectCreatedContainerLayout(
  ToolboxVeraCryptService service,
  ToolboxVeraCryptCreateContainerResult created,
  Uint8List payload,
  Uint8List secondPayload,
) {
  expect(created.fatType, ToolboxVeraCryptFatType.fat12);
  expect(
    created.files.map((file) => file.storedName),
    containsAll(<String>['HELLO.TXT', 'NOTES.MD']),
  );
  expect(created.containerBytes.length, created.containerSize);
  final backupOffset =
      created.containerBytes.length -
      ToolboxVeraCryptService.backupHeaderAreaSize;
  final primaryHeader = Uint8List.sublistView(
    created.containerBytes,
    0,
    ToolboxVeraCryptService.headerSize,
  );
  final backupHeader = Uint8List.sublistView(
    created.containerBytes,
    backupOffset,
    backupOffset + ToolboxVeraCryptService.headerSize,
  );
  expect(backupHeader, isNot(equals(primaryHeader)));
  expect(
    veraCryptTestAnyNonZeroRange(
      created.containerBytes,
      ToolboxVeraCryptService.headerSize,
      ToolboxVeraCryptService.dataAreaOffset,
    ),
    isTrue,
  );
  expect(
    veraCryptTestAnyNonZeroRange(
      created.containerBytes,
      backupOffset + ToolboxVeraCryptService.headerSize,
      created.containerBytes.length,
    ),
    isTrue,
  );
  expect(veraCryptTestIndexOfBytes(created.containerBytes, payload), -1);
  expect(veraCryptTestIndexOfBytes(created.containerBytes, secondPayload), -1);
  final inspection = service.inspectBytes(
    bytes: created.containerBytes,
    fileName: 'created.hc',
  );
  expect(inspection.hasPrimaryHeader, isTrue);
  expect(inspection.hasBackupHeader, isTrue);
}

Future<void> _expectCreatedContainerRoundTrip(
  ToolboxVeraCryptService service,
  ToolboxVeraCryptCreateContainerResult created,
  Uint8List payload,
  Uint8List secondPayload,
) async {
  final open = service.openSessionFromBytes(
    containerBytes: created.containerBytes,
    credential: veraCryptTestCredential('create me'),
    pim: 1,
  );
  expect(open.success, isTrue);
  final session = open.session!;
  addTearDown(session.close);
  final volume = await session.openFat32Volume();
  final root = await volume.listDirectory(dirCluster: volume.rootCluster);
  final hello = root.entries.firstWhere(
    (entry) => entry.displayName == 'HELLO.TXT',
  );
  final notes = root.entries.firstWhere(
    (entry) => entry.displayName == 'NOTES.MD',
  );
  expect((await volume.readFile(entry: hello)).bytes, payload);
  expect((await volume.readFile(entry: notes)).bytes, secondPayload);

  final wrong = service.openSessionFromBytes(
    containerBytes: created.containerBytes,
    credential: veraCryptTestCredential('wrong'),
    pim: 1,
  );
  expect(wrong.success, isFalse);

  final corruptedPrimary = Uint8List.fromList(created.containerBytes);
  for (var index = 0; index < ToolboxVeraCryptService.headerSize; index++) {
    corruptedPrimary[index] ^= 0xa5;
  }
  final backupOpen = service.openSessionFromBytes(
    containerBytes: corruptedPrimary,
    credential: veraCryptTestCredential('create me'),
    pim: 1,
  );
  expect(backupOpen.success, isTrue);
  expect(
    backupOpen.headerUnlockResult.headerWindowKind,
    ToolboxVeraCryptHeaderWindowKind.backup,
  );
  addTearDown(backupOpen.session!.close);
}

void _registerCreatesLargerRootFileContainersWithWiderFATClusters(
  ToolboxVeraCryptService service,
) {
  test('creates larger root-file containers with wider FAT clusters', () async {
    final payload = Uint8List(33 * 1024 * 1024 + 1);
    payload[0] = 0x41;
    payload[payload.length - 1] = 0x5a;

    final created = service.createContainerBytes(
      credential: veraCryptTestCredential('large create'),
      files: <ToolboxVeraCryptCreateFileInput>[
        ToolboxVeraCryptCreateFileInput(name: 'large.bin', bytes: payload),
      ],
      pim: 1,
    );

    expect(created.fatType, ToolboxVeraCryptFatType.fat16);
    final open = service.openSessionFromBytes(
      containerBytes: created.containerBytes,
      credential: veraCryptTestCredential('large create'),
      pim: 1,
    );
    expect(open.success, isTrue);
    final session = open.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    expect(volume.fatType, ToolboxVeraCryptFatType.fat16);
    expect(volume.sectorsPerCluster, greaterThan(1));
    final root = await volume.listDirectory(dirCluster: volume.rootCluster);
    final large = root.entries.singleWhere(
      (entry) => entry.displayName == 'LARGE.BIN',
    );
    expect(large.size, payload.length);
  });
}

void _registerKeepsSystemMountOutOfTheSupportMatrix(
  ToolboxVeraCryptService service,
) {
  test('keeps system mount out of the support matrix', () {
    expect(
      ToolboxVeraCryptService.supportMatrix.any(
        (feature) => feature.labelKey.contains('system_mount'),
      ),
      isFalse,
    );
    expect(
      ToolboxVeraCryptService.supportMatrix.map((feature) => feature.labelKey),
      containsAll(<String>[
        'toolbox.crypto.veracrypt.support.feature.cipher_chains',
        'toolbox.crypto.veracrypt.support.feature.kdf_primary',
      ]),
    );
    expect(
      ToolboxVeraCryptService.supportMatrix.any(
        (feature) => feature.labelKey.endsWith('.cipher_core_gaps'),
      ),
      isFalse,
    );
    expect(
      ToolboxVeraCryptService.supportMatrix.any(
        (feature) => feature.labelKey.endsWith('.kdf_core_gaps'),
      ),
      isFalse,
    );
    expect(
      ToolboxVeraCryptService.supportMatrix.any(
        (feature) => feature.labelKey.endsWith('.fat32_same_size_write'),
      ),
      isFalse,
    );
  });
}

void _registerFallsBackToTheStandardBackupHeaderWhenThePrimaryIsCorrupted(
  ToolboxVeraCryptService service,
) {
  test(
    'falls back to the standard backup header when the primary is corrupted',
    () {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        pim: 1,
      );
      // Corrupt the primary header salt + encrypted area so the primary
      // unlock returns `failed` (CRC/magic will not validate). The standard
      // backup header lives at fileSize - backupHeaderAreaSize; this is a
      // fresh 512-byte header copy that VeraCrypt writes and our builder
      // does NOT emit, so we synthesize one here from the same parameters.
      for (var i = 0; i < ToolboxVeraCryptService.headerSize; i += 1) {
        container[i] = container[i] ^ 0xa5;
      }
      final backupOffset =
          container.length - ToolboxVeraCryptService.backupHeaderAreaSize;
      final backupHeader = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        volumeSize: plaintextDataArea.length,
        encryptedAreaStart: ToolboxVeraCryptService.dataAreaOffset,
        pim: 1,
      );
      container.setRange(
        backupOffset,
        backupOffset + backupHeader.length,
        backupHeader,
      );

      final open = service.openSessionFromBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );

      // Primary unlock failed, so the service retries the backup header and
      // must succeed.
      expect(open.success, isTrue);
      expect(open.status, ToolboxVeraCryptSessionStatus.success);
      expect(open.session, isNotNull);
      expect(
        open.headerUnlockResult.headerWindowKind,
        ToolboxVeraCryptHeaderWindowKind.backup,
      );
      expect(
        open.headerUnlockResult.notes,
        contains('toolbox.crypto.veracrypt.note.header_unlock_via_backup'),
      );
    },
  );
}

void _registerHeaderUnlockFallbackExposesBackupSuccessWithoutOpeningASession(
  ToolboxVeraCryptService service,
) {
  test(
    'header unlock fallback exposes backup success without opening a session',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'toolbox_veracrypt_backup_unlock_',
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
      for (var i = 0; i < ToolboxVeraCryptService.headerSize; i += 1) {
        container[i] = container[i] ^ 0xa5;
      }
      final backupOffset =
          container.length - ToolboxVeraCryptService.backupHeaderAreaSize;
      final backupHeader = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        volumeSize: plaintextDataArea.length,
        encryptedAreaStart: ToolboxVeraCryptService.dataAreaOffset,
        pim: 1,
      );
      container.setRange(
        backupOffset,
        backupOffset + backupHeader.length,
        backupHeader,
      );
      final file = File('${directory.path}/backup-only.hc');
      await file.writeAsBytes(container, flush: true);

      final result = await service.attemptHeaderUnlock(
        file: file,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );

      expect(result.success, isTrue);
      expect(result.headerWindowKind, ToolboxVeraCryptHeaderWindowKind.backup);
      expect(
        result.notes,
        contains('toolbox.crypto.veracrypt.note.header_unlock_via_backup'),
      );
    },
  );
}

void _registerCancelledFileUnlockDoesNotEnterAKDFWorker(
  ToolboxVeraCryptService service,
) {
  test('cancelled file unlock does not enter a KDF worker', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_cancelled_unlock_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final file = File('${directory.path}/cancelled.hc');
    await file.writeAsBytes(
      Uint8List(ToolboxVeraCryptService.minContainerBytes),
      flush: true,
    );
    final cancellationToken = ToolboxVeraCryptCancellationToken()..cancel();

    await expectLater(
      service.attemptHeaderUnlock(
        file: file,
        credential: veraCryptTestCredential('never derived'),
        cancellationToken: cancellationToken,
        pim: 1,
      ),
      throwsA(isA<ToolboxVeraCryptOperationCancelledException>()),
    );
  });
}
