import 'package:crypto/crypto.dart' as crypto;

import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptHeaderUnlockTests(ToolboxVeraCryptService service) {
  _registerUnlocksASyntheticAESXTSPBKDF2SHA512Header(service);
  _registerUnlocksASyntheticAESXTSPBKDF2SHA256HeaderWithPIM(service);
  _registerUnlocksASyntheticCipherChainIdXTSHeader(service);
  _registerUnlocksASyntheticKdfLabelKeyHeader(service);
  _registerUnlocksASyntheticArgon2idHeader(service);
  _registerUsesVeraCryptKeyfilePoolWhenUnlockingASyntheticHeader(service);
  _registerReportsFailedUnlockForAWrongPassphrase(service);
  _registerRejectsInvalidSectorSizeBeforeCreatingAHeader(service);
  _registerProbesASyntheticAESXTSDataAreaAfterHeaderUnlock(service);
  _registerReusesAnUnlockedSessionForADataProbeWithoutAnotherKDF(service);
  _registerProbesASyntheticAESTwofishXTSDataAreaAfterHeaderUnlock(service);
  _registerDataProbeUsesTheAbsoluteContainerSectorAsTheXTSDataUnitBase(service);
  _registerRejectsUnlockedSessionsAndProbesWhenEncryptedAreaExceedsFile(
    service,
  );
  _registerRejectsDecodedLayoutsWhoseDataAreaOverlapsHeaderWindows(service);
  _registerReportsDataProbeUnlockFailureForAWrongPassphrase(service);
  _registerRejectsUnlockedDataProbeWhenTheEncryptedAreaIsTooShort(service);
  _registerRejectsHeaderUnlockWhenPrimaryHeaderIsIncomplete(service);
  _registerCreatesAndReadsEverySupportedVeraCryptCipherChain(service);
}

void _registerUnlocksASyntheticAESXTSPBKDF2SHA512Header(
  ToolboxVeraCryptService service,
) {
  test('unlocks a synthetic AES-XTS PBKDF2-SHA512 header', () {
    final header = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
    );

    final result = service.attemptHeaderUnlockBytes(
      headerBytes: header,
      credential: veraCryptTestCredential('correct horse'),
    );

    expect(result.success, isTrue);
    expect(result.decodedHeader, isNotNull);
    expect(result.decodedHeader!.kdf, ToolboxVeraCryptKdf.pbkdf2Sha512);
    expect(ToolboxVeraCryptKdf.pbkdf2Sha512.iterationsForPim(0), 500000);
    expect(result.decodedHeader!.iterations, 500000);
    expect(result.decodedHeader!.headerVersion, 5);
    expect(result.decodedHeader!.sectorSize, 512);
    expect(
      result.notes,
      contains('toolbox.crypto.veracrypt.note.header_unlock_success'),
    );
  });
}

void _registerUnlocksASyntheticAESXTSPBKDF2SHA256HeaderWithPIM(
  ToolboxVeraCryptService service,
) {
  test('unlocks a synthetic AES-XTS PBKDF2-SHA256 header with PIM', () {
    final header = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha256,
      pim: 1,
    );

    final result = service.attemptHeaderUnlockBytes(
      headerBytes: header,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );

    expect(result.success, isTrue);
    expect(result.decodedHeader!.kdf, ToolboxVeraCryptKdf.pbkdf2Sha256);
    expect(ToolboxVeraCryptKdf.pbkdf2Sha256.iterationsForPim(1), 16000);
    expect(result.decodedHeader!.iterations, 16000);
  });
}

void _registerUnlocksASyntheticCipherChainIdXTSHeader(
  ToolboxVeraCryptService service,
) {
  for (final cipherChain in <ToolboxVeraCryptCipherChain>[
    ToolboxVeraCryptCipherChain.serpent,
    ToolboxVeraCryptCipherChain.twofish,
    ToolboxVeraCryptCipherChain.camellia,
    ToolboxVeraCryptCipherChain.kuznyechik,
    ToolboxVeraCryptCipherChain.aesTwofishSerpent,
    ToolboxVeraCryptCipherChain.kuznyechikSerpentCamellia,
  ]) {
    test('unlocks a synthetic ${cipherChain.id} XTS header', () {
      final header = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('cipher chain'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        cipherChain: cipherChain,
        pim: 1,
      );

      final result = service.attemptHeaderUnlockBytes(
        headerBytes: header,
        credential: veraCryptTestCredential('cipher chain'),
        pim: 1,
      );

      expect(result.success, isTrue);
      expect(result.decodedHeader!.cipherChain, cipherChain);
      expect(result.decodedHeader!.kdf, ToolboxVeraCryptKdf.pbkdf2Sha512);
    });
  }
}

void _registerUnlocksASyntheticKdfLabelKeyHeader(
  ToolboxVeraCryptService service,
) {
  for (final kdf in <ToolboxVeraCryptKdf>[
    ToolboxVeraCryptKdf.pbkdf2Whirlpool,
    ToolboxVeraCryptKdf.pbkdf2Blake2s,
    ToolboxVeraCryptKdf.pbkdf2Streebog,
  ]) {
    test('unlocks a synthetic ${kdf.labelKey} header', () {
      final header = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('kdf'),
        kdf: kdf,
        pim: 1,
      );

      final result = service.attemptHeaderUnlockBytes(
        headerBytes: header,
        credential: veraCryptTestCredential('kdf'),
        pim: 1,
      );

      expect(result.success, isTrue);
      expect(result.decodedHeader!.kdf, kdf);
      expect(
        result.decodedHeader!.cipherChain,
        ToolboxVeraCryptCipherChain.aes,
      );
      expect(result.decodedHeader!.iterations, 16000);
    });
  }
}

void _registerUnlocksASyntheticArgon2idHeader(ToolboxVeraCryptService service) {
  test(
    'unlocks a synthetic Argon2id header with the memory cost for PIM 1',
    () {
      final header = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('argon'),
        kdf: ToolboxVeraCryptKdf.argon2id,
        pim: 1,
      );

      final result = service.attemptHeaderUnlockBytes(
        headerBytes: header,
        credential: veraCryptTestCredential('argon'),
        pim: 1,
      );

      expect(result.success, isTrue);
      expect(result.decodedHeader!.kdf, ToolboxVeraCryptKdf.argon2id);
      expect(
        result.decodedHeader!.cipherChain,
        ToolboxVeraCryptCipherChain.aes,
      );
      expect(result.decodedHeader!.iterations, 3);
      expect(result.decodedHeader!.memoryKiB, 64 * 1024);
      expect(ToolboxVeraCryptKdf.argon2id.iterationsForPim(1), 3);
      expect(ToolboxVeraCryptKdf.argon2id.memoryKiBForPim(1), 64 * 1024);
    },
  );
}

void _registerUsesVeraCryptKeyfilePoolWhenUnlockingASyntheticHeader(
  ToolboxVeraCryptService service,
) {
  test('uses VeraCrypt keyfile pool when unlocking a synthetic header', () {
    final keyFile = service.inspectKeyFileBytes(
      bytes: Uint8List.fromList(<int>[9, 7, 5, 3, 1]),
      fileName: 'vault.key',
    );
    final header = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('with keyfile'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      keyFile: keyFile,
      pim: 1,
    );

    final withoutKeyfile = service.attemptHeaderUnlockBytes(
      headerBytes: header,
      credential: veraCryptTestCredential('with keyfile'),
      pim: 1,
    );
    final withKeyfile = service.attemptHeaderUnlockBytes(
      headerBytes: header,
      credential: veraCryptTestCredential('with keyfile'),
      keyFile: keyFile,
      pim: 1,
    );

    expect(withoutKeyfile.success, isFalse);
    expect(withKeyfile.success, isTrue);
    expect(withKeyfile.decodedHeader!.kdf, ToolboxVeraCryptKdf.pbkdf2Sha512);
  });
}

void _registerReportsFailedUnlockForAWrongPassphrase(
  ToolboxVeraCryptService service,
) {
  test('reports failed unlock for a wrong passphrase', () {
    final header = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      pim: 1,
    );

    final result = service.attemptHeaderUnlockBytes(
      headerBytes: header,
      credential: veraCryptTestCredential('wrong horse'),
      pim: 1,
    );

    expect(result.status, ToolboxVeraCryptHeaderUnlockStatus.failed);
    expect(result.success, isFalse);
    expect(result.decodedHeader, isNull);
  });
}

void _registerRejectsInvalidSectorSizeBeforeCreatingAHeader(
  ToolboxVeraCryptService service,
) {
  test('rejects an invalid sector size before creating a header', () {
    expect(
      () => service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        sectorSize: 7,
        pim: 1,
      ),
      throwsArgumentError,
    );
  });
}

void _registerProbesASyntheticAESXTSDataAreaAfterHeaderUnlock(
  ToolboxVeraCryptService service,
) {
  test('probes a synthetic AES-XTS data area after header unlock', () {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataArea();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );

    final result = service.probeDataAreaBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );

    expect(result.success, isTrue);
    expect(result.status, ToolboxVeraCryptDataProbeStatus.success);
    expect(result.headerUnlockResult.success, isTrue);
    expect(result.dataOffset, ToolboxVeraCryptService.dataAreaOffset);
    expect(result.bytesRead, plaintextDataArea.length);
    // VeraCrypt uses the absolute container sector number
    // (encryptedAreaStart / sectorSize) as the XTS data-unit base.
    // For the standard 131072-byte start that is 131072 ~/ 512 = 256.
    expect(result.dataUnitStart, ToolboxVeraCryptService.dataAreaOffset ~/ 512);
    expect(result.dataUnitCount, plaintextDataArea.length ~/ 512);
    expect(result.likelyFat32BootSector, isTrue);
    expect(
      result.decryptedSha256,
      veraCryptTestHex(crypto.sha256.convert(plaintextDataArea).bytes),
    );
    expect(result.plaintextHexPreview, startsWith('eb5890'));
    expect(
      result.notes,
      contains('toolbox.crypto.veracrypt.note.data_probe_success'),
    );
  });
}

void _registerReusesAnUnlockedSessionForADataProbeWithoutAnotherKDF(
  ToolboxVeraCryptService service,
) {
  test(
    'reuses an unlocked session for a data probe without another KDF',
    () async {
      final plaintextDataArea = veraCryptTestSyntheticFat32DataArea();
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

      final result = await service.probeOpenSession(session: session);

      expect(result.success, isTrue);
      expect(
        result.decryptedSha256,
        veraCryptTestHex(crypto.sha256.convert(plaintextDataArea).bytes),
      );
      expect(session.headerUnlockResult.success, isTrue);

      await session.close();
      expect(() => session.headerUnlockResult, throwsStateError);
      await expectLater(
        service.probeOpenSession(session: session),
        throwsStateError,
      );
    },
  );
}

void _registerProbesASyntheticAESTwofishXTSDataAreaAfterHeaderUnlock(
  ToolboxVeraCryptService service,
) {
  test('probes a synthetic AES-Twofish XTS data area after header unlock', () {
    final plaintextDataArea = veraCryptTestSyntheticFat32DataArea();
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('cascade'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      cipherChain: ToolboxVeraCryptCipherChain.aesTwofish,
      plaintextDataArea: plaintextDataArea,
      pim: 1,
    );

    final result = service.probeDataAreaBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('cascade'),
      pim: 1,
    );

    expect(result.success, isTrue);
    expect(
      result.headerUnlockResult.decodedHeader!.cipherChain,
      ToolboxVeraCryptCipherChain.aesTwofish,
    );
    expect(result.likelyFat32BootSector, isTrue);
    expect(
      result.decryptedSha256,
      veraCryptTestHex(crypto.sha256.convert(plaintextDataArea).bytes),
    );
  });
}

void _registerDataProbeUsesTheAbsoluteContainerSectorAsTheXTSDataUnitBase(
  ToolboxVeraCryptService service,
) {
  test(
    'data probe uses the absolute container sector as the XTS data-unit base',
    () {
      const customEncryptedAreaStart = 256 * 1024;
      const sectorSize = 512;
      final plaintextDataArea = veraCryptTestSyntheticFat32DataArea();
      final container = service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: plaintextDataArea,
        encryptedAreaStart: customEncryptedAreaStart,
        pim: 1,
      );

      final result = service.probeDataAreaBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );

      expect(result.success, isTrue);
      expect(result.dataOffset, customEncryptedAreaStart);
      expect(result.dataUnitStart, customEncryptedAreaStart ~/ sectorSize);
      expect(result.likelyFat32BootSector, isTrue);
      expect(
        result.decryptedSha256,
        veraCryptTestHex(crypto.sha256.convert(plaintextDataArea).bytes),
      );
    },
  );
}

void _registerRejectsUnlockedSessionsAndProbesWhenEncryptedAreaExceedsFile(
  ToolboxVeraCryptService service,
) {
  test(
    'rejects unlocked sessions and probes when encrypted area exceeds file',
    () {
      final header = service.buildSyntheticAesXtsHeaderForTesting(
        credential: veraCryptTestCredential('correct horse'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        encryptedAreaStart: ToolboxVeraCryptService.minContainerBytes,
        volumeSize: 4096,
        pim: 1,
      );
      final container = Uint8List(ToolboxVeraCryptService.minContainerBytes)
        ..setRange(0, header.length, header);

      final open = service.openSessionFromBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      expect(open.success, isFalse);
      expect(open.status, ToolboxVeraCryptSessionStatus.unsupportedMaterial);
      expect(open.session, isNull);
      expect(
        open.headerUnlockResult.notes,
        contains('toolbox.crypto.veracrypt.note.data_probe_unsupported_layout'),
      );

      final probe = service.probeDataAreaBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      expect(probe.success, isFalse);
      expect(probe.status, ToolboxVeraCryptDataProbeStatus.unsupportedLayout);
    },
  );
}

void _registerRejectsDecodedLayoutsWhoseDataAreaOverlapsHeaderWindows(
  ToolboxVeraCryptService service,
) {
  test('rejects decoded layouts whose data area overlaps header windows', () {
    void expectUnsupportedLayout(Uint8List container) {
      final open = service.openSessionFromBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      expect(open.success, isFalse);
      expect(open.status, ToolboxVeraCryptSessionStatus.unsupportedMaterial);
      expect(open.session, isNull);

      final probe = service.probeDataAreaBytes(
        containerBytes: container,
        credential: veraCryptTestCredential('correct horse'),
        pim: 1,
      );
      expect(probe.success, isFalse);
      expect(probe.status, ToolboxVeraCryptDataProbeStatus.unsupportedLayout);
    }

    final primaryOverlapHeader = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      encryptedAreaStart: 0,
      volumeSize: 4096,
      pim: 1,
    );
    expectUnsupportedLayout(
      Uint8List(ToolboxVeraCryptService.minContainerBytes)
        ..setRange(0, primaryOverlapHeader.length, primaryOverlapHeader),
    );

    final backupOverlapHeader = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      encryptedAreaStart: ToolboxVeraCryptService.dataAreaOffset,
      volumeSize: 4096,
      pim: 1,
    );
    expectUnsupportedLayout(
      Uint8List(ToolboxVeraCryptService.minContainerBytes)
        ..setRange(0, backupOverlapHeader.length, backupOverlapHeader),
    );
  });
}

void _registerReportsDataProbeUnlockFailureForAWrongPassphrase(
  ToolboxVeraCryptService service,
) {
  test('reports data probe unlock failure for a wrong passphrase', () {
    final container = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: veraCryptTestSyntheticFat32DataArea(),
      pim: 1,
    );

    final result = service.probeDataAreaBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('wrong horse'),
      pim: 1,
    );

    expect(result.success, isFalse);
    expect(result.status, ToolboxVeraCryptDataProbeStatus.unlockFailed);
    expect(
      result.headerUnlockResult.status,
      ToolboxVeraCryptHeaderUnlockStatus.failed,
    );
  });
}

void _registerRejectsUnlockedDataProbeWhenTheEncryptedAreaIsTooShort(
  ToolboxVeraCryptService service,
) {
  test('rejects unlocked data probe when the encrypted area is too short', () {
    final header = service.buildSyntheticAesXtsHeaderForTesting(
      credential: veraCryptTestCredential('correct horse'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      volumeSize: 128,
      pim: 1,
    );
    final container = Uint8List(ToolboxVeraCryptService.minContainerBytes)
      ..setRange(0, header.length, header);

    final result = service.probeDataAreaBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('correct horse'),
      pim: 1,
    );

    expect(result.success, isFalse);
    expect(result.headerUnlockResult.success, isTrue);
    expect(result.status, ToolboxVeraCryptDataProbeStatus.unsupportedLayout);
    expect(
      result.notes,
      contains('toolbox.crypto.veracrypt.note.data_probe_unsupported_layout'),
    );
  });
}

void _registerRejectsHeaderUnlockWhenPrimaryHeaderIsIncomplete(
  ToolboxVeraCryptService service,
) {
  test('rejects header unlock when primary header is incomplete', () {
    final result = service.attemptHeaderUnlockBytes(
      headerBytes: Uint8List(200),
      credential: veraCryptTestCredential('passphrase'),
    );

    expect(result.status, ToolboxVeraCryptHeaderUnlockStatus.missingHeader);
    expect(result.attemptedKdfs, isEmpty);
  });
}

void _registerCreatesAndReadsEverySupportedVeraCryptCipherChain(
  ToolboxVeraCryptService service,
) {
  test('creates and reads every supported VeraCrypt cipher chain', () async {
    expect(
      ToolboxVeraCryptService.candidateCipherChains.toSet(),
      ToolboxVeraCryptCipherChain.values.toSet(),
    );
    expect(
      ToolboxVeraCryptService.candidateCipherChains
          .map((chain) => chain.id)
          .where((id) => id.contains('sm2') || id.contains('sm4')),
      isEmpty,
    );

    final payload = Uint8List.fromList(<int>[0x31, 0x32, 0x33]);
    try {
      for (final chain in ToolboxVeraCryptService.candidateCipherChains) {
        final created = service.createContainerBytes(
          credential: veraCryptTestCredential('all-chain-passphrase'),
          files: <ToolboxVeraCryptCreateFileInput>[
            ToolboxVeraCryptCreateFileInput(name: 'chain.bin', bytes: payload),
          ],
          cipherChain: chain,
          pim: 1,
        );
        ToolboxVeraCryptUnlockedSession? session;
        try {
          final open = service.openSessionFromBytes(
            containerBytes: created.containerBytes,
            credential: veraCryptTestCredential('all-chain-passphrase'),
            pim: 1,
          );
          expect(open.success, isTrue, reason: chain.id);
          expect(
            open.headerUnlockResult.decodedHeader?.cipherChain,
            chain,
            reason: chain.id,
          );
          session = open.session!;
          final volume = await session.openFat32Volume();
          final root = await volume.listDirectory(
            dirCluster: volume.rootCluster,
          );
          final entry = root.entries.singleWhere(
            (candidate) => candidate.displayName == 'CHAIN.BIN',
          );
          final restored = await volume.readFile(entry: entry);
          try {
            expect(restored.bytes, payload, reason: chain.id);
          } finally {
            restored.bytes.fillRange(0, restored.bytes.length, 0);
          }
        } finally {
          await session?.close();
          created.containerBytes.fillRange(0, created.containerBytes.length, 0);
        }
      }
    } finally {
      payload.fillRange(0, payload.length, 0);
    }
  }, timeout: const Timeout(Duration(minutes: 2)));
}
