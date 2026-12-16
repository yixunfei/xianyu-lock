import 'package:crypto/crypto.dart' as crypto;

import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptInspectionMaterialTests(ToolboxVeraCryptService service) {
  _registerReportsEmptyBytesAsNoFile(service);
  _registerReportsContainersBelowTheVeraCryptLayoutFloorAsTooSmall(service);
  _registerMapsPrimaryHiddenAndBackupHeaderOffsets(service);
  _registerInspectsASeekableFileWithoutRequiringFullFileBytes(service);
  _registerClassifiesSupportedAndReviewOnlyContainerNames(service);
  _registerSummarizesUnlockMaterialWithoutRetainingSecrets(service);
  _registerRejectsInvalidPIMInUnlockMaterialSummary(service);
  _registerHashesOnlyABoundedKeyfilePreview(service);
  _registerBestEffortDisposalOverwritesBothKeyfileDerivedPools(service);
}

void _registerReportsEmptyBytesAsNoFile(ToolboxVeraCryptService service) {
  test('reports empty bytes as no file', () {
    final result = service.inspectBytes(
      bytes: Uint8List(0),
      fileName: 'empty.hc',
    );

    expect(result.fileSize, 0);
    expect(result.readiness, ToolboxVeraCryptReadiness.noFile);
    expect(result.containerKind, ToolboxVeraCryptContainerKind.veracrypt);
    expect(result.headerBytesAvailable, 0);
    expect(result.hasBackupHeader, isFalse);
    expect(result.sha256Preview, isEmpty);
    expect(result.notes, contains('toolbox.crypto.veracrypt.note.no_file'));
  });
}

void _registerReportsContainersBelowTheVeraCryptLayoutFloorAsTooSmall(
  ToolboxVeraCryptService service,
) {
  test('reports containers below the VeraCrypt layout floor as too small', () {
    final bytes = Uint8List(ToolboxVeraCryptService.minContainerBytes - 1);
    final result = service.inspectBytes(bytes: bytes, fileName: 'tiny.hc');

    expect(result.readiness, ToolboxVeraCryptReadiness.tooSmall);
    expect(result.headerBytesAvailable, ToolboxVeraCryptService.headerSize);
    expect(result.hasBackupHeader, isFalse);
    expect(result.headerWindows.first.saltFingerprint, isNotEmpty);
    expect(result.notes, contains('toolbox.crypto.veracrypt.note.too_small'));
  });
}

void _registerMapsPrimaryHiddenAndBackupHeaderOffsets(
  ToolboxVeraCryptService service,
) {
  test('maps primary, hidden, and backup header offsets', () {
    final fileSize = ToolboxVeraCryptService.minContainerBytes + 4096;
    final bytes = Uint8List.fromList(
      List<int>.generate(fileSize, (index) => index & 0xff),
    );
    final result = service.inspectBytes(bytes: bytes, fileName: 'vault.hc');

    expect(result.readiness, ToolboxVeraCryptReadiness.readyForHeaderUnlock);
    expect(result.containerKind, ToolboxVeraCryptContainerKind.veracrypt);
    expect(result.containerExtension, '.hc');
    expect(result.primaryHeaderOffset, 0);
    expect(result.hiddenHeaderOffset, ToolboxVeraCryptService.headerAreaSize);
    expect(
      result.backupHeaderOffset,
      fileSize - ToolboxVeraCryptService.backupHeaderAreaSize,
    );
    expect(
      result.hiddenBackupHeaderOffset,
      fileSize - ToolboxVeraCryptService.headerAreaSize,
    );
    expect(result.hasPrimaryHeader, isTrue);
    expect(result.hasHiddenHeader, isTrue);
    expect(result.hasBackupHeader, isTrue);
    expect(result.hasHiddenBackupHeader, isTrue);
    expect(result.headerWindows, hasLength(4));
    expect(
      result.headerWindows.where((window) => window.hasSaltFingerprint).length,
      4,
    );
    expect(
      result.notes,
      contains('toolbox.crypto.veracrypt.note.backup_header_present'),
    );
  });
}

void _registerInspectsASeekableFileWithoutRequiringFullFileBytes(
  ToolboxVeraCryptService service,
) {
  test('inspects a seekable file without requiring full-file bytes', () async {
    final directory = await Directory.systemTemp.createTemp(
      'toolbox_veracrypt_',
    );
    addTearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });
    final file = File('${directory.path}/large.hc');
    final bytes = Uint8List.fromList(
      List<int>.generate(
        ToolboxVeraCryptService.maxPreviewHashBytes + 8192,
        (index) => (index * 31) & 0xff,
      ),
    );
    await file.writeAsBytes(bytes, flush: true);

    final result = await service.inspectFile(file: file, fileName: 'large.hc');

    final preview = Uint8List.sublistView(
      bytes,
      0,
      ToolboxVeraCryptService.maxPreviewHashBytes,
    );
    expect(result.fileSize, bytes.length);
    expect(
      result.sha256Preview,
      veraCryptTestHex(crypto.sha256.convert(preview).bytes),
    );
    expect(result.backupHeaderOffset, bytes.length - 131072);
  });
}

void _registerClassifiesSupportedAndReviewOnlyContainerNames(
  ToolboxVeraCryptService service,
) {
  test('classifies supported and review-only container names', () {
    final bytes = Uint8List(ToolboxVeraCryptService.minContainerBytes);

    final extensionless = service.inspectBytes(bytes: bytes, fileName: 'vault');
    final legacy = service.inspectBytes(bytes: bytes, fileName: 'old.tc');
    final review = service.inspectBytes(bytes: bytes, fileName: 'notes.bin');

    expect(
      extensionless.containerKind,
      ToolboxVeraCryptContainerKind.extensionless,
    );
    expect(
      extensionless.readiness,
      ToolboxVeraCryptReadiness.readyForHeaderUnlock,
    );
    expect(
      extensionless.notes,
      contains('toolbox.crypto.veracrypt.note.extensionless'),
    );
    expect(legacy.containerKind, ToolboxVeraCryptContainerKind.trueCryptLegacy);
    expect(review.containerKind, ToolboxVeraCryptContainerKind.reviewExtension);
    expect(review.readiness, ToolboxVeraCryptReadiness.inspectOnly);
    expect(
      review.notes,
      contains('toolbox.crypto.veracrypt.note.extension_review'),
    );
  });
}

void _registerSummarizesUnlockMaterialWithoutRetainingSecrets(
  ToolboxVeraCryptService service,
) {
  test('summarizes unlock material without retaining secrets', () {
    final keyFile = service.inspectKeyFileBytes(
      bytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
      fileName: 'vault.key',
    );

    final summary = service.summarizeUnlockMaterialPresence(
      hasPassphrase: true,
      pimStatus: ToolboxVeraCryptPimStatus.valid,
      keyFile: keyFile,
    );

    expect(summary.hasPassphrase, isTrue);
    // [H-02] passphraseLength removed from summary to avoid persisting
    // passphrase length in service state. Compute locally where needed.
    expect(summary.pimStatus, ToolboxVeraCryptPimStatus.valid);
    expect(summary.hasKeyFile, isTrue);
    expect(summary.canAttemptFutureHeaderUnlock, isTrue);
    expect(
      summary.notes,
      contains('toolbox.crypto.veracrypt.note.material_header_unlock_ready'),
    );
    expect(
      summary.candidateKdfLabelKeys,
      contains('toolbox.crypto.veracrypt.kdf.pbkdf2_all'),
    );
  });
}

void _registerRejectsInvalidPIMInUnlockMaterialSummary(
  ToolboxVeraCryptService service,
) {
  test('rejects invalid PIM in unlock material summary', () {
    final summary = service.summarizeUnlockMaterialPresence(
      hasPassphrase: true,
      pimStatus: ToolboxVeraCryptPimStatus.invalid,
    );

    expect(summary.pimStatus, ToolboxVeraCryptPimStatus.invalid);
    expect(summary.canAttemptFutureHeaderUnlock, isFalse);
    expect(
      summary.notes,
      contains('toolbox.crypto.veracrypt.note.pim_invalid'),
    );
  });
}

void _registerHashesOnlyABoundedKeyfilePreview(
  ToolboxVeraCryptService service,
) {
  test('hashes only a bounded keyfile preview', () {
    final bytes = Uint8List.fromList(
      List<int>.generate(
        ToolboxVeraCryptService.maxKeyFileHashBytes + 17,
        (index) => (index * 7) & 0xff,
      ),
    );

    final keyFile = service.inspectKeyFileBytes(
      bytes: bytes,
      fileName: 'large.key',
    );
    final expectedSample = Uint8List.sublistView(
      bytes,
      0,
      ToolboxVeraCryptService.maxKeyFileHashBytes,
    );

    expect(keyFile.fileSize, bytes.length);
    expect(keyFile.bytesHashed, ToolboxVeraCryptService.maxKeyFileHashBytes);
    expect(keyFile.isTruncated, isTrue);
    expect(keyFile.hasVeraCryptKeyfilePool, isTrue);
    expect(
      keyFile.veracryptLegacyKeyfilePool,
      hasLength(ToolboxVeraCryptHeaderCrypto.legacyKeyfilePoolSize),
    );
    expect(
      keyFile.sha256Preview,
      veraCryptTestHex(crypto.sha256.convert(expectedSample).bytes),
    );
  });
}

void _registerBestEffortDisposalOverwritesBothKeyfileDerivedPools(
  ToolboxVeraCryptService service,
) {
  test('best-effort disposal overwrites both keyfile-derived pools', () {
    final keyFile = service.inspectKeyFileBytes(
      bytes: Uint8List.fromList(<int>[9, 7, 5, 3, 1]),
      fileName: 'sensitive.key',
    );
    final modern = keyFile.veracryptKeyfilePool!;
    final legacy = keyFile.veracryptLegacyKeyfilePool!;
    expect(modern.any((value) => value != 0), isTrue);
    expect(legacy.any((value) => value != 0), isTrue);

    keyFile.disposeSensitive();

    expect(modern.every((value) => value == 0), isTrue);
    expect(legacy.every((value) => value == 0), isTrue);
  });
}
