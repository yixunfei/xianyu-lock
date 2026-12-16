import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptWritableVolumeTargetTests(
  ToolboxVeraCryptService service,
) {
  _registerUnlocksHiddenPrimaryAndBackupHeaders(service);
  _registerOpensIdentifiedOuterVolumeForWriting(service);
  _registerOpensIdentifiedHiddenVolumeForWriting(service);
  _registerRejectsCredentialAndTargetMismatch(service);
}

void _registerUnlocksHiddenPrimaryAndBackupHeaders(
  ToolboxVeraCryptService service,
) {
  test('unlocks hidden primary and hidden backup headers', () {
    final container = _buildContainerWithHiddenHeaders(service);
    final primary = service.openSessionFromBytes(
      containerBytes: container,
      credential: veraCryptTestCredential('hidden password'),
      volumeTarget: ToolboxVeraCryptVolumeTarget.hidden,
      pim: 1,
    );
    expect(primary.success, isTrue);
    expect(
      primary.headerUnlockResult.headerWindowKind,
      ToolboxVeraCryptHeaderWindowKind.hiddenCandidate,
    );
    primary.session!.close();

    final backupOnly = Uint8List.fromList(container);
    final hiddenOffset = ToolboxVeraCryptService.headerAreaSize;
    for (var index = 0; index < ToolboxVeraCryptService.headerSize; index++) {
      backupOnly[hiddenOffset + index] ^= 0x5a;
    }
    final backup = service.openSessionFromBytes(
      containerBytes: backupOnly,
      credential: veraCryptTestCredential('hidden password'),
      volumeTarget: ToolboxVeraCryptVolumeTarget.hidden,
      pim: 1,
    );
    expect(backup.success, isTrue);
    expect(
      backup.headerUnlockResult.headerWindowKind,
      ToolboxVeraCryptHeaderWindowKind.hiddenBackupCandidate,
    );
    backup.session!.close();
  });
}

void _registerOpensIdentifiedOuterVolumeForWriting(
  ToolboxVeraCryptService service,
) {
  test('opens the identified outer volume without a second write policy', () {
    final result = service.openWritableSessionFromBytesForTesting(
      containerBytes: _buildContainerWithHiddenHeaders(service),
      credential: veraCryptTestCredential('outer password'),
      volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
      pim: 1,
    );

    expect(result.success, isTrue);
    expect(result.session!.isWritable, isTrue);
    expect(
      result.headerUnlockResult.headerWindowKind.volumeTarget,
      ToolboxVeraCryptVolumeTarget.normal,
    );
    result.session!.close();
  });
}

void _registerOpensIdentifiedHiddenVolumeForWriting(
  ToolboxVeraCryptService service,
) {
  test('opens the identified hidden volume without a second write policy', () {
    final result = service.openWritableSessionFromBytesForTesting(
      containerBytes: _buildContainerWithHiddenHeaders(service),
      credential: veraCryptTestCredential('hidden password'),
      volumeTarget: ToolboxVeraCryptVolumeTarget.hidden,
      pim: 1,
    );

    expect(result.success, isTrue);
    expect(result.session!.isWritable, isTrue);
    expect(
      result.headerUnlockResult.headerWindowKind.volumeTarget,
      ToolboxVeraCryptVolumeTarget.hidden,
    );
    result.session!.close();
  });
}

void _registerRejectsCredentialAndTargetMismatch(
  ToolboxVeraCryptService service,
) {
  test(
    'rejects a writable reopen when credentials miss the identified target',
    () {
      final container = _buildContainerWithHiddenHeaders(service);
      final hiddenAsOuter = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('hidden password'),
        volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
        pim: 1,
      );
      final outerAsHidden = service.openWritableSessionFromBytesForTesting(
        containerBytes: container,
        credential: veraCryptTestCredential('outer password'),
        volumeTarget: ToolboxVeraCryptVolumeTarget.hidden,
        pim: 1,
      );

      expect(hiddenAsOuter.success, isFalse);
      expect(outerAsHidden.success, isFalse);
    },
  );
}

Uint8List _buildContainerWithHiddenHeaders(ToolboxVeraCryptService service) {
  final container = service.buildSyntheticAesXtsContainerForTesting(
    credential: veraCryptTestCredential('outer password'),
    kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
    plaintextDataArea: Uint8List(256 * 1024),
    pim: 1,
  );
  final hiddenHeader = service.buildSyntheticAesXtsHeaderForTesting(
    credential: veraCryptTestCredential('hidden password'),
    kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
    volumeSize: 64 * 1024,
    encryptedAreaStart: ToolboxVeraCryptService.dataAreaOffset + 64 * 1024,
    encryptedAreaLength: 64 * 1024,
    pim: 1,
  );
  _installHiddenHeaders(container, hiddenHeader);
  return container;
}

void _installHiddenHeaders(Uint8List container, Uint8List hiddenHeader) {
  final hiddenBackupOffset =
      container.length - ToolboxVeraCryptService.headerAreaSize;
  container.setRange(
    ToolboxVeraCryptService.headerAreaSize,
    ToolboxVeraCryptService.headerAreaSize + hiddenHeader.length,
    hiddenHeader,
  );
  container.setRange(
    hiddenBackupOffset,
    hiddenBackupOffset + hiddenHeader.length,
    hiddenHeader,
  );
}
