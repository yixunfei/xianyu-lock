import 'toolbox_veracrypt_service/dependencies.dart';
import 'toolbox_veracrypt_service/support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test(
    'cleanup failure retains workspace evidence and blocks hash-only recovery',
    _verifyPendingCleanupRecovery,
  );
}

Future<void> _verifyPendingCleanupRecovery() async {
  final root = await Directory.systemTemp.createTemp('veracrypt_cleanup_');
  addTearDown(() => root.delete(recursive: true));
  final service = ToolboxVeraCryptService();
  final credential = veraCryptTestCredential('cleanup password');
  final container = File('${root.path}/vault.hc');
  await container.writeAsBytes(
    service.buildSyntheticAesXtsContainerForTesting(
      credential: credential,
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
      pim: 1,
    ),
  );
  final opened = await service.openSession(
    file: container,
    credential: credential,
    pim: 1,
  );
  final reader = opened.session!;
  addTearDown(reader.close);
  final volume = await reader.openFat32Volume();
  final entry = (await volume.listDirectory(dirCluster: volume.rootCluster))
      .entries
      .singleWhere((entry) => entry.displayName == 'README.TXT');
  final store = ToolboxVeraCryptWorkspaceStore(
    rootDirectoryProvider: () async => Directory('${root.path}/workspaces'),
  );
  var injectCleanupFailure = true;
  final manager = ToolboxVeraCryptWorkspaceManager(
    store: store,
    sessionOpener: (request) async {
      final result = await service.openWritableSessionForTesting(
        file: request.file,
        credential: request.credential,
        pim: request.pim,
      );
      if (!injectCleanupFailure) return result;
      final real = result.session!;
      return ToolboxVeraCryptSessionOpenResult(
        status: result.status,
        headerUnlockResult: result.headerUnlockResult,
        session: _CleanupFailureSession(
          real,
          _CleanupFailureVolume(await real.openFat32Volume()),
        ),
      );
    },
  );
  final workspace = await manager.stageFile(
    containerFile: container,
    session: reader,
    entry: entry,
    pathSegments: const [],
    publishToPlatformProvider: false,
  );
  await reader.close();
  await File(workspace.stagePath).writeAsBytes(List.filled(1200, 0x5a));
  final first = await manager.commitForTesting(
    workspaceId: workspace.manifest.workspaceId,
    containerFile: container,
    credential: credential,
    pim: 1,
  );
  expect(first.status, ToolboxVeraCryptWorkspaceCommitStatus.cleanupPending);
  expect(first.manifest.hasPendingCommit, isTrue);
  expect(first.manifest.entryFirstCluster, entry.firstCluster);
  expect(first.manifest.baselineSha256, workspace.manifest.baselineSha256);
  expect(first.manifest.pendingSize, 1200);
  final detected = await manager.detectChanges(first.manifest.workspaceId);
  expect(
    detected.manifest.status,
    ToolboxVeraCryptWorkspaceStatus.cleanupPending,
  );
  expect(detected.manifest.hasPendingCommit, isTrue);
  expect(await manager.abandonIfSafe(first.manifest.workspaceId), isFalse);
  final bytesBeforeRecovery = await container.readAsBytes();
  injectCleanupFailure = false;
  final recovered = await manager.commitForTesting(
    workspaceId: workspace.manifest.workspaceId,
    containerFile: container,
    credential: credential,
    pim: 1,
  );
  expect(recovered.status, ToolboxVeraCryptWorkspaceCommitStatus.indeterminate);
  expect(recovered.manifest.hasPendingCommit, isTrue);
  expect(
    (await store.read(first.manifest.workspaceId))!.hasPendingCommit,
    isTrue,
  );
  expect(await container.readAsBytes(), bytesBeforeRecovery);
  expect(await File(workspace.stagePath).exists(), isTrue);
}

// Exercise the real publication path but leave the original allocated chain
// behind, as when cleanup cannot issue its first write.
class _CleanupFailureVolume extends ToolboxVeraCryptFat32Volume {
  _CleanupFailureVolume(ToolboxVeraCryptFat32Volume volume)
    : super.internal(
        session: volume.session,
        fatType: volume.fatType,
        bytesPerSector: volume.bytesPerSector,
        sectorsPerCluster: volume.sectorsPerCluster,
        reservedSectorCount: volume.reservedSectorCount,
        numFats: volume.numFats,
        sectorsPerFat: volume.sectorsPerFat,
        rootEntryCount: volume.rootEntryCount,
        rootDirectorySectors: volume.rootDirectorySectors,
        rootCluster: volume.rootCluster,
        clusterCount: volume.clusterCount,
        bytesPerCluster: volume.bytesPerCluster,
        veracryptFatSectorCacheBudgetBytes:
            volume.veracryptFatSectorCacheBudgetBytes,
        veracryptMaxFatSectorReadsPerOperation:
            volume.veracryptMaxFatSectorReadsPerOperation,
        veracryptMaxExtentReadsPerOperation:
            volume.veracryptMaxExtentReadsPerOperation,
        veracryptMaxExtentReadBytes: volume.veracryptMaxExtentReadBytes,
      );

  @override
  Future<bool> veracryptReleaseChainBestEffort(List<int> chain) async => false;
}

class _CleanupFailureSession extends Fake
    implements ToolboxVeraCryptUnlockedSession {
  _CleanupFailureSession(this.real, this.volume);
  final ToolboxVeraCryptUnlockedSession real;
  final ToolboxVeraCryptFat32Volume volume;

  @override
  Future<ToolboxVeraCryptFat32Volume> openFat32Volume({
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async => volume;

  @override
  Future<void> close() => real.close();
}
