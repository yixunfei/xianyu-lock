import 'toolbox_veracrypt_service/dependencies.dart';
import 'toolbox_veracrypt_service/support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  test(
    'Windows retains the stage while an editor still has a writable handle',
    () async {
      final fixture = await _Fixture.create();
      await fixture.stage.writeAsString('save one', flush: true);
      final first = await fixture.commit();
      final editor = await fixture.stage.open(mode: FileMode.append);
      try {
        final kept = await fixture.manager.cleanupAfterCommit(first);
        expect(kept?.status, ToolboxVeraCryptWorkspaceStatus.dirty);
        expect(await fixture.store.hasDirtyMarker(fixture.id), isTrue);
        await editor.setPosition(0);
        await editor.writeString('save two');
        await editor.flush();
      } finally {
        await editor.close();
      }
      expect(await fixture.stage.readAsString(), 'save two');
      expect(await fixture.readContainerText(), 'save one');
      final second = await fixture.commit();
      expect(await fixture.manager.cleanupAfterCommit(second), isNull);
      expect(await fixture.readContainerText(), 'save two');
    },
    skip: !Platform.isWindows,
  );
  for (final secondSave in _SecondSave.values) {
    test('workspace keeps the latest edit: ${secondSave.name}', () async {
      final fixture = await _Fixture.create();
      await fixture.stage.writeAsString('save one', flush: true);
      if (secondSave == _SecondSave.afterSnapshot) {
        fixture.onUnlock = () async {
          await fixture.stage.writeAsString('save two', flush: true);
        };
      }
      final first = await fixture.commit();
      expect(first.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
      expect(
        first.manifest.status,
        secondSave == _SecondSave.afterSnapshot
            ? ToolboxVeraCryptWorkspaceStatus.dirty
            : ToolboxVeraCryptWorkspaceStatus.ready,
      );
      if (secondSave == _SecondSave.beforeCleanup) {
        await fixture.stage.writeAsString('save two', flush: true);
      }
      final retained = await fixture.manager.cleanupAfterCommit(first);
      expect(await fixture.readContainerText(), 'save one');
      if (secondSave == _SecondSave.none) {
        expect(retained, isNull);
      } else {
        expect(retained?.status, ToolboxVeraCryptWorkspaceStatus.dirty);
        expect(await fixture.stage.readAsString(), 'save two');
        expect(await fixture.store.hasDirtyMarker(fixture.id), isTrue);
        final second = await fixture.commit();
        expect(second.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
        expect(await fixture.manager.cleanupAfterCommit(second), isNull);
        expect(await fixture.readContainerText(), 'save two');
      }
      expect(await fixture.stage.exists(), isFalse);
      expect(await fixture.store.read(fixture.id), isNull);
    });
  }

  test(
    'unchanged snapshot cannot discard a later save or generation',
    () async {
      final fixture = await _Fixture.create();
      final unchanged = await fixture.commit();
      expect(unchanged.status, ToolboxVeraCryptWorkspaceCommitStatus.unchanged);
      final newer = await fixture.store.save(unchanged.manifest);
      final retained = await fixture.manager.cleanupAfterCommit(unchanged);
      expect(retained?.generation, newer.generation);
      expect(await fixture.stage.exists(), isTrue);
      final again = await fixture.commit();
      await fixture.stage.writeAsString('next save', flush: true);
      final changed = await fixture.manager.cleanupAfterCommit(again);
      expect(changed?.status, ToolboxVeraCryptWorkspaceStatus.dirty);
      expect(await fixture.stage.readAsString(), 'next save');
    },
  );

  _registerJournalRecovery();
}

void _registerJournalRecovery() {
  for (final minutes in [59, 61]) {
    test(
      'completed journal verifies at minute $minutes without a write',
      () async {
        final fixture = await _Fixture.create();
        final first = await fixture.publishAndRestoreJournal();
        final before = await fixture.container.readAsBytes();
        await fixture.reopenAt(minutes);
        final verified = await fixture.commit();
        expect(
          verified.status,
          ToolboxVeraCryptWorkspaceCommitStatus.committed,
        );
        expect(verified.manifest.hasPendingCommit, isFalse);
        expect(verified.manifest.baselineSha256, first.manifest.baselineSha256);
        expect(
          verified.manifest.expiresMicrosUtc,
          first.manifest.expiresMicrosUtc,
        );
        expect(await fixture.container.readAsBytes(), before);
        expect(await fixture.manager.cleanupAfterCommit(verified), isNull);
      },
    );
  }

  for (final published in [false, true]) {
    test(
      'expired journal never writes later edits (published $published)',
      () async {
        final fixture = await _Fixture.create();
        final original = await fixture.container.readAsBytes();
        await fixture.publishAndRestoreJournal();
        if (!published) {
          await fixture.container.writeAsBytes(original, flush: true);
        }
        await fixture.stage.writeAsString('newer edit', flush: true);
        final before = await fixture.container.readAsBytes();
        await fixture.reopenAt(61);
        final extended = await fixture.manager.extendLifetime(fixture.id);
        expect(extended.expiresMicrosUtc, fixture.original.expiresMicrosUtc);
        final result = await fixture.commit();
        expect(result.status, ToolboxVeraCryptWorkspaceCommitStatus.expired);
        expect(result.manifest.hasPendingCommit, isTrue);
        expect(
          (await fixture.store.read(fixture.id))!.hasPendingCommit,
          isTrue,
        );
        expect(await fixture.container.readAsBytes(), before);
        expect(await fixture.stage.readAsString(), 'newer edit');
      },
    );
  }
}

enum _SecondSave { none, afterSnapshot, beforeCleanup }

final class _Fixture {
  final service = ToolboxVeraCryptService();
  final credential = veraCryptTestCredential('workspace test');
  late final File container;
  late final File stage;
  late final ToolboxVeraCryptWorkspaceManifest original;
  late final ToolboxVeraCryptWorkspaceStore store;
  late ToolboxVeraCryptWorkspaceManager manager;
  DateTime now = DateTime.now().toUtc();
  Future<void> Function()? onUnlock;

  String get id => original.workspaceId;

  static Future<_Fixture> create() async {
    final fixture = _Fixture();
    await fixture._stage();
    return fixture;
  }

  Future<void> _stage() async {
    final root = await Directory.systemTemp.createTemp('cvt_workspace_commit_');
    addTearDown(() => root.delete(recursive: true));
    container = File('${root.path}/vault.hc');
    await container.writeAsBytes(
      service.buildSyntheticAesXtsContainerForTesting(
        credential: credential,
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
        pim: 1,
      ),
      flush: true,
    );
    store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => Directory('${root.path}/workspaces'),
    );
    manager = _manager();
    final workspace = await _withFile(
      (session, volume, entry) => manager.stageFile(
        containerFile: container,
        session: session,
        entry: entry,
        pathSegments: const [],
        publishToPlatformProvider: false,
      ),
    );
    stage = File(workspace.stagePath);
    original = workspace.manifest;
  }

  ToolboxVeraCryptWorkspaceManager _manager() =>
      ToolboxVeraCryptWorkspaceManager(
        store: store,
        clock: () => now,
        sessionOpener: (request) async {
          final callback = onUnlock;
          onUnlock = null;
          await callback?.call();
          return service.openWritableSessionForTesting(
            file: request.file,
            credential: request.credential,
            pim: request.pim,
          );
        },
      );

  Future<T> _withFile<T>(
    Future<T> Function(
      ToolboxVeraCryptUnlockedSession,
      ToolboxVeraCryptFat32Volume,
      ToolboxVeraCryptFat32Entry,
    )
    body,
  ) async {
    final opened = await service.openSession(
      file: container,
      credential: credential,
      pim: 1,
    );
    final session = opened.session!;
    try {
      final volume = await session.openFat32Volume();
      final listing = await volume.listDirectory(
        dirCluster: volume.rootCluster,
      );
      final entry = listing.entries.singleWhere(
        (entry) => entry.displayName == 'README.TXT',
      );
      return await body(session, volume, entry);
    } finally {
      await session.close();
    }
  }

  Future<String> readContainerText() => _withFile(
    (_, volume, entry) async =>
        utf8.decode((await volume.readFile(entry: entry)).bytes),
  );

  Future<ToolboxVeraCryptWorkspaceCommitResult> commit() =>
      manager.commitForTesting(
        workspaceId: id,
        containerFile: container,
        credential: credential,
        pim: 1,
      );

  Future<ToolboxVeraCryptWorkspaceCommitResult>
  publishAndRestoreJournal() async {
    await stage.writeAsString('published', flush: true);
    final first = await commit();
    expect(first.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
    await store.save(
      original.copyWith(
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: first.manifest.baselineSize,
        pendingSha256: first.manifest.baselineSha256,
      ),
    );
    return first;
  }

  Future<void> reopenAt(int minutes) async {
    now = now.add(Duration(minutes: minutes));
    manager = _manager();
    await manager.cleanupExpiredWorkspaces();
    final journal = await manager.findPendingCommitForContainer(container);
    expect(journal?.workspaceId, id);
    expect(journal?.hasPendingCommit, isTrue);
  }
}
