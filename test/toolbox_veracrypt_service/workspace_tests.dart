import 'dart:async';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter/services.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';

import 'dependencies.dart';
import 'support.dart';

void registerVeraCryptWorkspaceTests(ToolboxVeraCryptService service) {
  _registerExpiryAndUnreadableWorkspaceTest();
  _registerWorkspaceStoreDurability();
  _registerPendingCommitJournalPreservation();
  _registerProductionWorkspaceCommitFailsClosed();
  _registerProductionWorkspaceIdentityUsesLease();
  _registerRepublishesExtendedWorkspaceLifetime();
  _registerRevealsWorkspaceLocationThroughPlatformBoundary();
  _registerSecurityLockDiscardsPendingWorkspace();
  _registerStagesAndCommitsAnExternallyEditedFile(service);
  _registerDetectsContainerConflicts(service);
  _registerDetectsDirectoryIdentityConflicts(service);
  _registerSerializesCommitsForTheSameContainer(service);
  _registerRecoversCompletedPendingCommit(service);
  _registerRetriesChangeDetectionUntilTheFileIsStable();
}

void _registerExpiryAndUnreadableWorkspaceTest() {
  test('expiry cleans healthy plaintext and preserves pending and unreadable siblings', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_expiry_audit_',
    );
    addTearDown(() => root.delete(recursive: true));
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final disposable = await store.allocateWorkspaceDirectory();
    final pending = await store.allocateWorkspaceDirectory();
    final unknown = await store.allocateWorkspaceDirectory();
    final now = DateTime.now().toUtc();
    final old = now.subtract(const Duration(hours: 2)).microsecondsSinceEpoch;
    final normal = _workspaceManifest(
      workspaceId: disposable.workspaceId,
      now: old,
    );
    await store.save(normal);
    await File('${disposable.directory.path}/content.txt')
        .writeAsString('plaintext');
    await store.save(
      _workspaceManifest(workspaceId: pending.workspaceId, now: old).copyWith(
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: 0,
        pendingSha256: normal.baselineSha256,
      ),
    );
    await File('${unknown.directory.path}/unknown.bin').writeAsString('retain');
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (_) async => throw StateError('unused'),
      store: store,
      clock: () => now,
    );
    await expectLater(
      manager.cleanupExpiredWorkspaces(),
      throwsA(isA<VeraCryptWorkspaceInspectionException>()),
    );
    expect(await disposable.directory.exists(), isFalse);
    expect(await pending.directory.exists(), isTrue);
    expect(await unknown.directory.exists(), isTrue);
    final detected = await manager.detectChanges(pending.workspaceId);
    expect(detected.status, ToolboxVeraCryptWorkspaceChangeStatus.expired);
    expect(detected.manifest.hasPendingCommit, isTrue);
    await expectLater(
      manager.pendingCommitJournals(),
      throwsA(isA<VeraCryptWorkspaceInspectionException>()),
    );
  });
}

void _registerRevealsWorkspaceLocationThroughPlatformBoundary() {
  test('reveals a staged file using only the opaque workspace id', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_reveal_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
    });
    const channel = MethodChannel(
      'app.vocabulary.cipher_vault_toolbox/test_veracrypt_workspace_reveal',
    );
    MethodCall? received;
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      received = call;
      return <String, Object?>{'revealed': true};
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final allocation = await store.allocateWorkspaceDirectory();
    final now = DateTime.now().toUtc().microsecondsSinceEpoch;
    final manifest = await store.save(
      _workspaceManifest(workspaceId: allocation.workspaceId, now: now),
    );
    await File(
      '${allocation.directory.path}${Platform.pathSeparator}${manifest.stageFileName}',
    ).writeAsString('staged', flush: true);
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (_) async => throw StateError('unused session opener'),
      store: store,
      platform: ToolboxVeraCryptWorkspacePlatform(channel: channel),
    );

    expect(await manager.revealWorkspaceLocation(manifest.workspaceId), isTrue);
    expect(received?.method, 'revealWorkspaceLocation');
    final arguments = received?.arguments! as Map<Object?, Object?>;
    expect(arguments['workspaceId'], manifest.workspaceId);
    expect(arguments.containsKey('stagePath'), isFalse);

    await manager.abandon(manifest.workspaceId);
  });
}

void _registerSecurityLockDiscardsPendingWorkspace() {
  test('security lock discards a pending plaintext commit journal', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_security_lock_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
    });
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final allocation = await store.allocateWorkspaceDirectory();
    final now = DateTime.now().toUtc().microsecondsSinceEpoch;
    final stagedBytes = utf8.encode('uncommitted');
    final pendingSha = crypto.sha256.convert(stagedBytes).toString();
    final manifest = await store.save(
      _workspaceManifest(
        workspaceId: allocation.workspaceId,
        now: now,
      ).copyWith(
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: stagedBytes.length,
        pendingSha256: pendingSha,
      ),
    );
    await File(
      '${allocation.directory.path}${Platform.pathSeparator}${manifest.stageFileName}',
    ).writeAsBytes(stagedBytes, flush: true);
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (_) async => throw StateError('unused session opener'),
      store: store,
    );

    expect(manifest.hasPendingCommit, isTrue);
    expect(await manager.abandonIfSafe(manifest.workspaceId), isFalse);

    await manager.discardForSecurityLock(manifest.workspaceId);

    expect(await store.read(manifest.workspaceId), isNull);
    expect(await allocation.directory.exists(), isFalse);
  });
}

void _registerProductionWorkspaceIdentityUsesLease() {
  test('production workspace identity is sampled from the lease', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_lease_identity_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
    });
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final allocation = await store.allocateWorkspaceDirectory();
    final now = DateTime.now().toUtc().microsecondsSinceEpoch;
    final containerBytes = Uint8List(262144);
    final fingerprint = crypto.sha256
        .convert(containerBytes.sublist(0, 64))
        .toString();
    final manifest = await store.save(
      _workspaceManifest(
        workspaceId: allocation.workspaceId,
        now: now,
      ).copyWith(containerHeaderFingerprint: fingerprint),
    );
    await File(
      '${allocation.directory.path}${Platform.pathSeparator}${manifest.stageFileName}',
    ).writeAsString('edited', flush: true);
    final lease = _WorkspaceMemoryLease(containerBytes, now);
    var leaseSessionCalls = 0;
    final manager = ToolboxVeraCryptWorkspaceManager(
      leaseOpener: (_) async => lease,
      leaseSessionOpener: (_) async {
        leaseSessionCalls += 1;
        return const ToolboxVeraCryptSessionOpenResult(
          status: ToolboxVeraCryptSessionStatus.unlockFailed,
          headerUnlockResult: ToolboxVeraCryptHeaderUnlockResult(
            status: ToolboxVeraCryptHeaderUnlockStatus.failed,
            headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
            attemptedKdfs: <ToolboxVeraCryptKdf>[],
            notes: <String>[],
          ),
        );
      },
      sessionOpener: (_) async => throw StateError('path opener used'),
      store: store,
    );

    final result = await manager.commit(
      workspaceId: allocation.workspaceId,
      // Deliberately absent: production identity authority is the lease.
      containerFile: File('${root.path}/replacement-path.hc'),
      credential: null,
    );

    expect(result.status, ToolboxVeraCryptWorkspaceCommitStatus.unlockFailed);
    expect(leaseSessionCalls, 1);
    expect(lease.closeCount, 1);
  });
}

void _registerProductionWorkspaceCommitFailsClosed() {
  test(
    'production workspace commit requires a native stable-handle lease',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'veracrypt_write_capability_',
      );
      addTearDown(() async {
        if (await root.exists()) await root.delete(recursive: true);
      });
      final store = ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      );
      final allocation = await store.allocateWorkspaceDirectory();
      final now = DateTime.now().toUtc().microsecondsSinceEpoch;
      await store.save(
        _workspaceManifest(workspaceId: allocation.workspaceId, now: now),
      );
      var openerCalls = 0;
      final manager = ToolboxVeraCryptWorkspaceManager(
        sessionOpener: (_) async {
          openerCalls += 1;
          throw StateError('production commit must not open a path');
        },
        store: store,
      );

      final result = await manager.commit(
        workspaceId: allocation.workspaceId,
        containerFile: File('${root.path}/replaceable-path.hc'),
        credential: null,
      );

      expect(result.status, ToolboxVeraCryptWorkspaceCommitStatus.unlockFailed);
      expect(openerCalls, 0);
    },
  );
}

void _registerPendingCommitJournalPreservation() {
  test('startup cleanup and abandon preserve pending commit evidence', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_pending_journal_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
    });
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final pending = await store.allocateWorkspaceDirectory();
    final disposable = await store.allocateWorkspaceDirectory();
    final now = DateTime.now().toUtc().microsecondsSinceEpoch;
    final pendingManifest = await store.save(
      _workspaceManifest(workspaceId: pending.workspaceId, now: now).copyWith(
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: 12,
        pendingSha256:
            'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
      ),
    );
    await store.save(
      _workspaceManifest(workspaceId: disposable.workspaceId, now: now),
    );
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (_) async => throw StateError('unused session opener'),
      store: store,
    );

    expect(await manager.cleanupOrphanedCache(), 1);
    expect(await store.read(disposable.workspaceId), isNull);
    expect(await store.read(pending.workspaceId), isNotNull);
    final journals = await manager.pendingCommitJournals();
    expect(journals, hasLength(1));
    expect(journals.single.workspaceId, pendingManifest.workspaceId);
    expect(journals.single.hasPendingCommit, isTrue);
    expect(await manager.abandonIfSafe(pending.workspaceId), isFalse);
    expect(await store.read(pending.workspaceId), isNotNull);

    await store.save(pendingManifest.copyWith(clearPending: true));
    expect(await manager.abandonIfSafe(pending.workspaceId), isTrue);
    expect(await store.read(pending.workspaceId), isNull);
  });
}

void _registerRetriesChangeDetectionUntilTheFileIsStable() {
  test(
    'retries workspace hashing when an external save is still active',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'veracrypt_workspace_stability_',
      );
      addTearDown(() async {
        if (await root.exists()) await root.delete(recursive: true);
      });
      final store = ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      );
      final allocation = await store.allocateWorkspaceDirectory();
      final now = DateTime.now().toUtc().microsecondsSinceEpoch;
      await store.save(
        _workspaceManifest(workspaceId: allocation.workspaceId, now: now),
      );
      final stage = File('${allocation.directory.path}/content.txt');
      await stage.writeAsString('first-edit', flush: true);
      final manager = ToolboxVeraCryptWorkspaceManager(
        sessionOpener: (_) async => throw StateError('unused session opener'),
        store: store,
      );
      final finalSave = Future<void>.delayed(
        const Duration(milliseconds: 50),
        () => stage.writeAsString('other-edit', flush: true),
      );

      final detected = await manager.detectChanges(allocation.workspaceId);
      await finalSave;

      expect(detected.status, ToolboxVeraCryptWorkspaceChangeStatus.dirty);
      expect(detected.currentSize, 'other-edit'.length);
      expect(
        detected.currentSha256,
        crypto.sha256.convert('other-edit'.codeUnits).toString(),
      );
      await manager.abandon(allocation.workspaceId);
    },
  );
}

void _registerRepublishesExtendedWorkspaceLifetime() {
  test('republishes an extended workspace lifetime to the provider', () async {
    TestWidgetsFlutterBinding.ensureInitialized();
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_lifetime_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
    });
    const channel = MethodChannel(
      'app.vocabulary.cipher_vault_toolbox/test_veracrypt_workspace',
    );
    final calls = <MethodCall>[];
    final messenger =
        TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger;
    messenger.setMockMethodCallHandler(channel, (call) async {
      calls.add(call);
      return <String, Object?>{'published': true};
    });
    addTearDown(() => messenger.setMockMethodCallHandler(channel, null));

    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final allocation = await store.allocateWorkspaceDirectory();
    final created = DateTime.utc(2026, 1, 1);
    final now = created.add(const Duration(hours: 2));
    await store.save(
      _workspaceManifest(
        workspaceId: allocation.workspaceId,
        now: created.microsecondsSinceEpoch,
      ).copyWith(
        status: ToolboxVeraCryptWorkspaceStatus.expired,
        providerEnabled: true,
      ),
    );
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (_) async => throw StateError('unused session opener'),
      store: store,
      platform: ToolboxVeraCryptWorkspacePlatform(channel: channel),
      clock: () => now,
    );

    final updated = await manager.extendLifetime(
      allocation.workspaceId,
      timeToLive: const Duration(hours: 3),
    );

    expect(updated.status, ToolboxVeraCryptWorkspaceStatus.dirty);
    expect(updated.providerEnabled, isTrue);
    expect(
      updated.expiresMicrosUtc,
      now.add(const Duration(hours: 3)).microsecondsSinceEpoch,
    );
    expect(calls, hasLength(1));
    expect(calls.single.method, 'publishWorkspace');
    final arguments = calls.single.arguments! as Map<Object?, Object?>;
    expect(arguments['workspaceId'], allocation.workspaceId);
    expect(arguments['expiresMicrosUtc'], updated.expiresMicrosUtc);
    expect(
      (await store.read(allocation.workspaceId))!.expiresMicrosUtc,
      updated.expiresMicrosUtc,
    );
  });
}

void _registerSerializesCommitsForTheSameContainer(
  ToolboxVeraCryptService service,
) {
  test('serializes workspace commits that target the same container', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_serial_',
    );
    final containerDirectory = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_serial_container_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
      if (await containerDirectory.exists()) {
        await containerDirectory.delete(recursive: true);
      }
    });
    final container = File('${containerDirectory.path}/vault.hc');
    await container.writeAsBytes(
      service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('serial password'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
        pim: 1,
      ),
      flush: true,
    );
    final opened = await service.openSession(
      file: container,
      credential: veraCryptTestCredential('serial password'),
      pim: 1,
    );
    final readSession = opened.session!;
    final volume = await readSession.openFat32Volume();
    final listing = await volume.listDirectory(dirCluster: volume.rootCluster);
    final entry = listing.entries.singleWhere(
      (item) => item.displayName == 'README.TXT',
    );
    final firstStarted = Completer<void>();
    final releaseFirst = Completer<void>();
    final secondStarted = Completer<void>();
    var openerCalls = 0;
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (request) async {
        openerCalls += 1;
        if (openerCalls == 1) {
          firstStarted.complete();
          await releaseFirst.future;
        } else {
          secondStarted.complete();
        }
        return service.openWritableSessionForTesting(
          file: request.file,
          credential: request.credential,
          pim: request.pim,
        );
      },
      store: ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      ),
    );
    final first = await manager.stageFile(
      containerFile: container,
      session: readSession,
      entry: entry,
      pathSegments: const <String>['root'],
      publishToPlatformProvider: false,
    );
    final second = await manager.stageFile(
      containerFile: container,
      session: readSession,
      entry: entry,
      pathSegments: const <String>['root'],
      publishToPlatformProvider: false,
    );
    await readSession.close();
    await File(first.stagePath).writeAsString('first edit', flush: true);
    await File(second.stagePath).writeAsString('second edit', flush: true);
    final firstCommit = _commitSerialWorkspace(manager, first, container);
    final secondCommit = _commitSerialWorkspace(manager, second, container);
    await firstStarted.future;
    final overlapped = await Future.any<bool>(<Future<bool>>[
      secondStarted.future.then((_) => true),
      Future<bool>.delayed(const Duration(milliseconds: 50), () => false),
    ]);
    expect(overlapped, isFalse);
    releaseFirst.complete();
    final results = await Future.wait(
      <Future<ToolboxVeraCryptWorkspaceCommitResult>>[
        firstCommit,
        secondCommit,
      ],
    );
    _expectSerializedCommitResults(results, openerCalls);
    await manager.abandon(first.manifest.workspaceId);
    await manager.abandon(second.manifest.workspaceId);
  });
}

void _expectSerializedCommitResults(
  List<ToolboxVeraCryptWorkspaceCommitResult> results,
  int openerCalls,
) {
  expect(results.first.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
  expect(results.last.status, ToolboxVeraCryptWorkspaceCommitStatus.conflict);
  expect(openerCalls, 1);
}

Future<ToolboxVeraCryptWorkspaceCommitResult> _commitSerialWorkspace(
  ToolboxVeraCryptWorkspaceManager manager,
  ToolboxVeraCryptWorkspace workspace,
  File container,
) {
  return manager.commitForTesting(
    workspaceId: workspace.manifest.workspaceId,
    containerFile: container,
    credential: veraCryptTestCredential('serial password'),
    pim: 1,
  );
}

void _registerDetectsDirectoryIdentityConflicts(
  ToolboxVeraCryptService service,
) {
  test('rejects a workspace commit after the FAT entry is renamed', () async {
    final root = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_entry_conflict_',
    );
    final containerDirectory = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_entry_container_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
      if (await containerDirectory.exists()) {
        await containerDirectory.delete(recursive: true);
      }
    });
    final container = File('${containerDirectory.path}/vault.hc');
    await container.writeAsBytes(
      service.buildSyntheticAesXtsContainerForTesting(
        credential: veraCryptTestCredential('entry conflict password'),
        kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
        plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
        pim: 1,
      ),
      flush: true,
    );
    final opened = await service.openSession(
      file: container,
      credential: veraCryptTestCredential('entry conflict password'),
      pim: 1,
    );
    final readSession = opened.session!;
    final volume = await readSession.openFat32Volume();
    final listing = await volume.listDirectory(dirCluster: volume.rootCluster);
    final entry = listing.entries.singleWhere(
      (item) => item.displayName == 'README.TXT',
    );
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (request) => service.openWritableSessionForTesting(
        file: request.file,
        credential: request.credential,
        pim: request.pim,
      ),
      store: store,
    );
    final workspace = await manager.stageFile(
      containerFile: container,
      session: readSession,
      entry: entry,
      pathSegments: const <String>['root'],
      publishToPlatformProvider: false,
    );
    await readSession.close();
    final mutator = await service.openWritableSessionForTesting(
      file: container,
      credential: veraCryptTestCredential('entry conflict password'),
      pim: 1,
    );
    await mutator.session!.writeDataAreaBytes(
      offsetInDataArea: entry.location!.shortEntryOffset,
      bytes: Uint8List.fromList(const <int>[0x58]),
    );
    await mutator.session!.close();
    final stat = await container.stat();
    await store.save(
      workspace.manifest.copyWith(
        containerModifiedMicrosUtc: stat.modified
            .toUtc()
            .microsecondsSinceEpoch,
        updatedMicrosUtc: DateTime.now().toUtc().microsecondsSinceEpoch,
      ),
    );
    await File(workspace.stagePath).writeAsString('edited', flush: true);
    final result = await manager.commitForTesting(
      workspaceId: workspace.manifest.workspaceId,
      containerFile: container,
      credential: veraCryptTestCredential('entry conflict password'),
      pim: 1,
    );
    expect(result.status, ToolboxVeraCryptWorkspaceCommitStatus.conflict);
    await manager.abandon(workspace.manifest.workspaceId);
  });
}

void _registerRecoversCompletedPendingCommit(ToolboxVeraCryptService service) {
  test(
    'recovers a completed pending workspace commit without rewriting',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'veracrypt_workspace_recovery_',
      );
      final containerDirectory = await Directory.systemTemp.createTemp(
        'veracrypt_workspace_recovery_container_',
      );
      addTearDown(() async {
        if (await root.exists()) await root.delete(recursive: true);
        if (await containerDirectory.exists()) {
          await containerDirectory.delete(recursive: true);
        }
      });
      final container = File('${containerDirectory.path}/vault.hc');
      await container.writeAsBytes(
        service.buildSyntheticAesXtsContainerForTesting(
          credential: veraCryptTestCredential('recovery password'),
          kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
          plaintextDataArea: veraCryptTestSyntheticFat32DataAreaWithFiles(),
          pim: 1,
        ),
        flush: true,
      );
      final opened = await service.openSession(
        file: container,
        credential: veraCryptTestCredential('recovery password'),
        pim: 1,
      );
      final readSession = opened.session!;
      final volume = await readSession.openFat32Volume();
      final listing = await volume.listDirectory(
        dirCluster: volume.rootCluster,
      );
      final entry = listing.entries.singleWhere(
        (item) => item.displayName == 'README.TXT',
      );
      final store = ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      );
      final manager = ToolboxVeraCryptWorkspaceManager(
        sessionOpener: (request) => service.openWritableSessionForTesting(
          file: request.file,
          credential: request.credential,
          pim: request.pim,
        ),
        store: store,
      );
      final workspace = await manager.stageFile(
        containerFile: container,
        session: readSession,
        entry: entry,
        pathSegments: const <String>['root'],
        publishToPlatformProvider: false,
      );
      final edited = Uint8List.fromList(
        List<int>.generate(1200, (index) => (index * 29) & 0xff),
      );
      await File(workspace.stagePath).writeAsBytes(edited, flush: true);
      final first = await manager.commitForTesting(
        workspaceId: workspace.manifest.workspaceId,
        containerFile: container,
        credential: veraCryptTestCredential('recovery password'),
        pim: 1,
      );
      expect(first.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
      final containerAfterFirst = await container.readAsBytes();
      final crashManifest = workspace.manifest.copyWith(
        updatedMicrosUtc: DateTime.now().toUtc().microsecondsSinceEpoch,
        status: ToolboxVeraCryptWorkspaceStatus.committing,
        pendingSize: first.manifest.baselineSize,
        pendingSha256: first.manifest.baselineSha256,
      );
      await store.save(crashManifest);

      final recovered = await manager.commitForTesting(
        workspaceId: workspace.manifest.workspaceId,
        containerFile: container,
        credential: veraCryptTestCredential('recovery password'),
        pim: 1,
      );
      expect(recovered.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
      expect(recovered.manifest.hasPendingCommit, isFalse);
      expect(
        recovered.manifest.entryFirstCluster,
        first.manifest.entryFirstCluster,
      );
      expect(await container.readAsBytes(), containerAfterFirst);
      await readSession.close();
      await manager.abandon(workspace.manifest.workspaceId);
    },
  );
}

void _registerWorkspaceStoreDurability() {
  test(
    'VeraCrypt workspace store uses generation slots and dirty markers',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'veracrypt_workspace_',
      );
      addTearDown(() async {
        if (await root.exists()) await root.delete(recursive: true);
      });
      final store = ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      );
      final allocation = await store.allocateWorkspaceDirectory();
      final now = DateTime.now().toUtc().microsecondsSinceEpoch;
      final base = _workspaceManifest(
        workspaceId: allocation.workspaceId,
        now: now,
      );
      final first = await store.save(base);
      final second = await store.save(
        first.copyWith(
          status: ToolboxVeraCryptWorkspaceStatus.dirty,
          updatedMicrosUtc: now + 1,
        ),
      );
      expect(second.generation, greaterThan(first.generation));
      expect(
        (await store.read(allocation.workspaceId))!.status,
        ToolboxVeraCryptWorkspaceStatus.dirty,
      );

      await store.markDirty(allocation.workspaceId);
      expect(await store.hasDirtyMarker(allocation.workspaceId), isTrue);
      await store.clearDirty(allocation.workspaceId);
      expect(await store.hasDirtyMarker(allocation.workspaceId), isFalse);
      await store.deleteWorkspace(allocation.workspaceId);
      expect(await store.read(allocation.workspaceId), isNull);
    },
  );
}

void _registerStagesAndCommitsAnExternallyEditedFile(
  ToolboxVeraCryptService service,
) {
  test('stages and commits an externally edited FAT file', () async {
    final root = await Directory.systemTemp.createTemp('veracrypt_workspace_');
    final containerDirectory = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_container_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
      if (await containerDirectory.exists()) {
        await containerDirectory.delete(recursive: true);
      }
    });
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final containerBytes = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('workspace password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final container = File('${containerDirectory.path}/vault.hc');
    await container.writeAsBytes(containerBytes, flush: true);
    final opened = await service.openSession(
      file: container,
      credential: veraCryptTestCredential('workspace password'),
      pim: 1,
    );
    final readSession = opened.session!;
    addTearDown(readSession.close);
    final volume = await readSession.openFat32Volume();
    final rootListing = await volume.listDirectory(
      dirCluster: volume.rootCluster,
    );
    final entry = rootListing.entries.singleWhere(
      (item) => item.displayName == 'README.TXT',
    );
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (request) => service.openWritableSessionForTesting(
        file: request.file,
        credential: request.credential,
        pim: request.pim,
        keyFile: request.keyFile,
      ),
      store: store,
    );
    final workspace = await manager.stageFile(
      containerFile: container,
      session: readSession,
      entry: entry,
      pathSegments: const <String>['root'],
      publishToPlatformProvider: false,
    );
    final stage = File(workspace.stagePath);
    expect(await stage.readAsString(), contains('VeraCrypt FAT32'));
    final edited = Uint8List.fromList(
      List<int>.generate(900, (index) => (index * 13) & 0xff),
    );
    await stage.writeAsBytes(edited, flush: true);
    await manager.detectChanges(workspace.manifest.workspaceId);

    final committed = await manager.commitForTesting(
      workspaceId: workspace.manifest.workspaceId,
      containerFile: container,
      credential: veraCryptTestCredential('workspace password'),
      pim: 1,
    );
    expect(committed.status, ToolboxVeraCryptWorkspaceCommitStatus.committed);
    await readSession.close();
    final reopened = await service.openSession(
      file: container,
      credential: veraCryptTestCredential('workspace password'),
      pim: 1,
    );
    final session = reopened.session!;
    addTearDown(session.close);
    final reopenedVolume = await session.openFat32Volume();
    final refreshed = await reopenedVolume.listDirectory(
      dirCluster: reopenedVolume.rootCluster,
    );
    final refreshedEntry = refreshed.entries.singleWhere(
      (item) => item.displayName == 'README.TXT',
    );
    expect(
      (await reopenedVolume.readFile(entry: refreshedEntry)).bytes,
      edited,
    );
    await manager.abandon(workspace.manifest.workspaceId);
  });
}

void _registerDetectsContainerConflicts(ToolboxVeraCryptService service) {
  test('detects a container identity conflict before writing', () async {
    final root = await Directory.systemTemp.createTemp('veracrypt_workspace_');
    final containerDirectory = await Directory.systemTemp.createTemp(
      'veracrypt_workspace_conflict_',
    );
    addTearDown(() async {
      if (await root.exists()) await root.delete(recursive: true);
      if (await containerDirectory.exists()) {
        await containerDirectory.delete(recursive: true);
      }
    });
    final dataArea = veraCryptTestSyntheticFat32DataAreaWithFiles();
    final bytes = service.buildSyntheticAesXtsContainerForTesting(
      credential: veraCryptTestCredential('conflict password'),
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea: dataArea,
      pim: 1,
    );
    final container = File('${containerDirectory.path}/vault.hc');
    await container.writeAsBytes(bytes, flush: true);
    final opened = await service.openSession(
      file: container,
      credential: veraCryptTestCredential('conflict password'),
      pim: 1,
    );
    final session = opened.session!;
    addTearDown(session.close);
    final volume = await session.openFat32Volume();
    final rootListing = await volume.listDirectory(
      dirCluster: volume.rootCluster,
    );
    final entry = rootListing.entries.singleWhere(
      (item) => item.displayName == 'README.TXT',
    );
    final manager = ToolboxVeraCryptWorkspaceManager(
      sessionOpener: (request) => service.openWritableSessionForTesting(
        file: request.file,
        credential: request.credential,
        pim: request.pim,
      ),
      store: ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
      ),
    );
    final workspace = await manager.stageFile(
      containerFile: container,
      session: session,
      entry: entry,
      pathSegments: const <String>['root'],
      publishToPlatformProvider: false,
    );
    final stage = File(workspace.stagePath);
    await stage.writeAsString('edited', flush: true);
    final tampered = await container.readAsBytes();
    tampered[0] ^= 0x7f;
    await container.writeAsBytes(tampered, flush: true);

    final result = await manager.commitForTesting(
      workspaceId: workspace.manifest.workspaceId,
      containerFile: container,
      credential: veraCryptTestCredential('conflict password'),
      pim: 1,
    );
    expect(result.status, ToolboxVeraCryptWorkspaceCommitStatus.conflict);
    await manager.abandon(workspace.manifest.workspaceId);
  });
}

ToolboxVeraCryptWorkspaceManifest _workspaceManifest({
  required String workspaceId,
  required int now,
}) {
  return ToolboxVeraCryptWorkspaceManifest(
    workspaceId: workspaceId,
    generation: 0,
    stageFileName: 'content.txt',
    displayName: 'content.txt',
    mimeType: 'text/plain',
    pathSegments: const <String>['root'],
    directoryCluster: 2,
    shortEntryOffset: 0,
    slotOffsets: const <int>[0],
    entryAttributes: 0x20,
    entryFirstCluster: 3,
    baselineSize: 0,
    baselineSha256:
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    containerSize: 262144,
    containerModifiedMicrosUtc: now,
    containerHeaderFingerprint:
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    headerWindowKind: ToolboxVeraCryptHeaderWindowKind.primary,
    volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
    createdMicrosUtc: now,
    updatedMicrosUtc: now,
    expiresMicrosUtc: now + const Duration(hours: 1).inMicroseconds,
    status: ToolboxVeraCryptWorkspaceStatus.ready,
    providerEnabled: false,
  );
}

final class _WorkspaceMemoryLease implements VeraCryptContainerAccessLease {
  _WorkspaceMemoryLease(this._bytes, this._modifiedMicrosUtc);

  final Uint8List _bytes;
  final int _modifiedMicrosUtc;
  bool _closed = false;
  int closeCount = 0;

  @override
  String get absolutePath => r'C:\lease\container.hc';

  @override
  VeraCryptContainerIdentity get identity => const VeraCryptContainerIdentity(
    volumeSerial: '000000001234abcd',
    fileIndex: '00112233445566778899aabbccddeeff',
  );

  @override
  bool get isClosed => _closed;

  @override
  Future<VeraCryptContainerAccessState> captureState() async {
    _ensureOpen();
    return VeraCryptContainerAccessState(
      identity: identity,
      length: _bytes.length,
      modifiedMicrosUtc: _modifiedMicrosUtc,
    );
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    closeCount += 1;
  }

  @override
  Future<void> flush() async => _ensureOpen();

  @override
  Future<int> length() async {
    _ensureOpen();
    return _bytes.length;
  }

  @override
  Future<Uint8List> readAt(int offset, int length) async {
    _ensureRange(offset, length);
    return Uint8List.fromList(_bytes.sublist(offset, offset + length));
  }

  @override
  Future<VeraCryptContainerIdentity> verifyIdentity() async {
    _ensureOpen();
    return identity;
  }

  @override
  Future<void> writeAt(int offset, Uint8List bytes) async {
    _ensureRange(offset, bytes.length);
    _bytes.setRange(offset, offset + bytes.length, bytes);
  }

  void _ensureRange(int offset, int length) {
    _ensureOpen();
    if (offset < 0 || length < 0 || offset + length > _bytes.length) {
      throw RangeError('lease range is invalid');
    }
  }

  void _ensureOpen() {
    if (_closed) throw StateError('lease is closed');
  }
}
