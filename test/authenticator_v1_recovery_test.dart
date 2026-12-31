import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_authenticator_repository_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_rollback_anchor.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_persistence_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_recovery.dart';
import 'package:cipher_vault_toolbox/src/ui/features/authenticator_v1/authenticator_v1_rollback_coordinator.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory _root;
late File _target;
late AuthenticatorV1Store _store;

// Synthetic opaque snapshots exercise the file transaction independently of
// account parsing. Each marker has the same size to catch length-only checks.
Uint8List _snapshot(int marker) =>
    Uint8List(96)..buffer.asByteData().setUint32(0, marker);

AuthenticatorV1Store _open({ToolboxAuthenticatorRepositoryFileStore? files}) =>
    AuthenticatorV1Store(
      directoryProvider: () async => _root,
      fileStore: files,
    );

Future<File> _sidecar(int id, [String kind = 'recovery']) {
  final token = id.toRadixString(16).padLeft(32, '0');
  return File('${_target.path}.$token.$kind').writeAsBytes(_snapshot(id));
}

Matcher _failure(ToolboxAuthenticatorRepositoryFileStoreError code) => throwsA(
  isA<ToolboxAuthenticatorRepositoryFileStoreException>().having(
    (error) => error.code,
    'code',
    code,
  ),
);

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();
  setUp(() async {
    _root = await Directory.systemTemp.createTemp('cvt-auth-recovery-');
    addTearDown(() => _root.delete(recursive: true));
    _store = _open();
    _target = await _store.resolveFile();
  });

  test(
    'more than 256 saved versions survive reopening with one rolling backup',
    _longRunningUpdates,
    timeout: const Timeout(Duration(minutes: 3)),
  );
  _unfinishedTests();
  test('an older copy changed before rotation is retained', _changedBackup);
  testWidgets(
    'cancelling unknown history does not signal rollback',
    _cancelHistory,
  );
  test(
    'full legacy history requires consent and keeps incomplete transactions',
    _fullHistory,
    timeout: const Timeout(Duration(minutes: 2)),
  );
  test('history cleanup rejects changed or stale selections', _staleHistory);
  test('an interrupted save offers authenticated restoration', _restore);
  test(
    'recovery cannot replace a concurrently restored repository',
    _racingRestore,
  );
  test('a new repository wins even at the final restore step', () async {
    final backup = await _sidecar(12);
    final reviewed = (await _store.candidates(_target)).single;
    await expectLater(
      _store.restoreMissing(
        file: _target,
        reviewed: reviewed,
        authenticate: (bytes) => expect(bytes, _snapshot(12)),
        userAuthorized: true,
        isCurrent: () {
          _target.writeAsBytesSync(_snapshot(13), flush: true);
          return true;
        },
      ),
      _failure(ToolboxAuthenticatorRepositoryFileStoreError.conflict),
    );
    expect(await _target.readAsBytes(), _snapshot(13));
    expect(await backup.readAsBytes(), _snapshot(12));
  });
  testWidgets(
    'recovery replaces create when only sidecars exist',
    _lockedActions,
  );
}

Future<void> _cancelHistory(WidgetTester tester) async {
  await tester.pumpWidget(const MaterialApp(home: Scaffold()));
  final coordinator = AuthenticatorV1RollbackCoordinator();
  final candidate = ToolboxPasswordVaultRollbackAnchorIdentity(
    formatVersion: 1,
    vaultId: 'A' * 22,
    viewId: 'A' * 22,
    generation: 1,
    credentialGeneration: 1,
    length: 96,
    commitIdHex: '1' * 64,
    partitionRootHex: '2' * 64,
  );
  for (final unavailable in [false, true]) {
    final dismissed = expectLater(
      coordinator.confirmUnknownHistory(
        context: tester.element(find.byType(Scaffold)),
        unavailable: unavailable,
        candidate: candidate,
      ),
      throwsA(isA<AuthenticatorV1ConfirmationCancelled>()),
    );
    await tester.pumpAndSettle();
    await tester.tap(find.byType(TextButton));
    await tester.pumpAndSettle();
    await dismissed;
  }
}

Future<void> _longRunningUpdates() async {
  var result = await _store.create(
    file: _target,
    encryptedContainer: _snapshot(0),
  );
  for (var index = 1; index <= 300; index++) {
    if (index == 200) _store = _open();
    result = await _store.update(
      file: _target,
      encryptedContainer: _snapshot(index),
      expectedSource: result.version,
    );
  }
  expect((await _open().read(_target)).bytes, _snapshot(300));
  expect(await File(result.recoveryPath!).readAsBytes(), _snapshot(299));
  expect((await _store.inventory(_target)).count, 1);
  for (var index = 0; index < 3; index++) {
    result = await _store.update(
      file: _target,
      encryptedContainer: _snapshot(300),
      expectedSource: result.version,
    );
  }
  expect((await _store.inventory(_target)).count, 1);
  expect(await File(result.recoveryPath!).readAsBytes(), _snapshot(300));
}

Future<void> _changedBackup() async {
  final first = await _store.create(
    file: _target,
    encryptedContainer: _snapshot(0),
  );
  final legacy = await _sidecar(7);
  final second = await _store.update(
    file: _target,
    encryptedContainer: _snapshot(1),
    expectedSource: first.version,
  );
  _store = _open(
    files: ToolboxAuthenticatorRepositoryFileStore(
      beforeSidecarDeleteForTesting: (file, index) async {
        await file.writeAsBytes(_snapshot(99));
      },
    ),
  );
  final third = await _store.update(
    file: _target,
    encryptedContainer: _snapshot(2),
    expectedSource: second.version,
  );
  expect(await File(second.recoveryPath!).readAsBytes(), _snapshot(99));
  expect(await File(third.recoveryPath!).readAsBytes(), _snapshot(1));
  expect(await _target.readAsBytes(), _snapshot(2));
  expect(await legacy.readAsBytes(), _snapshot(7));
}

Future<void> _fullHistory() async {
  final first = await _store.create(
    file: _target,
    encryptedContainer: _snapshot(0),
  );
  for (var index = 1; index <= 252; index++) {
    await _sidecar(index);
  }
  final latest = await _sidecar(253);
  await latest.setLastModified(DateTime.now().add(const Duration(hours: 1)));
  final pending = await _sidecar(254, 'pending');
  final failed = await _sidecar(255, 'failed');
  _store = _open();
  Future<ToolboxAuthenticatorRepositoryFileWriteResult> save() => _store.update(
    file: _target,
    encryptedContainer: _snapshot(300),
    expectedSource: first.version,
  );
  await expectLater(
    save(),
    _failure(ToolboxAuthenticatorRepositoryFileStoreError.resourceLimit),
  );
  final reviewed = await _store.cleanupScope(_target);
  expect(reviewed.canonicalSidecarCount, 252);
  Future<void> clean(bool authorized) => _store.cleanHistory(
    file: _target,
    reviewed: reviewed,
    authenticate: (bytes) => expect(bytes, _snapshot(0)),
    userAuthorized: authorized,
    isCurrent: () => true,
  );
  await expectLater(
    clean(false),
    _failure(ToolboxAuthenticatorRepositoryFileStoreError.invalidInput),
  );
  expect((await _store.inventory(_target)).count, 255);
  expect((await _store.inventory(_target)).canClean, isTrue);
  await clean(true);
  expect((await _store.inventory(_target)).count, 3);
  expect((await _store.inventory(_target)).canClean, isFalse);
  expect(await _target.readAsBytes(), _snapshot(0));
  final saved = await save();
  expect(await _target.readAsBytes(), _snapshot(300));
  expect(await latest.readAsBytes(), _snapshot(253));
  await _store.cleanHistory(
    file: _target,
    reviewed: await _store.cleanupScope(_target),
    authenticate: (bytes) => expect(bytes, _snapshot(300)),
    userAuthorized: true,
    isCurrent: () => true,
  );
  expect(await latest.exists(), isFalse);
  expect(await File(saved.recoveryPath!).readAsBytes(), _snapshot(0));
  expect(await pending.readAsBytes(), _snapshot(254));
  expect(await failed.readAsBytes(), _snapshot(255));
}

Future<void> _staleHistory() async {
  await _store.create(file: _target, encryptedContainer: _snapshot(0));
  final older = await _sidecar(1);
  final newer = await _sidecar(2);
  await newer.setLastModified(DateTime.now().add(const Duration(hours: 1)));
  final reviewed = await _store.cleanupScope(_target);
  Future<void> clean(bool current) => _store.cleanHistory(
    file: _target,
    reviewed: reviewed,
    authenticate: (bytes) => expect(bytes, _snapshot(0)),
    userAuthorized: true,
    isCurrent: () => current,
  );
  final conflict = _failure(
    ToolboxAuthenticatorRepositoryFileStoreError.conflict,
  );
  await expectLater(clean(false), conflict);
  expect(await older.readAsBytes(), _snapshot(1));
  await older.writeAsBytes(_snapshot(3));
  await expectLater(clean(true), conflict);
  expect(await older.readAsBytes(), _snapshot(3));
  expect(await newer.readAsBytes(), _snapshot(2));
}

Future<void> _restore() async {
  final backup = await _sidecar(10);
  final pending = await _sidecar(11, 'pending');
  final location = await AuthenticatorV1PersistenceCoordinator(store: _open())
      .locate();
  expect(location.needsRecovery, isTrue);
  expect(location.recoveryCount, 2);
  await expectLater(
    _store.create(file: _target, encryptedContainer: _snapshot(0)),
    _failure(ToolboxAuthenticatorRepositoryFileStoreError.conflict),
  );
  final reviewed = (await _store.candidates(_target)).singleWhere(
    (candidate) =>
        candidate.kind ==
        ToolboxAuthenticatorRepositoryRecoveryCandidateKind.pending,
  );
  Future<void> restore({required bool authenticated}) => _store.restoreMissing(
    file: _target,
    reviewed: reviewed,
    authenticate: (bytes) {
      if (!authenticated) throw const FormatException();
      expect(bytes, _snapshot(11));
    },
    userAuthorized: true,
    isCurrent: () => true,
  );
  await expectLater(
    restore(authenticated: false),
    throwsA(isA<ToolboxAuthenticatorRepositoryFileStoreException>()),
  );
  expect(await _target.exists(), isFalse);
  expect(await pending.readAsBytes(), _snapshot(11));
  await restore(authenticated: true);
  expect((await _open().read(_target)).bytes, _snapshot(11));
  expect(await pending.exists(), isFalse);
  expect(await backup.readAsBytes(), _snapshot(10));
}

Future<void> _racingRestore() async {
  final backup = await _sidecar(12);
  final reviewed = (await _store.candidates(_target)).single;
  Future<void> restore(bool current) => _store.restoreMissing(
    file: _target,
    reviewed: reviewed,
    authenticate: (bytes) => expect(bytes, _snapshot(12)),
    userAuthorized: true,
    isCurrent: () => current,
  );
  final conflict = _failure(
    ToolboxAuthenticatorRepositoryFileStoreError.conflict,
  );
  await expectLater(restore(false), conflict);
  expect(await _target.exists(), isFalse);
  await _target.writeAsBytes(_snapshot(13));
  await expectLater(restore(true), conflict);
  expect(await _target.readAsBytes(), _snapshot(13));
  expect(await backup.readAsBytes(), _snapshot(12));
}

Future<void> _lockedActions(WidgetTester tester) async {
  var reviews = 0;
  await tester.pumpWidget(
    MaterialApp(
      home: Scaffold(
        body: AuthenticatorV1LockedActions(
          location: AuthenticatorV1Location(
            file: _target,
            repositoryExists: false,
            recoveryCount: 2,
          ),
          busy: false,
          retry: () => fail('unexpected retry'),
          unlock: () => fail('unexpected unlock'),
          create: () => fail('unexpected create'),
          review: () => reviews++,
        ),
      ),
    ),
  );
  expect(find.byKey(const ValueKey('authenticator_v1_create')), findsNothing);
  await tester.tap(find.byKey(const ValueKey('authenticator_v1_restore')));
  expect(reviews, 1);
}

void _unfinishedTests() {
  test('first chunk failure leaves creation retryable', () async {
    final failing = _open(
      files: ToolboxAuthenticatorRepositoryFileStore(
        maxBytes: 1024,
        ioChunkObserverForTesting: (_) => throw const FileSystemException(),
      ),
    );
    await expectLater(
      failing.create(file: _target, encryptedContainer: _snapshot(1)),
      _failure(ToolboxAuthenticatorRepositoryFileStoreError.writeFailed),
    );
    expect((await _open().inventory(_target)).count, 0);
    await _open().create(file: _target, encryptedContainer: _snapshot(2));
    expect((await _open().read(_target)).bytes, _snapshot(2));
  });

  test(
    'orphan empty pending is isolated without losing a valid candidate',
    () async {
      await (await _sidecar(1, 'pending')).writeAsBytes([]);
      final valid = await _sidecar(2, 'pending');
      final candidates = await _store.candidates(_target);
      await _store.archiveUnfinished(
        file: _target,
        reviewed: candidates.where((item) => item.version == null).toList(),
        authenticatedTarget: null,
        userAuthorized: true,
        isCurrent: () => true,
      );
      expect((await _store.inventory(_target)).count, 1);
      expect(await valid.readAsBytes(), _snapshot(2));
    },
  );

  test(
    'full unfinished quota can be archived while keeping the only backup',
    () async {
      await _target.writeAsBytes(_snapshot(4));
      final backup = await _sidecar(256);
      for (var i = 0; i < 254; i++) {
        await _sidecar(i, 'pending');
      }
      final inventory = await _store.inventory(_target);
      expect(inventory.canClean, isFalse);
      expect(inventory.unfinished, 254);
      final version = (await _store.read(_target)).version;
      final unfinished = (await _store.candidates(_target))
          .where((item) => item.path.endsWith('.pending'))
          .toList();
      await _store.archiveUnfinished(
        file: _target,
        reviewed: unfinished,
        authenticatedTarget: version,
        userAuthorized: true,
        isCurrent: () => true,
      );
      expect(await backup.readAsBytes(), _snapshot(256));
      expect((await _store.inventory(_target)).count, 1);
      await _store.update(
        file: _target,
        encryptedContainer: _snapshot(5),
        expectedSource: version,
      );
    },
  );
}
