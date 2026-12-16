@Tags(<String>['slow'])
library;

import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_recovery.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  test('recovery clear rechecks generation and verification inside the write queue', () async {
    final fixture = await _RecoveryFixture.create();
    addTearDown(fixture.dispose);
    final original = await fixture.begin(identity: _identity());
    final changed = await fixture.store.update(
      original.operationId,
      status: ToolboxVeraCryptMutationStatus.committing,
    );
    await expectLater(
      fixture.store.completeVerifiedRecovery(
        original,
        verificationStillValid: () async => true,
      ),
      throwsStateError,
    );
    await expectLater(
      fixture.store.completeVerifiedRecovery(
        changed,
        verificationStillValid: () async => false,
      ),
      throwsStateError,
    );
    final retained = (await fixture.store.list()).single;
    expect(retained.generation, changed.generation);
  });
  _registerPendingQueryTests();
  _registerConfirmationTests();
  _registerRetainedFailureTests();
}

void _registerPendingQueryTests() {
  test(
    'lists only exact identity matches and reports damaged journals',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final matching = await fixture.begin(identity: _identity());
      await fixture.begin(identity: _identity(originalLength: 9000));
      final damaged = await fixture.begin(identity: _identity());
      for (final slot in await fixture.slotFiles(damaged.operationId)) {
        await slot.writeAsString('{damaged', flush: true);
      }

      final query = await fixture.recovery.listPending(_identity());

      expect(query.pending.map((record) => record.operationId), <String>[
        matching.operationId,
      ]);
      expect(query.hasUninspectableJournals, isTrue);
      expect(
        query.journalIssues,
        contains(
          isA<ToolboxVeraCryptMutationJournalIssue>()
              .having(
                (issue) => issue.operationId,
                'operationId',
                damaged.operationId,
              )
              .having(
                (issue) => issue.kind,
                'kind',
                ToolboxVeraCryptMutationJournalIssueKind.damaged,
              ),
        ),
      );
      expect(
        await fixture.operationDirectory(damaged.operationId).exists(),
        isTrue,
      );
    },
  );
}

void _registerConfirmationTests() {
  test(
    'does not advance or clear without explicit read-only verification',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final prepared = await fixture.begin(identity: _identity());

      final result = await fixture.recovery.confirmVerifiedAndClear(
        identity: _identity(),
        operationIds: <String>[prepared.operationId],
        verification: ToolboxVeraCryptReadOnlyVerification.notCompleted,
      );

      expect(result.cleared, 0);
      expect(result.retained, 1);
      expect(
        result.items.single.disposition,
        ToolboxVeraCryptRecoveryDisposition.retainedVerificationNotCompleted,
      );
      final retained = (await fixture.store.list()).single;
      expect(retained.status, ToolboxVeraCryptMutationStatus.prepared);
      expect(retained.generation, 1);
    },
  );

  test(
    'advances mixed pending states in order and clears them as one batch',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final prepared = await fixture.begin(identity: _identity());
      final committingStart = await fixture.begin(identity: _identity());
      final committing = await fixture.store.update(
        committingStart.operationId,
        status: ToolboxVeraCryptMutationStatus.committing,
      );
      final verifyingStart = await fixture.begin(identity: _identity());
      await fixture.store.update(
        verifyingStart.operationId,
        status: ToolboxVeraCryptMutationStatus.committing,
      );
      final verifying = await fixture.store.update(
        verifyingStart.operationId,
        status: ToolboxVeraCryptMutationStatus.verificationRequired,
      );

      final result = await fixture.recovery.confirmVerifiedAndClear(
        identity: _identity(),
        operationIds: <String>[
          prepared.operationId,
          committing.operationId,
          verifying.operationId,
        ],
        verification: ToolboxVeraCryptReadOnlyVerification.forTesting(),
      );

      expect(result.cleared, 3);
      expect(result.retained, 0);
      expect(result.items, everyElement(_wasCleared));
      expect(await fixture.store.list(), isEmpty);
    },
  );
}

void _registerRetainedFailureTests() {
  _registerDamagedJournalRetentionTest();
  _registerUnsafeSlotRetentionTest();
  _registerIdentityMismatchRetentionTest();
  _registerUnsafePreflightRetentionTest();
}

void _registerDamagedJournalRetentionTest() {
  test(
    'retains and types a selected damaged journal while clearing siblings',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final healthy = await fixture.begin(identity: _identity());
      final damaged = await fixture.begin(identity: _identity());
      for (final slot in await fixture.slotFiles(damaged.operationId)) {
        await slot.writeAsString('not-json', flush: true);
      }

      final result = await fixture.recovery.confirmVerifiedAndClear(
        identity: _identity(),
        operationIds: <String>[healthy.operationId, damaged.operationId],
        verification: ToolboxVeraCryptReadOnlyVerification.forTesting(),
      );

      expect(result.cleared, 1);
      expect(result.retained, 1);
      expect(
        result.items.last.disposition,
        ToolboxVeraCryptRecoveryDisposition.retainedDamagedJournal,
      );
      expect(
        await fixture.operationDirectory(healthy.operationId).exists(),
        isFalse,
      );
      expect(
        await fixture.operationDirectory(damaged.operationId).exists(),
        isTrue,
      );
    },
  );
}

void _registerUnsafeSlotRetentionTest() {
  test('retains and reports an unsafe slot without following it', () async {
    final fixture = await _RecoveryFixture.create();
    addTearDown(fixture.dispose);
    final pending = await fixture.begin(identity: _identity());
    final slot = (await fixture.slotFiles(pending.operationId)).single;
    await slot.delete();
    await Directory(slot.path).create();

    final result = await fixture.recovery.confirmVerifiedAndClear(
      identity: _identity(),
      operationIds: <String>[pending.operationId],
      verification: ToolboxVeraCryptReadOnlyVerification.forTesting(),
    );

    expect(result.cleared, 0);
    expect(result.retained, 1);
    expect(
      result.items.single.disposition,
      ToolboxVeraCryptRecoveryDisposition.retainedUnsafeJournal,
    );
    expect(
      await fixture.operationDirectory(pending.operationId).exists(),
      isTrue,
    );
  });
}

void _registerIdentityMismatchRetentionTest() {
  test(
    'identity mismatch is typed and cannot clear another container record',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final other = await fixture.begin(
        identity: _identity(originalLength: 9000),
      );

      final result = await fixture.recovery.confirmVerifiedAndClear(
        identity: _identity(),
        operationIds: <String>[other.operationId],
        verification: ToolboxVeraCryptReadOnlyVerification.forTesting(),
      );

      expect(result.cleared, 0);
      expect(result.retained, 1);
      expect(
        result.items.single.disposition,
        ToolboxVeraCryptRecoveryDisposition.retainedIdentityMismatch,
      );
      expect(
        await fixture.operationDirectory(other.operationId).exists(),
        isTrue,
      );
    },
  );
}

void _registerUnsafePreflightRetentionTest() {
  test(
    'complete preflight failure remains visible as an unsafe record',
    () async {
      final fixture = await _RecoveryFixture.create();
      addTearDown(fixture.dispose);
      final pending = await fixture.begin(identity: _identity());
      final unexpected = File(
        path.join(
          fixture.operationDirectory(pending.operationId).path,
          'unexpected-entry',
        ),
      );
      await unexpected.writeAsString('retain entire journal', flush: true);

      final result = await fixture.recovery.confirmVerifiedAndClear(
        identity: _identity(),
        operationIds: <String>[pending.operationId],
        verification: ToolboxVeraCryptReadOnlyVerification.forTesting(),
      );

      expect(result.cleared, 0);
      expect(result.retained, 1);
      expect(
        result.items.single.disposition,
        ToolboxVeraCryptRecoveryDisposition.retainedUnsafeJournal,
      );
      expect(
        await fixture.operationDirectory(pending.operationId).exists(),
        isTrue,
      );
      expect(
        (await fixture.store.list()).single.status,
        ToolboxVeraCryptMutationStatus.prepared,
      );
    },
  );
}

final Matcher _wasCleared = isA<ToolboxVeraCryptRecoveryItemResult>().having(
  (item) => item.disposition,
  'disposition',
  ToolboxVeraCryptRecoveryDisposition.cleared,
);

ToolboxVeraCryptContainerIdentity _identity({int originalLength = 8192}) {
  return ToolboxVeraCryptContainerIdentity(
    volumeSerial: 'fedcba981234abcd',
    fileId: '00112233445566778899aabbccddeeff',
    originalLength: originalLength,
    headerFingerprint: 'a' * 64,
  );
}

final class _RecoveryFixture {
  _RecoveryFixture({
    required this.root,
    required this.store,
    required this.recovery,
  });

  final Directory root;
  final ToolboxVeraCryptMutationJournalStore store;
  final ToolboxVeraCryptManagementRecovery recovery;

  static Future<_RecoveryFixture> create() async {
    final root = await Directory.systemTemp.createTemp('vc_recovery_');
    final store = ToolboxVeraCryptMutationJournalStore(
      rootDirectoryProvider: () async => root,
    );
    return _RecoveryFixture(
      root: root,
      store: store,
      recovery: ToolboxVeraCryptManagementRecovery(store),
    );
  }

  Future<ToolboxVeraCryptMutationJournalEntry> begin({
    required ToolboxVeraCryptContainerIdentity identity,
  }) {
    return store.begin(
      identity: identity,
      kind: ToolboxVeraCryptMutationKind.replace,
      parentDirectoryCluster: 2,
      oldEntryOffsets: const <int>[1024],
      newEntryOffsets: const <int>[1024],
      firstCluster: 7,
      contentLength: 32,
      contentSha256: 'b' * 64,
    );
  }

  Directory operationDirectory(String operationId) {
    return Directory(path.join(root.path, operationId));
  }

  Future<List<File>> slotFiles(String operationId) {
    return operationDirectory(operationId)
        .list(followLinks: false)
        .where((entity) => entity is File)
        .cast<File>()
        .toList();
  }

  Future<void> dispose() async {
    if (await FileSystemEntity.type(root.path, followLinks: false) ==
        FileSystemEntityType.directory) {
      await root.delete(recursive: true);
    }
  }
}
