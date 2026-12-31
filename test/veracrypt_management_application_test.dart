@Tags(<String>['slow'])
library;

import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_import.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_diagnostics.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_models.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_service.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_source.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_transaction.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/access/veracrypt_container_access.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_crypto.dart';
import 'package:crypto/crypto.dart' show sha256;
import 'package:flutter_test/flutter_test.dart';

import 'toolbox_veracrypt_service/support.dart';

void main() {
  _registerPartialImportCleanupTest();
  _registerIdentityCaptureTest();
  _registerServiceLifecycleTest();
  _registerDirectoryDepthTest();
  _registerDirectoryAdmissionTests();
  _registerRelocationConflicts();
  _registerInterruptedRelocation();
  _registerTransactionLifecycleTest();
  _registerReplaceNameSyncTest();
  _registerImportPolicyTest();
  _registerDiagnosticsStageTest();
}

void _registerPartialImportCleanupTest() {
  test(
    'partial import preserves its primary error and closes every source',
    () async {
      final fixture = await _ManagementFixture.create('partial import');
      addTearDown(fixture.dispose);
      fixture.enqueueLease();
      final handles = <_CloseObservedHandle>[];
      Future<ToolboxVeraCryptImportSource> source(
        String name,
        bool failClose,
      ) async {
        final file = File('${fixture.sourceRoot.path}/${handles.length}.bin');
        await file.writeAsBytes([42]);
        final handle = _CloseObservedHandle(await file.open(), failClose);
        handles.add(handle);
        return ToolboxVeraCryptImportSource.bind(
          file: _BoundFile(file, handle),
          name: name,
        );
      }

      final sources = [
        await source('FIRST.BIN', true),
        await source('README.TXT', false),
        await source('THIRD.BIN', false),
      ];
      await fixture.service.run<void>(
        request: fixture.request,
        operation: (transaction) async {
          await expectLater(
            const ToolboxVeraCryptImportCoordinator().import(
              transaction: transaction,
              parentDirectoryCluster: transaction.volume.rootCluster,
              sources: sources,
              conflictPolicy: ToolboxVeraCryptNameConflictPolicy.fail,
            ),
            throwsA(
              isA<ToolboxVeraCryptPartialMutationException>()
                  .having((e) => e.partialResult.committed, 'committed', 1)
                  .having((e) => e.failedSourceIndex, 'failed source', 1)
                  .having(
                    (e) => e.cause,
                    'primary',
                    _fatError(ToolboxVeraCryptFat32ErrorCode.nameConflict),
                  )
                  .having((e) => e.cleanupErrors.length, 'cleanup errors', 1),
            ),
          );
          expect(handles.every((handle) => handle.closed), isTrue);
          final listing = await transaction.listDirectory(
            transaction.volume.rootCluster,
          );
          expect(
            listing.entries.map((entry) => entry.displayName),
            contains('FIRST.BIN'),
          );
          expect(
            listing.entries.map((entry) => entry.displayName),
            isNot(contains('THIRD.BIN')),
          );
        },
      );
    },
  );
}

final class _BoundFile extends Fake implements File {
  _BoundFile(this.file, this.handle);
  final File file;
  final RandomAccessFile handle;
  @override
  File get absolute => file.absolute;
  @override
  Future<RandomAccessFile> open({FileMode mode = FileMode.read}) async =>
      handle;
}

final class _CloseObservedHandle extends Fake implements RandomAccessFile {
  _CloseObservedHandle(this.delegate, this.failClose);
  final RandomAccessFile delegate;
  final bool failClose;
  bool closed = false;
  @override
  Future<int> length() => delegate.length();
  @override
  Future<Uint8List> read(int bytes) => delegate.read(bytes);
  @override
  Future<RandomAccessFile> setPosition(int position) =>
      delegate.setPosition(position);
  @override
  Future<void> close() async {
    closed = true;
    await delegate.close();
    if (failClose) throw StateError('injected source close failure');
  }
}

void _registerDiagnosticsStageTest() {
  test(
    'management diagnostics cover source, journal, write, and close stages',
    () async {
      final fixture = await _ManagementFixture.create('diagnostics stages');
      addTearDown(fixture.dispose);
      fixture.enqueueLease();
      final sink = _ManagementRecordingSink();
      final diagnostics = ToolboxVeraCryptManagementDiagnostics(
        sink: sink,
        enabled: true,
      );
      final trace = diagnostics.start('import-files');
      final source = await fixture.createSource(
        'diagnostic-source.bin',
        List<int>.generate(1024, (index) => index & 0xff),
        trace: trace,
      );

      await fixture.service.run<void>(
        request: fixture.request,
        trace: trace,
        operation: (transaction) async {
          await transaction.createFile(
            parentDirectoryCluster: transaction.volume.rootCluster,
            name: 'diagnostic-target.bin',
            source: source,
          );
        },
      );
      await source.close();
      trace.completed();

      final phases = sink.events
          .map((event) => event.data['phase'])
          .whereType<String>()
          .toSet();
      expect(
        phases,
        containsAll(<String>{
          'source_hash',
          'source_stream',
          'container_lease',
          'container_identity',
          'mutation_journal_prepare',
          'mutation_journal_committing',
          'fat32_mutation',
          'post_mutation_content_verify',
          'mutation_journal_complete',
          'writable_session',
        }),
      );
      expect(sink.events.last.message, 'operation.completed');
      final serialized = sink.events.map((event) => event.data).join();
      expect(serialized, isNot(contains(fixture.root.path)));
      expect(serialized, isNot(contains('diagnostic-source.bin')));
      expect(serialized, isNot(contains('diagnostic-target.bin')));
    },
  );
}

void _registerIdentityCaptureTest() {
  test('captures recovery identity from one lease and closes it', () async {
    final fixture = await _ManagementFixture.create('identity capture');
    addTearDown(fixture.dispose);
    final lease = fixture.enqueueLease();

    final identity = await fixture.service.captureIdentity(
      fixture.request.containerPath,
    );

    expect(identity.volumeSerial, 'fedcba981234abcd');
    expect(identity.fileId, _FakeStableLease.fileId);
    expect(identity.originalLength, fixture.container.length);
    expect(identity.headerFingerprint, hasLength(64));
    expect(lease.closeCount, 1);
    expect(fixture.sessions, isEmpty);
  });
}

void _registerServiceLifecycleTest() {
  test(
    'management service binds one lease and blocks pending identity',
    () async {
      final fixture = await _ManagementFixture.create('service lifecycle');
      addTearDown(fixture.dispose);
      final firstLease = fixture.enqueueLease();

      final names = await fixture.service.run<List<String>>(
        request: fixture.request,
        operation: (transaction) async =>
            (await transaction.listDirectory(transaction.volume.rootCluster))
                .entries
                .map((entry) => entry.displayName)
                .toList(),
      );

      expect(names, containsAll(<String>['README.TXT', 'DOCS']));
      expect(fixture.openedLeases.single, same(firstLease));
      expect(firstLease.closeCount, 1);
      expect(fixture.sessions.single.isClosed, isTrue);

      await fixture.addPendingJournal();
      final pendingLease = fixture.enqueueLease();
      final openerCount = fixture.openedLeases.length;
      await expectLater(
        fixture.service.run<void>(
          request: fixture.request,
          operation: (_) async {},
        ),
        throwsA(
          isA<ToolboxVeraCryptPendingMutationException>().having(
            (error) => error.operationCount,
            'operationCount',
            1,
          ),
        ),
      );
      expect(fixture.openedLeases, hasLength(openerCount));
      expect(pendingLease.closeCount, 1);
    },
  );
}

Uint8List _deepTree() {
  final bytes = Uint8List(128 * veraCryptTestFat32BytesPerSector)
    ..setAll(0, veraCryptTestSyntheticFat32DataAreaWithFiles())
    ..[32] = 128;
  // Clusters 2 through 5 hold the original fixture. Append a depth-63 branch.
  var parent = veraCryptTestFat32RootCluster;
  for (var cluster = 6; cluster <= 68; cluster++) {
    veraCryptTestWriteShortDirEntry(
      bytes,
      veraCryptTestClusterToOffset(parent) + 64,
      'D',
      '',
      0x10,
      cluster,
      0,
    );
    veraCryptTestSetFat32Entry(bytes, cluster, 0x0fffffff);
    final offset = veraCryptTestClusterToOffset(cluster);
    veraCryptTestWriteDotDotEntry(bytes, offset, cluster, true);
    veraCryptTestWriteDotDotEntry(bytes, offset + 32, parent, false);
    parent = cluster;
  }
  const fat =
      veraCryptTestFat32ReservedSectors * veraCryptTestFat32BytesPerSector;
  const mirror = fat + veraCryptTestFat32BytesPerSector;
  bytes.setRange(mirror, mirror + veraCryptTestFat32BytesPerSector, bytes, fat);
  return bytes;
}

void _registerDirectoryDepthTest() {
  test('create and subtree moves cannot make the volume unindexable', () async {
    final fixture = await _ManagementFixture.create(
      'depth',
      dataArea: _deepTree(),
    );
    addTearDown(fixture.dispose);
    fixture.enqueueLease();
    await fixture.service.run<void>(
      request: fixture.request,
      operation: (transaction) async {
        final leaf = await transaction.createDirectory(
          parentDirectoryCluster: 68,
          name: 'LEAF',
        );
        await transaction.createDirectory(
          parentDirectoryCluster: 4,
          name: 'SUB',
        );
        final index = await ToolboxVeraCryptDirectoryIndex.build(
          volume: transaction.volume,
        );
        expect(
          index.directoryByCluster(leaf.entry!.firstCluster)!.pathSegments,
          hasLength(64),
        );
        final before = sha256.convert(fixture.container);
        final tooDeep = throwsA(
          _fatError(ToolboxVeraCryptFat32ErrorCode.directoryTooLarge),
        );
        await expectLater(
          transaction.createDirectory(
            parentDirectoryCluster: leaf.entry!.firstCluster,
            name: 'OVER',
          ),
          tooDeep,
        );
        await expectLater(
          transaction.moveEntry(
            entry: index.find(['DOCS'])!,
            targetDirectoryCluster: 68,
          ),
          tooDeep,
        );
        expect(sha256.convert(fixture.container), before);
        expect(await fixture.journalStore.list(), isEmpty);
      },
    );
    fixture.enqueueLease();
    await fixture.service.run<void>(
      request: fixture.request,
      operation: (transaction) async {
        final reopened = await ToolboxVeraCryptDirectoryIndex.build(
          volume: transaction.volume,
        );
        expect(reopened.find([...List.filled(63, 'D'), 'LEAF']), isNotNull);
        expect(reopened.find(['DOCS', 'SUB']), isNotNull);
      },
    );
  });
}

void _registerDirectoryAdmissionTests() {
  test(
    'directory name and short alias conflicts leave no pending mutation',
    () async {
      final fixture = await _ManagementFixture.create('directory admission');
      addTearDown(fixture.dispose);
      Future<String> create(String name) {
        fixture.enqueueLease();
        return fixture.service.run<String>(
          request: fixture.request,
          operation: (transaction) async {
            final result = await transaction.createDirectory(
              parentDirectoryCluster: transaction.volume.rootCluster,
              name: name,
            );
            return result.entry!.name;
          },
        );
      }

      await create('Reports');
      final alias = await create('Quarterly Reports');
      expect(alias, isNot('Quarterly Reports'));
      final before = sha256.convert(fixture.container);
      for (final name in ['Reports', 'rEpOrTs', alias.toLowerCase()]) {
        await expectLater(
          create(name),
          throwsA(_fatError(ToolboxVeraCryptFat32ErrorCode.nameConflict)),
        );
        expect(sha256.convert(fixture.container), before);
        expect(await fixture.journalStore.list(), isEmpty);
      }
      await create('Other');
      expect(await fixture.journalStore.list(), isEmpty);
    },
  );

  test(
    'identity failure after creating a directory retains the journal',
    () async {
      final fixture = await _ManagementFixture.create('directory verification');
      addTearDown(fixture.dispose);
      final before = sha256.convert(fixture.container);
      fixture.enqueueLease().failVerification = true;
      await expectLater(
        fixture.service.run<void>(
          request: fixture.request,
          operation: (transaction) async {
            await transaction.createDirectory(
              parentDirectoryCluster: transaction.volume.rootCluster,
              name: 'Reports',
            );
          },
        ),
        throwsA(isA<ToolboxVeraCryptPartialMutationException>()),
      );
      expect(sha256.convert(fixture.container), isNot(before));
      expect(
        (await fixture.journalStore.list()).single.status,
        ToolboxVeraCryptMutationStatus.verificationRequired,
      );
      fixture.enqueueLease();
      await expectLater(
        fixture.service.run<void>(
          request: fixture.request,
          operation: (_) async {},
        ),
        throwsA(isA<ToolboxVeraCryptPendingMutationException>()),
      );
    },
  );
}

void _registerRelocationConflicts() {
  for (final move in [false, true]) {
    test(
      'name and alias collisions do not block management after ${move ? 'move' : 'rename'}',
      () async {
        final fixture = await _ManagementFixture.create('relocation conflicts');
        addTearDown(fixture.dispose);
        fixture.enqueueLease();
        await fixture.service.run<void>(
          request: fixture.request,
          operation: (transaction) async {
            final root = transaction.volume.rootCluster;
            final entry = (await transaction.createDirectory(
              parentDirectoryCluster: root,
              name: 'Alpha',
            )).entry!;
            final beta = (await transaction.createDirectory(
              parentDirectoryCluster: root,
              name: 'Beta',
            )).entry!;
            final target = move ? beta.firstCluster : root;
            if (move) {
              await transaction.createDirectory(
                parentDirectoryCluster: target,
                name: 'Alpha',
              );
            }
            final alias = (await transaction.createDirectory(
              parentDirectoryCluster: target,
              name: 'Long directory name',
            )).entry!.name;
            final before = sha256.convert(fixture.container);
            for (final name in [move ? null : 'Beta', alias.toLowerCase()]) {
              await expectLater(
                move
                    ? transaction.moveEntry(
                        entry: entry,
                        targetDirectoryCluster: target,
                        newName: name,
                      )
                    : transaction.renameEntry(entry: entry, newName: name!),
                throwsA(_fatError(ToolboxVeraCryptFat32ErrorCode.nameConflict)),
              );
              expect(sha256.convert(fixture.container), before);
              expect(await fixture.journalStore.list(), isEmpty);
            }
            if (!move) {
              final result = await transaction.renameEntry(
                entry: entry,
                newName: 'ALPHA',
              );
              expect(result.committed, isTrue);
            }
          },
        );
        fixture.enqueueLease();
        await fixture.service.run<void>(
          request: fixture.request,
          operation: (transaction) async {
            await transaction.createDirectory(
              parentDirectoryCluster: transaction.volume.rootCluster,
              name: 'Gamma',
            );
          },
        );
        expect(await fixture.journalStore.list(), isEmpty);
      },
    );
  }
}

void _registerInterruptedRelocation() {
  for (final move in [false, true]) {
    test(
      'verification failure retains the ${move ? 'move' : 'rename'} journal',
      () async {
        final fixture = await _ManagementFixture.create(
          'relocation verification',
        );
        addTearDown(fixture.dispose);
        final before = sha256.convert(fixture.container);
        fixture.enqueueLease().failVerification = true;
        await expectLater(
          fixture.service.run<void>(
            request: fixture.request,
            operation: (transaction) async {
              final listing = await transaction.listDirectory(
                transaction.volume.rootCluster,
              );
              final entry = listing.entries.firstWhere(
                (e) => e.displayName == 'README.TXT',
              );
              if (move) {
                final target = listing.entries.firstWhere(
                  (e) => e.displayName == 'DOCS',
                );
                await transaction.moveEntry(
                  entry: entry,
                  targetDirectoryCluster: target.firstCluster,
                );
              } else {
                await transaction.renameEntry(
                  entry: entry,
                  newName: 'Renamed.txt',
                );
              }
            },
          ),
          throwsA(isA<ToolboxVeraCryptPartialMutationException>()),
        );
        expect(sha256.convert(fixture.container), isNot(before));
        final pending = (await fixture.journalStore.list()).single;
        expect(
          pending.status,
          ToolboxVeraCryptMutationStatus.verificationRequired,
        );
        expect(
          pending.kind,
          move
              ? ToolboxVeraCryptMutationKind.move
              : ToolboxVeraCryptMutationKind.rename,
        );
      },
    );
  }
}

void _registerTransactionLifecycleTest() {
  test(
    'journaled transaction completes the full management lifecycle',
    () async {
      final fixture = await _ManagementFixture.create('transaction lifecycle');
      addTearDown(fixture.dispose);
      fixture.enqueueLease();
      final initial = await fixture.createSource('initial.bin', <int>[1, 2, 3]);
      final replacement = await fixture.createSource(
        'replacement.bin',
        List<int>.generate(700, (index) => index & 0xff),
      );

      await fixture.service.run<void>(
        request: fixture.request,
        operation: (transaction) async {
          await _exerciseTransaction(
            transaction,
            initial: initial,
            replacement: replacement,
          );
        },
      );

      await initial.close();
      await replacement.close();
      expect(() => initial.readChunk(0, 1), throwsStateError);
      expect(() => replacement.readChunk(0, 1), throwsStateError);
      expect(await fixture.journalStore.list(), isEmpty);
    },
  );
}

void _registerReplaceNameSyncTest() {
  test(
    'replacing a file syncs the entry name and suffixes sibling collisions',
    () async {
      final fixture = await _ManagementFixture.create('replace name sync');
      addTearDown(fixture.dispose);
      fixture.enqueueLease();
      final original = await fixture.createSource('old-name.bin', <int>[
        1,
        2,
        3,
      ]);
      final replacement = await fixture.createSource('notes.txt', <int>[
        4,
        5,
        6,
      ]);
      final conflicting = await fixture.createSource('notes.txt', <int>[
        7,
        8,
        9,
      ]);

      await fixture.service.run<void>(
        request: fixture.request,
        operation: (transaction) async {
          final root = transaction.volume.rootCluster;
          var target = (await transaction.createFile(
            parentDirectoryCluster: root,
            name: 'old-name.bin',
            source: original,
          )).entry!;
          await transaction.createFile(
            parentDirectoryCluster: root,
            name: 'notes.txt',
            source: conflicting,
          );

          target = (await transaction.replaceFile(
            entry: target,
            source: replacement,
          )).entry!;
          expect(target.displayName, 'notes (2).txt');
          expect(await _readEntryBytes(transaction, target), <int>[4, 5, 6]);

          final listing = await transaction.listDirectory(root);
          expect(
            listing.entries.any((entry) => entry.displayName == 'old-name.bin'),
            isFalse,
          );
          expect(
            listing.entries.any(
              (entry) => entry.displayName == 'notes (2).txt',
            ),
            isTrue,
          );
          expect(
            await _readEntryBytes(
              transaction,
              _entryNamed(listing, 'notes.txt'),
            ),
            <int>[7, 8, 9],
          );
        },
      );

      await original.close();
      await replacement.close();
      await conflicting.close();
      expect(await fixture.journalStore.list(), isEmpty);
    },
  );
}

void _registerImportPolicyTest() {
  test(
    'import coordinator applies conflict policies and closes sources',
    () async {
      final fixture = await _ManagementFixture.create('import policies');
      addTearDown(fixture.dispose);
      fixture.enqueueLease();

      await fixture.service.run<void>(
        request: fixture.request,
        operation: (transaction) async {
          await _exerciseImportPolicies(fixture, transaction);
        },
      );

      expect(await fixture.journalStore.list(), isEmpty);
    },
  );
}

Future<void> _exerciseTransaction(
  ToolboxVeraCryptManagementTransaction transaction, {
  required ToolboxVeraCryptImportSource initial,
  required ToolboxVeraCryptImportSource replacement,
}) async {
  final root = transaction.volume.rootCluster;
  final sourceDirectory = (await transaction.createDirectory(
    parentDirectoryCluster: root,
    name: 'SOURCE',
  )).entry!;
  final targetDirectory = (await transaction.createDirectory(
    parentDirectoryCluster: root,
    name: 'TARGET',
  )).entry!;
  var file = (await transaction.createFile(
    parentDirectoryCluster: sourceDirectory.firstCluster,
    name: 'managed.bin',
    source: initial,
  )).entry!;
  expect(await _readEntryBytes(transaction, file), <int>[1, 2, 3]);

  file = (await transaction.renameEntry(
    entry: file,
    newName: 'renamed.bin',
  )).entry!;
  file = (await transaction.moveEntry(
    entry: file,
    targetDirectoryCluster: targetDirectory.firstCluster,
  )).entry!;
  file = (await transaction.replaceFile(
    entry: file,
    source: replacement,
  )).entry!;
  expect(file.displayName, 'replacement.bin');
  expect(
    await _readEntryBytes(transaction, file),
    List<int>.generate(700, (index) => index & 0xff),
  );
  final targetListing = await transaction.listDirectory(
    targetDirectory.firstCluster,
  );
  expect(
    targetListing.entries.any(
      (entry) => entry.displayName == 'replacement.bin',
    ),
    isTrue,
  );
  expect(
    targetListing.entries.any((entry) => entry.displayName == 'renamed.bin'),
    isFalse,
  );
  await _createNestedContent(transaction, targetDirectory.firstCluster);
  await transaction.deleteEntry(entry: targetDirectory, recursive: true);
  await transaction.deleteEntry(entry: sourceDirectory, recursive: true);

  final rootEntries = (await transaction.listDirectory(root)).entries;
  expect(rootEntries.any((entry) => entry.displayName == 'SOURCE'), isFalse);
  expect(rootEntries.any((entry) => entry.displayName == 'TARGET'), isFalse);
}

Future<void> _createNestedContent(
  ToolboxVeraCryptManagementTransaction transaction,
  int parentCluster,
) async {
  final nested = (await transaction.createDirectory(
    parentDirectoryCluster: parentCluster,
    name: 'NESTED',
  )).entry!;
  final directory = await Directory.systemTemp.createTemp('cvt-vc-nested-');
  try {
    final file = File('${directory.path}${Platform.pathSeparator}child.txt');
    await file.writeAsBytes(<int>[9, 8, 7], flush: true);
    final source = await ToolboxVeraCryptImportSource.bind(
      file: file,
      name: 'child.txt',
    );
    try {
      await transaction.createFile(
        parentDirectoryCluster: nested.firstCluster,
        name: source.name,
        source: source,
      );
    } finally {
      await source.close();
    }
  } finally {
    await directory.delete(recursive: true);
  }
}

Future<List<int>> _readEntryBytes(
  ToolboxVeraCryptManagementTransaction transaction,
  ToolboxVeraCryptFat32Entry entry,
) async {
  return (await transaction.volume.readFile(entry: entry)).bytes;
}

Future<void> _exerciseImportPolicies(
  _ManagementFixture fixture,
  ToolboxVeraCryptManagementTransaction transaction,
) async {
  final coordinator = ToolboxVeraCryptImportCoordinator();
  final root = transaction.volume.rootCluster;
  const longName = 'Example long report.txt';
  final first = await fixture.createSource(longName, [7]);
  await coordinator.import(
    transaction: transaction,
    parentDirectoryCluster: root,
    sources: [first],
    conflictPolicy: ToolboxVeraCryptNameConflictPolicy.fail,
  );
  final original = _entryNamed(await transaction.listDirectory(root), longName);
  final alias = original.name;
  expect(alias, isNot(longName));
  Future<ToolboxVeraCryptManagementResult> collide(
    ToolboxVeraCryptNameConflictPolicy policy,
  ) async => coordinator.import(
    transaction: transaction,
    parentDirectoryCluster: root,
    sources: [
      await fixture.createSource(alias, [8]),
    ],
    conflictPolicy: policy,
  );
  expect((await collide(ToolboxVeraCryptNameConflictPolicy.skip)).skipped, 1);
  await expectLater(
    collide(ToolboxVeraCryptNameConflictPolicy.replace),
    throwsA(_fatError(ToolboxVeraCryptFat32ErrorCode.nameConflict)),
  );
  expect(
    (await collide(ToolboxVeraCryptNameConflictPolicy.keepBoth)).committed,
    1,
  );
  expect(await _readEntryBytes(transaction, original), [7]);

  final fail = await fixture.createSource('README.TXT', <int>[0xfa]);
  await expectLater(
    coordinator.import(
      transaction: transaction,
      parentDirectoryCluster: root,
      sources: <ToolboxVeraCryptImportSource>[fail],
      conflictPolicy: ToolboxVeraCryptNameConflictPolicy.fail,
    ),
    throwsA(_fatError(ToolboxVeraCryptFat32ErrorCode.nameConflict)),
  );
  _expectSourceClosed(fail);

  final skip = await fixture.createSource('README.TXT', <int>[0xfb]);
  final skipped = await coordinator.import(
    transaction: transaction,
    parentDirectoryCluster: root,
    sources: <ToolboxVeraCryptImportSource>[skip],
    conflictPolicy: ToolboxVeraCryptNameConflictPolicy.skip,
  );
  expect((skipped.committed, skipped.skipped), (0, 1));
  _expectSourceClosed(skip);
  final unchanged = _entryNamed(
    await transaction.listDirectory(root),
    'README.TXT',
  );
  expect(
    await _readEntryBytes(transaction, unchanged),
    veraCryptTestSyntheticFat32FilePayload(),
  );

  await _exerciseReplacingImport(fixture, coordinator, transaction, root);
  await _exerciseKeepBothAndDirectories(
    fixture,
    coordinator,
    transaction,
    root,
  );
}

Future<void> _exerciseReplacingImport(
  _ManagementFixture fixture,
  ToolboxVeraCryptImportCoordinator coordinator,
  ToolboxVeraCryptManagementTransaction transaction,
  int root,
) async {
  final replacement = await fixture.createSource('README.TXT', <int>[
    0x10,
    0x20,
    0x30,
  ]);
  final result = await coordinator.import(
    transaction: transaction,
    parentDirectoryCluster: root,
    sources: <ToolboxVeraCryptImportSource>[replacement],
    conflictPolicy: ToolboxVeraCryptNameConflictPolicy.replace,
  );
  expect((result.committed, result.skipped), (1, 0));
  _expectSourceClosed(replacement);
  final readme = _entryNamed(
    await transaction.listDirectory(root),
    'README.TXT',
  );
  expect(await _readEntryBytes(transaction, readme), <int>[0x10, 0x20, 0x30]);
}

Future<void> _exerciseKeepBothAndDirectories(
  _ManagementFixture fixture,
  ToolboxVeraCryptImportCoordinator coordinator,
  ToolboxVeraCryptManagementTransaction transaction,
  int root,
) async {
  final keepBoth = await fixture.createSource('README.TXT', <int>[0x44]);
  final result = await coordinator.import(
    transaction: transaction,
    parentDirectoryCluster: root,
    sources: <ToolboxVeraCryptImportSource>[keepBoth],
    conflictPolicy: ToolboxVeraCryptNameConflictPolicy.keepBoth,
    relativeDirectories: const <List<String>>[
      <String>['EMPTY'],
      <String>['PARENT', 'CHILD'],
    ],
  );
  expect(result.committed, 4);
  _expectSourceClosed(keepBoth);
  final rootListing = await transaction.listDirectory(root);
  expect(
    rootListing.entries.map((entry) => entry.displayName),
    contains('README (2).TXT'),
  );
  final copy = _entryNamed(rootListing, 'README (2).TXT');
  expect(await _readEntryBytes(transaction, copy), <int>[0x44]);
  final empty = _entryNamed(rootListing, 'EMPTY');
  expect(
    (await transaction.listDirectory(empty.firstCluster)).entries,
    isEmpty,
  );
  final parent = _entryNamed(rootListing, 'PARENT');
  final child = _entryNamed(
    await transaction.listDirectory(parent.firstCluster),
    'CHILD',
  );
  expect(
    (await transaction.listDirectory(child.firstCluster)).entries,
    isEmpty,
  );
}

ToolboxVeraCryptFat32Entry _entryNamed(
  ToolboxVeraCryptFat32DirectoryResult listing,
  String name,
) => listing.entries.singleWhere((entry) => entry.displayName == name);

Matcher _fatError(ToolboxVeraCryptFat32ErrorCode code) =>
    isA<ToolboxVeraCryptFat32Exception>().having(
      (error) => error.code,
      'code',
      code,
    );

void _expectSourceClosed(ToolboxVeraCryptImportSource source) {
  expect(() => source.readChunk(0, 0), throwsStateError);
}

final class _ManagementFixture {
  _ManagementFixture({
    required this.root,
    required this.sourceRoot,
    required this.container,
    required this.cryptoService,
    required this.journalStore,
    required this.request,
  }) {
    service = ToolboxVeraCryptManagementService(
      leaseOpener: _openLease,
      sessionOpener: _openSession,
      journalStore: journalStore,
    );
  }

  final Directory root;
  final Directory sourceRoot;
  final Uint8List container;
  final ToolboxVeraCryptService cryptoService;
  final ToolboxVeraCryptMutationJournalStore journalStore;
  final ToolboxVeraCryptManagementRequest request;
  late final ToolboxVeraCryptManagementService service;
  final List<_FakeStableLease> leases = <_FakeStableLease>[];
  final List<VeraCryptContainerAccessLease> openedLeases =
      <VeraCryptContainerAccessLease>[];
  final List<ToolboxVeraCryptUnlockedSession> sessions =
      <ToolboxVeraCryptUnlockedSession>[];

  static Future<_ManagementFixture> create(
    String password, {
    Uint8List? dataArea,
  }) async {
    final root = await Directory.systemTemp.createTemp('cvt-vc-management-');
    final sourceRoot = Directory(
      '${root.path}${Platform.pathSeparator}sources',
    );
    final journalRoot = Directory(
      '${root.path}${Platform.pathSeparator}journal',
    );
    await sourceRoot.create();
    final cryptoService = ToolboxVeraCryptService();
    final credential = veraCryptTestCredential(password);
    final container = cryptoService.buildSyntheticAesXtsContainerForTesting(
      credential: credential,
      kdf: ToolboxVeraCryptKdf.pbkdf2Sha512,
      plaintextDataArea:
          dataArea ?? veraCryptTestSyntheticFat32DataAreaWithFiles(),
      pim: 1,
    );
    return _ManagementFixture(
      root: root,
      sourceRoot: sourceRoot,
      container: container,
      cryptoService: cryptoService,
      journalStore: ToolboxVeraCryptMutationJournalStore(
        rootDirectoryProvider: () async => journalRoot,
      ),
      request: ToolboxVeraCryptManagementRequest(
        containerPath: '${root.path}${Platform.pathSeparator}container.hc',
        credential: credential,
        pim: 1,
        keyFile: null,
        volumeTarget: ToolboxVeraCryptVolumeTarget.normal,
      ),
    );
  }

  _FakeStableLease enqueueLease() {
    final lease = _FakeStableLease(container);
    leases.add(lease);
    return lease;
  }

  Future<VeraCryptContainerAccessLease> _openLease(String path) async {
    final lease = leases.firstWhere((candidate) => !candidate.wasOpened);
    lease.wasOpened = true;
    return lease;
  }

  Future<ToolboxVeraCryptSessionOpenResult> _openSession(
    ToolboxVeraCryptManagementOpenRequest open,
  ) async {
    openedLeases.add(open.lease);
    final result = cryptoService.openWritableSessionFromBytesForTesting(
      containerBytes: container,
      credential: open.credential,
      pim: open.pim,
      keyFile: open.keyFile,
      volumeTarget: open.volumeTarget,
    );
    sessions.add(result.session!);
    return result;
  }

  Future<ToolboxVeraCryptImportSource> createSource(
    String name,
    List<int> bytes, {
    ToolboxVeraCryptManagementTrace? trace,
  }) async {
    final file = File(
      '${sourceRoot.path}${Platform.pathSeparator}${leases.length}-${DateTime.now().microsecondsSinceEpoch}-$name',
    );
    await file.writeAsBytes(bytes, flush: true);
    return ToolboxVeraCryptImportSource.bind(
      file: file,
      name: name,
      trace: trace,
    );
  }

  Future<void> addPendingJournal() {
    final headerLength =
        container.length < ToolboxVeraCryptManagementService.identityHeaderBytes
        ? container.length
        : ToolboxVeraCryptManagementService.identityHeaderBytes;
    return journalStore
        .begin(
          identity: ToolboxVeraCryptContainerIdentity(
            volumeSerial: 'fedcba981234abcd',
            fileId: _FakeStableLease.fileId,
            originalLength: container.length,
            headerFingerprint: sha256
                .convert(container.sublist(0, headerLength))
                .toString(),
          ),
          kind: ToolboxVeraCryptMutationKind.create,
          parentDirectoryCluster: 2,
        )
        .then<void>((_) {});
  }

  Future<void> dispose() async {
    for (final lease in leases) {
      await lease.close();
    }
    for (final session in sessions) {
      await session.close();
    }
    if (await root.exists()) {
      await root.delete(recursive: true);
    }
  }
}

final class _ManagementRecordingSink implements ToolboxVeraCryptDiagnosticSink {
  final List<_ManagementRecordedEvent> events = <_ManagementRecordedEvent>[];

  @override
  void write({
    required ToolboxVeraCryptDiagnosticLevel level,
    required String message,
    required Map<String, Object?> data,
  }) {
    events.add(_ManagementRecordedEvent(message: message, data: data));
  }
}

final class _ManagementRecordedEvent {
  const _ManagementRecordedEvent({required this.message, required this.data});

  final String message;
  final Map<String, Object?> data;
}

final class _FakeStableLease implements VeraCryptContainerAccessLease {
  _FakeStableLease(this.bytes);

  static const String fileId = '00112233445566778899aabbccddeeff';

  final Uint8List bytes;
  bool wasOpened = false;
  bool failVerification = false;
  bool _closed = false;
  int closeCount = 0;

  @override
  String get absolutePath => r'C:\test\container.hc';

  @override
  VeraCryptContainerIdentity get identity => const VeraCryptContainerIdentity(
    volumeSerial: 'fedcba981234abcd',
    fileIndex: fileId,
  );

  @override
  bool get isClosed => _closed;

  @override
  Future<int> length() async {
    _ensureOpen();
    return bytes.length;
  }

  @override
  Future<Uint8List> readAt(int offset, int length) async {
    _ensureRange(offset, length);
    return Uint8List.fromList(bytes.sublist(offset, offset + length));
  }

  @override
  Future<void> writeAt(int offset, Uint8List value) async {
    _ensureRange(offset, value.length);
    bytes.setRange(offset, offset + value.length, value);
  }

  @override
  Future<void> flush() async => _ensureOpen();

  @override
  Future<VeraCryptContainerAccessState> captureState() async {
    _ensureOpen();
    return VeraCryptContainerAccessState(
      identity: identity,
      length: bytes.length,
      modifiedMicrosUtc: 1,
    );
  }

  @override
  Future<VeraCryptContainerIdentity> verifyIdentity() async {
    _ensureOpen();
    if (failVerification) throw StateError('Injected verification failure');
    return identity;
  }

  @override
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    closeCount += 1;
  }

  void _ensureRange(int offset, int length) {
    _ensureOpen();
    if (offset < 0 || length < 0 || offset + length > bytes.length) {
      throw RangeError('fake lease range');
    }
  }

  void _ensureOpen() {
    if (_closed) throw StateError('fake lease is closed');
  }
}
