@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_models.dart';
import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_mutation_journal_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  _registerGenerationRecoveryTests();
  _registerIdentityAndPrivacyTests();
  _registerLifecycleTests();
  _registerConcurrencyTests();
  _registerIdentitySchemaTests();
  _registerValidationTests();
}

void _registerIdentitySchemaTests() {
  test('identity preserves a canonical 64-bit volume serial string', () {
    final identity = _identity();
    final json = identity.toJson();

    expect(json['volumeSerial'], 'fedcba981234abcd');
    expect(ToolboxVeraCryptContainerIdentity.fromJson(json), identity);
    expect(
      () => ToolboxVeraCryptContainerIdentity.fromJson(<String, Object?>{
        ...json,
        'volumeSerial': 0x1234abcd,
      }),
      throwsFormatException,
    );
    expect(
      () => ToolboxVeraCryptContainerIdentity.fromJson(<String, Object?>{
        ...json,
        'volumeSerial': 'FEDCBA981234ABCD',
      }),
      throwsFormatException,
    );
  });
}

void _registerGenerationRecoveryTests() {
  test('selects the newest valid generation', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();
    final committing = await fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.committing,
      newEntryOffsets: const <int>[4096],
    );
    final verifying = await fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.verificationRequired,
      firstCluster: 17,
    );

    final records = await fixture.reopen().list();

    expect(committing.generation, 2);
    expect(verifying.generation, 3);
    expect(records, hasLength(1));
    expect(records.single.generation, 3);
    expect(
      records.single.status,
      ToolboxVeraCryptMutationStatus.verificationRequired,
    );
    expect(records.single.newEntryOffsets, const <int>[4096]);
  });

  test('recovers the older slot when the newest slot is corrupted', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();
    await fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.committing,
    );
    final slots = await fixture.slotFiles(prepared.operationId);
    final newest = await _newestSlot(slots);
    await newest.writeAsString('{broken json', flush: true);

    final records = await fixture.reopen().list();

    expect(records, hasLength(1));
    expect(records.single.generation, 1);
    expect(records.single.status, ToolboxVeraCryptMutationStatus.prepared);
    expect(await newest.exists(), isTrue);
  });

  test('retains a record directory when both slots are damaged', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();
    final operationDirectory = fixture.operationDirectory(prepared.operationId);
    for (final slot in await fixture.slotFiles(prepared.operationId)) {
      await slot.writeAsBytes(<int>[0xff, 0xfe, 0xfd], flush: true);
    }

    expect(await fixture.reopen().list(), isEmpty);
    expect(await operationDirectory.exists(), isTrue);
  });
}

void _registerIdentityAndPrivacyTests() {
  test(
    'findByIdentity requires every stable identity component to match',
    () async {
      final fixture = await _JournalFixture.create();
      addTearDown(fixture.dispose);
      final first = await fixture.begin(identity: _identity());
      await fixture.begin(
        identity: _identity(originalLength: 8193),
        kind: ToolboxVeraCryptMutationKind.delete,
      );

      final matches = await fixture.store.findByIdentity(_identity());

      expect(matches.map((record) => record.operationId), <String>[
        first.operationId,
      ]);
      expect(
        await fixture.store.findByIdentity(
          _identity(headerFingerprint: 'b' * 64),
        ),
        isEmpty,
      );
    },
  );

  test(
    'journal bytes contain no path, password, keyfile, or entry name',
    () async {
      final fixture = await _JournalFixture.create(
        prefix: 'vc_journal_private_root_',
      );
      addTearDown(fixture.dispose);
      await fixture.begin(
        kind: ToolboxVeraCryptMutationKind.replace,
        oldEntryOffsets: const <int>[1024, 1056],
        newEntryOffsets: const <int>[2048, 2080],
        contentLength: 47,
        contentSha256: 'c' * 64,
      );
      final persisted = StringBuffer();
      await for (final entity in fixture.root.list(recursive: true)) {
        if (entity is File) {
          persisted.write(await entity.readAsString());
        }
      }

      final bytes = persisted.toString();
      expect(bytes, isNot(contains(r'C:\Users\alice\private-container.hc')));
      expect(bytes, isNot(contains('/home/alice/imports/taxes.docx')));
      expect(bytes, isNot(contains('taxes.docx')));
      expect(bytes, isNot(contains('correct horse battery staple')));
      expect(bytes, isNot(contains('master-keyfile.bin')));
      expect(bytes, isNot(contains(fixture.root.path)));
      expect(bytes, contains('parentDirectoryCluster'));
      expect(bytes, contains('contentSha256'));
    },
  );
}

void _registerLifecycleTests() {
  test('a new store preserves unfinished records at startup', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();

    final reopened = fixture.reopen();
    final records = await reopened.list();

    expect(records.single.operationId, prepared.operationId);
    expect(
      await fixture.operationDirectory(prepared.operationId).exists(),
      isTrue,
    );
  });

  test('complete removes only an explicitly verified record', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();

    expect(
      () => fixture.store.complete(
        prepared.operationId,
        verificationSucceeded: false,
      ),
      throwsStateError,
    );
    await expectLater(
      fixture.store.complete(prepared.operationId, verificationSucceeded: true),
      throwsStateError,
    );
    expect(await fixture.store.list(), hasLength(1));

    await fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.committing,
    );
    await fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.verificationRequired,
    );
    await fixture.store.complete(
      prepared.operationId,
      verificationSucceeded: true,
    );

    expect(await fixture.store.list(), isEmpty);
    expect(
      await fixture.operationDirectory(prepared.operationId).exists(),
      isFalse,
    );
  });
}

void _registerConcurrencyTests() {
  test('serializes concurrent state changes for one operation', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();

    final committing = fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.committing,
    );
    final verifying = fixture.store.update(
      prepared.operationId,
      status: ToolboxVeraCryptMutationStatus.verificationRequired,
    );
    final results = await Future.wait(<Future<Object>>[committing, verifying]);

    expect((results[0] as ToolboxVeraCryptMutationJournalEntry).generation, 2);
    expect((results[1] as ToolboxVeraCryptMutationJournalEntry).generation, 3);
    expect(
      (await fixture.store.list()).single.status,
      ToolboxVeraCryptMutationStatus.verificationRequired,
    );
  });

  test(
    'serializes concurrent begin operations without id collisions',
    () async {
      final fixture = await _JournalFixture.create();
      addTearDown(fixture.dispose);

      final records = await Future.wait(
        List<Future<ToolboxVeraCryptMutationJournalEntry>>.generate(
          24,
          (index) => fixture.store.begin(
            identity: _identity(originalLength: 8192 + index),
            kind: ToolboxVeraCryptMutationKind.create,
            parentDirectoryCluster: 2,
          ),
        ),
      );

      expect(
        records.map((record) => record.operationId).toSet(),
        hasLength(24),
      );
      expect(await fixture.store.list(), hasLength(24));
      expect(records, everyElement(_hasGeneration(1)));
    },
  );
}

void _registerValidationTests() {
  _registerContentMetadataValidationTests();
  _registerStorageSafetyValidationTests();
}

void _registerContentMetadataValidationTests() {
  test('delete journal accepts a known length without a content digest', () {
    final now = DateTime.utc(2026).microsecondsSinceEpoch;
    final entry = ToolboxVeraCryptMutationJournalEntry(
      operationId: 'A' * 22,
      generation: 1,
      identity: _identity(),
      kind: ToolboxVeraCryptMutationKind.delete,
      status: ToolboxVeraCryptMutationStatus.prepared,
      parentDirectoryCluster: 2,
      oldEntryOffsets: const <int>[1024],
      newEntryOffsets: const <int>[],
      contentLength: 47,
      createdMicrosUtc: now,
      updatedMicrosUtc: now,
    );

    expect(
      ToolboxVeraCryptMutationJournalEntry.fromJson(entry.toJson()).toJson(),
      entry.toJson(),
    );
  });

  test('content digest without a known length remains invalid', () {
    final now = DateTime.utc(2026).microsecondsSinceEpoch;
    final entry = ToolboxVeraCryptMutationJournalEntry(
      operationId: 'A' * 22,
      generation: 1,
      identity: _identity(),
      kind: ToolboxVeraCryptMutationKind.create,
      status: ToolboxVeraCryptMutationStatus.prepared,
      parentDirectoryCluster: 2,
      oldEntryOffsets: const <int>[],
      newEntryOffsets: const <int>[],
      contentSha256: 'c' * 64,
      createdMicrosUtc: now,
      updatedMicrosUtc: now,
    );

    expect(entry.validate, throwsFormatException);
  });

  test('strict decoder rejects unknown schema fields', () {
    final now = DateTime.utc(2026).microsecondsSinceEpoch;
    final entry = ToolboxVeraCryptMutationJournalEntry(
      operationId: 'A' * 22,
      generation: 1,
      identity: _identity(),
      kind: ToolboxVeraCryptMutationKind.move,
      status: ToolboxVeraCryptMutationStatus.prepared,
      parentDirectoryCluster: 2,
      oldEntryOffsets: const <int>[],
      newEntryOffsets: const <int>[],
      createdMicrosUtc: now,
      updatedMicrosUtc: now,
    );
    final json = entry.toJson()..['containerPath'] = r'C:\secret.hc';

    expect(
      () => ToolboxVeraCryptMutationJournalEntry.fromJson(json),
      throwsFormatException,
    );
  });
}

void _registerStorageSafetyValidationTests() {
  test('root symlink is rejected instead of followed', () async {
    final parent = await Directory.systemTemp.createTemp('vc_journal_link_');
    addTearDown(() => _deleteTree(parent));
    final target = Directory(path.join(parent.path, 'target'));
    final link = Link(path.join(parent.path, 'journal'));
    await target.create();
    try {
      await link.create(target.path);
    } on FileSystemException {
      return;
    }
    final store = ToolboxVeraCryptMutationJournalStore(
      rootDirectoryProvider: () async => Directory(link.path),
    );

    await expectLater(store.list(), throwsA(isA<FileSystemException>()));
    expect(await target.list().isEmpty, isTrue);
  });

  test('slot symlink is rejected without reading its target', () async {
    final fixture = await _JournalFixture.create();
    addTearDown(fixture.dispose);
    final prepared = await fixture.begin();
    final slot = (await fixture.slotFiles(prepared.operationId)).single;
    final external = File(path.join(fixture.root.path, 'external.json'));
    await external.writeAsString('do not read or delete', flush: true);
    await slot.delete();
    final link = Link(slot.path);
    try {
      await link.create(external.path);
    } on FileSystemException {
      return;
    }

    await expectLater(
      fixture.reopen().list(),
      throwsA(isA<FileSystemException>()),
    );
    expect(await external.readAsString(), 'do not read or delete');
  });
}

Matcher _hasGeneration(int generation) {
  return isA<ToolboxVeraCryptMutationJournalEntry>().having(
    (entry) => entry.generation,
    'generation',
    generation,
  );
}

ToolboxVeraCryptContainerIdentity _identity({
  int originalLength = 8192,
  String? headerFingerprint,
}) {
  return ToolboxVeraCryptContainerIdentity(
    volumeSerial: 'fedcba981234abcd',
    fileId: '00112233445566778899aabbccddeeff',
    originalLength: originalLength,
    headerFingerprint: headerFingerprint ?? 'a' * 64,
  );
}

Future<File> _newestSlot(List<File> slots) async {
  File? newest;
  var newestGeneration = -1;
  for (final slot in slots) {
    final decoded =
        jsonDecode(await slot.readAsString()) as Map<String, Object?>;
    final payload = decoded['payload']! as Map<String, Object?>;
    final generation = payload['generation']! as int;
    if (generation > newestGeneration) {
      newest = slot;
      newestGeneration = generation;
    }
  }
  return newest!;
}

final class _JournalFixture {
  _JournalFixture(this.root, this.store);

  final Directory root;
  final ToolboxVeraCryptMutationJournalStore store;

  static Future<_JournalFixture> create({
    String prefix = 'vc_mutation_journal_',
  }) async {
    final root = await Directory.systemTemp.createTemp(prefix);
    return _JournalFixture(
      root,
      ToolboxVeraCryptMutationJournalStore(
        rootDirectoryProvider: () async => root,
      ),
    );
  }

  ToolboxVeraCryptMutationJournalStore reopen() {
    return ToolboxVeraCryptMutationJournalStore(
      rootDirectoryProvider: () async => root,
    );
  }

  Future<ToolboxVeraCryptMutationJournalEntry> begin({
    ToolboxVeraCryptContainerIdentity? identity,
    ToolboxVeraCryptMutationKind kind = ToolboxVeraCryptMutationKind.create,
    List<int> oldEntryOffsets = const <int>[],
    List<int> newEntryOffsets = const <int>[],
    int? contentLength,
    String? contentSha256,
  }) {
    return store.begin(
      identity: identity ?? _identity(),
      kind: kind,
      parentDirectoryCluster: 2,
      oldEntryOffsets: oldEntryOffsets,
      newEntryOffsets: newEntryOffsets,
      contentLength: contentLength,
      contentSha256: contentSha256,
    );
  }

  Directory operationDirectory(String operationId) {
    return Directory(path.join(root.path, operationId));
  }

  Future<List<File>> slotFiles(String operationId) async {
    final directory = operationDirectory(operationId);
    return directory
        .list(followLinks: false)
        .where((entity) => entity is File)
        .cast<File>()
        .toList();
  }

  Future<void> dispose() => _deleteTree(root);
}

Future<void> _deleteTree(Directory directory) async {
  if (await FileSystemEntity.type(directory.path, followLinks: false) ==
      FileSystemEntityType.directory) {
    await directory.delete(recursive: true);
  }
}
