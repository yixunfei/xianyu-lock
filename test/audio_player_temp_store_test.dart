import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/audio_player_temp_store.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

late Directory temporaryDirectory;
late AudioPlayerTempStore store;

void main() {
  group('AudioPlayerTempStore', () {
    setUp(() async {
      temporaryDirectory = await Directory.systemTemp.createTemp(
        'cipher-vault-audio-temp-test-',
      );
      store = AudioPlayerTempStore(
        temporaryDirectoryProvider: () async => temporaryDirectory,
        startupGracePeriod: Duration.zero,
      );
    });

    tearDown(() async {
      await store.close();
      if (await temporaryDirectory.exists()) {
        await temporaryDirectory.delete(recursive: true);
      }
    });

    _registerUsesOpaqueSessionAndFileNamesThenDeletesOnRelease();

    _registerDeDuplicatesOnlyInMemoryAndReferenceCountsLeases();

    _registerSameLengthDifferentContentNeverReusesAFile();

    _registerIgnoresUnsafeSourceExtensionsAndDetectsTheAudioHeader();

    _registerRejectsEmptyAndOverBudgetSourcesBeforeCreatingFiles();

    _registerBoundsConcurrentDistinctTemporaryEntries();

    _registerStartupRemovesAnAbandonedCanonicalSession();

    _registerStartupKeepsUnrelatedEntriesInTheDedicatedRoot();

    _registerStartupKeepsALiveLockedSessionOnWindows();

    _registerFailsClosedWhenTheStableRootIsANonDirectory();

    _registerLeaseReplacementLinkFailsClosedWithoutModifyingItsVictim();

    _registerPartialReplacementLinkFailsClosedWithoutModifyingItsVictim();

    _registerCloseDeletesOutstandingFilesAndAllowsAFreshSession();

    _registerCloseInvalidatesAnAcquireWaitingForRootPreparation();
  });
}

void _registerUsesOpaqueSessionAndFileNamesThenDeletesOnRelease() {
  test('uses opaque session and file names, then deletes on release', () async {
    final bytes = _minimalWavBytes(0x11);
    final digest = sha256.convert(bytes).toString();

    final lease = await store.acquire(
      bytes,
      mimeType: 'audio/wav',
      hintPath: r'C:\private\revealing-name.wav',
    );
    final file = File(lease.path);

    expect(await file.readAsBytes(), bytes);
    expect(p.basename(lease.path), matches(RegExp(r'^[0-9a-f]{32}\.wav$')));
    expect(lease.path, isNot(contains(digest)));
    expect(lease.path, isNot(contains('revealing-name')));
    expect(
      p.basename(file.parent.path),
      matches(RegExp(r'^session_[0-9]+_[0-9a-f]{32}$')),
    );

    await lease.release();
    expect(await file.exists(), isFalse);
  });
}

void _registerDeDuplicatesOnlyInMemoryAndReferenceCountsLeases() {
  test('de-duplicates only in memory and reference-counts leases', () async {
    final bytes = _minimalWavBytes(0x22);

    final leases = await Future.wait(<Future<AudioPlayerTempLease>>[
      store.acquire(bytes, mimeType: 'audio/wav'),
      store.acquire(Uint8List.fromList(bytes), mimeType: 'audio/wav'),
    ]);

    expect(leases[1].path, leases[0].path);
    expect(await File(leases[0].path).exists(), isTrue);
    await leases[0].release();
    expect(await File(leases[1].path).exists(), isTrue);
    await leases[1].release();
    expect(await File(leases[1].path).exists(), isFalse);
    await leases[1].release();
  });
}

void _registerSameLengthDifferentContentNeverReusesAFile() {
  test('same-length different content never reuses a file', () async {
    final first = await store.acquire(_minimalWavBytes(0x31));
    final second = await store.acquire(_minimalWavBytes(0x32));

    expect(first.path, isNot(second.path));
    expect(await File(first.path).readAsBytes(), _minimalWavBytes(0x31));
    expect(await File(second.path).readAsBytes(), _minimalWavBytes(0x32));

    await first.release();
    await second.release();
  });
}

void _registerIgnoresUnsafeSourceExtensionsAndDetectsTheAudioHeader() {
  test(
    'ignores unsafe source extensions and detects the audio header',
    () async {
      final lease = await store.acquire(
        _minimalWavBytes(0x41),
        hintPath: 'payload.exe',
      );

      expect(p.extension(lease.path), '.wav');
      await lease.release();
    },
  );
}

void _registerRejectsEmptyAndOverBudgetSourcesBeforeCreatingFiles() {
  test('rejects empty and over-budget sources before creating files', () async {
    final bounded = AudioPlayerTempStore(
      temporaryDirectoryProvider: () async => temporaryDirectory,
      maxBytes: 4,
      startupGracePeriod: Duration.zero,
    );
    addTearDown(bounded.close);

    await expectLater(
      bounded.acquire(Uint8List(0)),
      throwsA(isA<FileSystemException>()),
    );
    await expectLater(
      bounded.acquire(Uint8List(5)),
      throwsA(isA<FileSystemException>()),
    );
    expect(
      await Directory(
        p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
      ).exists(),
      isFalse,
    );
  });
}

void _registerBoundsConcurrentDistinctTemporaryEntries() {
  test('bounds concurrent distinct temporary entries', () async {
    final bounded = AudioPlayerTempStore(
      temporaryDirectoryProvider: () async => temporaryDirectory,
      maxEntries: 2,
      startupGracePeriod: Duration.zero,
    );
    addTearDown(bounded.close);
    final first = await bounded.acquire(_minimalWavBytes(0x45));
    final second = await bounded.acquire(_minimalWavBytes(0x46));

    await expectLater(
      bounded.acquire(_minimalWavBytes(0x47)),
      throwsA(isA<FileSystemException>()),
    );

    await first.release();
    final replacement = await bounded.acquire(_minimalWavBytes(0x47));
    await replacement.release();
    await second.release();
  });
}

void _registerStartupRemovesAnAbandonedCanonicalSession() {
  test('startup removes an abandoned canonical session', () async {
    final root = Directory(
      p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
    );
    final abandoned = Directory(
      p.join(root.path, 'session_123_${List<String>.filled(32, 'a').join()}'),
    );
    await abandoned.create(recursive: true);
    await File(p.join(abandoned.path, '.session.lease'))
        .writeAsString('abandoned', flush: true);
    await File(p.join(abandoned.path, 'residue.wav'))
        .writeAsBytes(_minimalWavBytes(0x51), flush: true);

    await store.prepare();

    expect(await abandoned.exists(), isFalse);
  });
}

void _registerStartupKeepsUnrelatedEntriesInTheDedicatedRoot() {
  test('startup keeps unrelated entries in the dedicated root', () async {
    final root = Directory(
      p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
    );
    final unrelated = Directory(p.join(root.path, 'do-not-assume-ownership'));
    await unrelated.create(recursive: true);
    await File(p.join(unrelated.path, 'marker')).writeAsString('keep');

    await store.prepare();

    expect(await unrelated.exists(), isTrue);
  });
}

void _registerStartupKeepsALiveLockedSessionOnWindows() {
  test('startup keeps a live locked session on Windows', () async {
    if (!Platform.isWindows) {
      return;
    }
    final root = Directory(
      p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
    );
    final active = Directory(
      p.join(root.path, 'session_456_${List<String>.filled(32, 'b').join()}'),
    );
    await active.create(recursive: true);
    final handle = await File(p.join(active.path, '.session.lease'))
        .open(mode: FileMode.write);
    await handle.writeString('active');
    await handle.flush();
    await handle.lock(FileLock.exclusive);
    addTearDown(() async {
      await handle.unlock();
      await handle.close();
    });

    await store.prepare();

    expect(await active.exists(), isTrue);
  });
}

void _registerFailsClosedWhenTheStableRootIsANonDirectory() {
  test('fails closed when the stable root is a non-directory', () async {
    final rootPath = p.join(
      temporaryDirectory.path,
      AudioPlayerTempStore.rootDirectoryName,
    );
    await File(rootPath).writeAsString('hostile pre-creation');

    await expectLater(store.prepare(), throwsA(isA<FileSystemException>()));
  });
}

void _registerLeaseReplacementLinkFailsClosedWithoutModifyingItsVictim() {
  test(
    'lease replacement link fails closed without modifying its victim',
    () async {
      if (!await _supportsFileSymlinks(temporaryDirectory)) {
        markTestSkipped('File symlink creation is unavailable on this host.');
        return;
      }
      final victim = File(
        p.join(temporaryDirectory.path, 'session-lease-victim.bin'),
      );
      final victimBytes = Uint8List.fromList(<int>[
        0xde,
        0xad,
        0xbe,
        0xef,
        0x11,
      ]);
      await victim.writeAsBytes(victimBytes, flush: true);
      final attackedPaths = <String>[];

      await store.close();
      store = AudioPlayerTempStore(
        temporaryDirectoryProvider: () async => temporaryDirectory,
        startupGracePeriod: Duration.zero,
        beforeSessionLeaseOpenForTesting: (leaseFile) async {
          final type = await FileSystemEntity.type(
            leaseFile.path,
            followLinks: false,
          );
          if (type != FileSystemEntityType.file ||
              await leaseFile.length() != 0) {
            throw FileSystemException(
              'Test hook did not receive an exclusive empty lease file.',
              leaseFile.path,
            );
          }
          await leaseFile.delete();
          await Link(leaseFile.path).create(victim.absolute.path);
          attackedPaths.add(leaseFile.path);
        },
      );

      await expectLater(
        store.acquire(_minimalWavBytes(0x81)),
        throwsA(isA<FileSystemException>()),
      );

      expect(attackedPaths, hasLength(8));
      expect(
        await victim.readAsBytes(),
        orderedEquals(victimBytes),
        reason: 'append reopen must never truncate or write the victim',
      );
      for (final attackedPath in attackedPaths) {
        expect(
          await FileSystemEntity.type(attackedPath, followLinks: false),
          FileSystemEntityType.notFound,
          reason: 'cleanup must unlink the malicious lease entry',
        );
      }
      await _expectNoPreviewArtifacts(temporaryDirectory);
    },
  );
}

void _registerPartialReplacementLinkFailsClosedWithoutModifyingItsVictim() {
  test(
    'partial replacement link fails closed without modifying its victim',
    () async {
      if (!await _supportsFileSymlinks(temporaryDirectory)) {
        markTestSkipped('File symlink creation is unavailable on this host.');
        return;
      }
      final victim = File(
        p.join(temporaryDirectory.path, 'partial-write-victim.bin'),
      );
      final victimBytes = Uint8List.fromList(<int>[
        0x43,
        0x69,
        0x70,
        0x68,
        0x65,
        0x72,
      ]);
      await victim.writeAsBytes(victimBytes, flush: true);
      final attackedPaths = <String>[];

      await store.close();
      store = AudioPlayerTempStore(
        temporaryDirectoryProvider: () async => temporaryDirectory,
        startupGracePeriod: Duration.zero,
        beforePartialOpenForTesting: (partialFile) async {
          final type = await FileSystemEntity.type(
            partialFile.path,
            followLinks: false,
          );
          if (type != FileSystemEntityType.file ||
              await partialFile.length() != 0) {
            throw FileSystemException(
              'Test hook did not receive an exclusive empty partial file.',
              partialFile.path,
            );
          }
          await partialFile.delete();
          await Link(partialFile.path).create(victim.absolute.path);
          attackedPaths.add(partialFile.path);
        },
      );

      await expectLater(
        store.acquire(_minimalWavBytes(0x82)),
        throwsA(isA<FileSystemException>()),
      );

      expect(attackedPaths, hasLength(8));
      expect(
        await victim.readAsBytes(),
        orderedEquals(victimBytes),
        reason: 'append reopen must never truncate or write the victim',
      );
      for (final attackedPath in attackedPaths) {
        expect(
          await FileSystemEntity.type(attackedPath, followLinks: false),
          FileSystemEntityType.notFound,
          reason: 'cleanup must unlink the malicious partial entry',
        );
      }

      final root = Directory(
        p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
      );
      final sessionEntries = await root
          .list(recursive: true, followLinks: false)
          .toList();
      expect(
        sessionEntries
            .where((entity) => p.basename(entity.path) != '.session.lease')
            .whereType<File>(),
        isEmpty,
        reason: 'a failed partial write must not publish an audio output',
      );
      expect(
        sessionEntries.whereType<Link>(),
        isEmpty,
        reason: 'no malicious link entry may remain in the session',
      );
    },
  );
}

void _registerCloseDeletesOutstandingFilesAndAllowsAFreshSession() {
  test('close deletes outstanding files and allows a fresh session', () async {
    final first = await store.acquire(_minimalWavBytes(0x61));
    final firstPath = first.path;

    await store.close();
    expect(await File(firstPath).exists(), isFalse);
    await first.release();

    final second = await store.acquire(_minimalWavBytes(0x62));
    expect(second.path, isNot(firstPath));
    await second.release();
  });
}

void _registerCloseInvalidatesAnAcquireWaitingForRootPreparation() {
  test('close invalidates an acquire waiting for root preparation', () async {
    final gate = Completer<void>();
    final delayed = AudioPlayerTempStore(
      temporaryDirectoryProvider: () async {
        await gate.future;
        return temporaryDirectory;
      },
      startupGracePeriod: Duration.zero,
    );
    addTearDown(delayed.close);

    final acquire = delayed.acquire(_minimalWavBytes(0x71));
    await Future<void>.delayed(Duration.zero);
    final close = delayed.close();
    gate.complete();

    await expectLater(acquire, throwsA(isA<StateError>()));
    await close;
    final root = Directory(
      p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
    );
    expect(await root.exists(), isFalse);
  });
}

Uint8List _minimalWavBytes(int marker) {
  return Uint8List.fromList(<int>[
    0x52,
    0x49,
    0x46,
    0x46,
    0x04,
    0x00,
    0x00,
    0x00,
    0x57,
    0x41,
    0x56,
    0x45,
    marker,
  ]);
}

Future<bool> _supportsFileSymlinks(Directory directory) async {
  final suffix = DateTime.now().microsecondsSinceEpoch;
  final victim = File(p.join(directory.path, 'symlink-probe-$suffix.bin'));
  final link = Link(p.join(directory.path, 'symlink-probe-$suffix.link'));
  await victim.writeAsBytes(<int>[0x01], flush: true);
  try {
    await link.create(victim.absolute.path);
    return await FileSystemEntity.type(link.path, followLinks: false) ==
        FileSystemEntityType.link;
  } on FileSystemException {
    return false;
  } finally {
    final linkType = await FileSystemEntity.type(link.path, followLinks: false);
    if (linkType == FileSystemEntityType.link) {
      await link.delete();
    }
    if (await victim.exists()) {
      await victim.delete();
    }
  }
}

Future<void> _expectNoPreviewArtifacts(Directory temporaryDirectory) async {
  final root = Directory(
    p.join(temporaryDirectory.path, AudioPlayerTempStore.rootDirectoryName),
  );
  final type = await FileSystemEntity.type(root.path, followLinks: false);
  if (type == FileSystemEntityType.notFound) {
    return;
  }
  expect(type, FileSystemEntityType.directory);
  expect(await root.list(followLinks: false).toList(), isEmpty);
}
