import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_rollback_anchor.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_stego_local_index.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

const protectedStoreChannel = MethodChannel(
  ToolboxPasswordVaultRollbackAnchorService.channelName,
);
late ProtectedStoreHarness protectedStore;

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  setUp(() {
    protectedStore = ProtectedStoreHarness(protectedStoreChannel)..install();
  });

  tearDown(() {
    protectedStore.uninstall();
  });

  group('ToolboxStegoLocalIndexService', () {
    _registerLookupDoesNotCreateTraceDirectories();

    _registerWipesTheMutableProtectedStoreReadResultAfterCopying();

    _registerStoresOnlyAnEncryptedKeyedTokenIndex();

    _registerClearTombstonesAndThenRotatesTheProtectedMasterKey();

    _registerKeepsAuthenticatedSlotLengthConstantAsEntriesGrow();

    _registerCapsTheEncryptedIndexAt100NewestTokens();

    _registerSerializesConcurrentWritersAcrossServiceInstances();

    _registerFallsBackToTheOlderAuthenticatedSlotAndRepairsOnWrite();

    _registerFailsClosedWhenBothAuthenticatedSlotsAreCorrupt();

    _registerStrictlyRejectsAppendedBytesAndSlotRelocation();

    _registerFailsClosedForAChangedProtectedRecordAndOversizedSlot();

    _registerAuthenticatesAFlushedRandomPendingFileBeforeCommit();

    _registerExclusivePendingReopenNeverTruncatesANonEmptySymlinkVictim();

    _registerBoundedCleanupRemovesOnlyCanonicalRegularPendingFiles();

    _registerDoesNotFollowAHostileCanonicalPendingLink();

    _registerClearRemovesSecretsButPreservesOneEmptyStableLockInode();

    _registerClearNeverTruncatesANonEmptyLock();

    _registerClearPreservesUnrelatedFilesAndReportsAnEmptyIndex();

    _registerReturnsStableErrorsWithoutFilesystemPaths();

    _registerFailsClosedAfterABoundedCrossProcessLockWait();

    _registerRejectsMalformedFingerprintInputWithoutCreatingStorage();

    _registerMissingProtectedStorePluginFailsClosedWithoutADiskKey();

    _registerUnsupportedPlatformsAreDisabledBeforeCreatingTraces();

    _registerMalformedProtectedRecordFailsUnavailable();

    _registerClearResetsAMalformedProtectedRecordAndDeletesSlots();

    _registerClearDeletesDiskSlotsEvenWhenTheNativeStoreIsUnavailable();

    _registerClearRepairsACrashAfterOnlyOneTombstoneWrite();

    _registerProtectedStoreCASConflictIsRereadAndRetried();

    _registerPostCommitPlatformErrorIsReconciledByAnOrderedRead();
  });
}

void _registerLookupDoesNotCreateTraceDirectories() {
  test('lookup does not create trace directories', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);

      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1),
          byteLength: 123,
        ),
        isFalse,
      );
      expect(
        await Directory(path.join(documents.path, 'cipher_vault')).exists(),
        isFalse,
      );
      expect(protectedStore.calls, isEmpty);
    });
  });
}

void _registerWipesTheMutableProtectedStoreReadResultAfterCopying() {
  test('wipes the mutable protected-store read result after copying', () async {
    await _withTempDirectory((applicationSupport) async {
      final directChannel = _DirectProtectedStoreChannel();
      final service = ToolboxStegoLocalIndexService(
        applicationSupportDirectoryProvider: () async => applicationSupport,
        protectedStoreChannel: directChannel,
        protectedStoreSupportedForTesting: true,
      );
      final digest = _fingerprint(1404);

      await service.recordCarrier(sha256Hex: digest, byteLength: 1404);
      expect(
        await service.recognizesCarrier(sha256Hex: digest, byteLength: 1404),
        isTrue,
      );

      expect(directChannel.stored, isNot(everyElement(0)));
      expect(directChannel.lastReadResult, everyElement(0));
    });
  });
}

void _registerStoresOnlyAnEncryptedKeyedTokenIndex() {
  test('stores only an encrypted keyed-token index', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      final digest = _fingerprint(2);

      await service.recordCarrier(sha256Hex: digest, byteLength: 987654);

      final directory = _indexDirectory(documents);
      final names = await directory
          .list(followLinks: false)
          .map((entity) => path.basename(entity.path))
          .toList();
      expect(
        names,
        containsAll(<String>[
          '.stego_local_index.lock',
          'stego_local_index_a.cvti',
        ]),
      );
      expect(names.where((name) => name.endsWith('.json')), isEmpty);
      expect(names.where((name) => name.endsWith('.cvtkey')), isEmpty);
      expect(names, isNot(contains('stego_local_index_b.cvti')));

      expect(protectedStore.storageKey, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(protectedStore.stored, hasLength(136));
      expect(ascii.decode(protectedStore.stored!.take(8).toList()), 'CVTSMK01');
      expect(
        protectedStore.calls.map((call) => call.method),
        containsAllInOrder(<String>['read', 'compareAndWrite']),
      );

      final slotBytes = await File(
        path.join(directory.path, 'stego_local_index_a.cvti'),
      ).readAsBytes();
      expect(slotBytes.length, lessThanOrEqualTo(64 * 1024));
      expect(ascii.decode(slotBytes.take(8).toList()), 'CVTSIDX1');
      final printableSlot = latin1.decode(slotBytes, allowInvalid: true);
      expect(printableSlot, isNot(contains(digest)));
      expect(printableSlot, isNot(contains('carrier-name.png')));
      expect(printableSlot, isNot(contains('createdAt')));

      expect(
        await service.recognizesCarrier(sha256Hex: digest, byteLength: 987654),
        isTrue,
      );
      expect(
        await service.recognizesCarrier(sha256Hex: digest, byteLength: 987655),
        isFalse,
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(3),
          byteLength: 987654,
        ),
        isFalse,
      );
    });
  });
}

void _registerClearTombstonesAndThenRotatesTheProtectedMasterKey() {
  test('clear tombstones and then rotates the protected master key', () async {
    await _withTempDirectory((applicationSupport) async {
      final service = _service(applicationSupport);
      await service.recordCarrier(sha256Hex: _fingerprint(4), byteLength: 44);
      final firstActive = Uint8List.fromList(protectedStore.stored!);

      expect(await service.clear(), isTrue);
      final tombstone = Uint8List.fromList(protectedStore.stored!);
      expect(tombstone, isNot(orderedEquals(firstActive)));
      expect(
        protectedStore.previous,
        isNot(orderedEquals(firstActive)),
        reason: 'both retained protected-store slots must evict the key',
      );

      await service.recordCarrier(sha256Hex: _fingerprint(5), byteLength: 55);
      final secondActive = Uint8List.fromList(protectedStore.stored!);
      expect(secondActive, isNot(orderedEquals(firstActive)));
      expect(secondActive, isNot(orderedEquals(tombstone)));
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(4),
          byteLength: 44,
        ),
        isFalse,
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(5),
          byteLength: 55,
        ),
        isTrue,
      );
    });
  });
}

void _registerKeepsAuthenticatedSlotLengthConstantAsEntriesGrow() {
  test('keeps authenticated slot length constant as entries grow', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(10), byteLength: 10);
      final directory = _indexDirectory(documents);
      final firstLength = await File(
        path.join(directory.path, 'stego_local_index_a.cvti'),
      ).length();

      for (var index = 11; index < 20; index++) {
        await service.recordCarrier(
          sha256Hex: _fingerprint(index),
          byteLength: index,
        );
      }
      final latestLength = await File(
        path.join(directory.path, 'stego_local_index_b.cvti'),
      ).length();

      expect(firstLength, latestLength);
      expect(latestLength, lessThanOrEqualTo(64 * 1024));
    });
  });
}

void _registerCapsTheEncryptedIndexAt100NewestTokens() {
  test('caps the encrypted index at 100 newest tokens', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      for (var index = 0; index < 101; index++) {
        await service.recordCarrier(
          sha256Hex: _fingerprint(index),
          byteLength: index + 1,
        );
      }

      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(0),
          byteLength: 1,
        ),
        isFalse,
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1),
          byteLength: 2,
        ),
        isTrue,
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(100),
          byteLength: 101,
        ),
        isTrue,
      );
    });
  });
}

void _registerSerializesConcurrentWritersAcrossServiceInstances() {
  test('serializes concurrent writers across service instances', () async {
    await _withTempDirectory((documents) async {
      final left = _service(documents);
      final right = _service(documents);

      await Future.wait(<Future<void>>[
        left.recordCarrier(sha256Hex: _fingerprint(201), byteLength: 201),
        right.recordCarrier(sha256Hex: _fingerprint(202), byteLength: 202),
      ]);

      expect(
        await left.recognizesCarrier(
          sha256Hex: _fingerprint(201),
          byteLength: 201,
        ),
        isTrue,
      );
      expect(
        await right.recognizesCarrier(
          sha256Hex: _fingerprint(202),
          byteLength: 202,
        ),
        isTrue,
      );
    });
  });
}

void _registerFallsBackToTheOlderAuthenticatedSlotAndRepairsOnWrite() {
  test(
    'falls back to the older authenticated slot and repairs on write',
    () async {
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await service.recordCarrier(
          sha256Hex: _fingerprint(301),
          byteLength: 1,
        );
        await service.recordCarrier(
          sha256Hex: _fingerprint(302),
          byteLength: 2,
        );
        final slotB = File(
          path.join(
            _indexDirectory(documents).path,
            'stego_local_index_b.cvti',
          ),
        );
        await _flipLastByte(slotB);

        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(301),
            byteLength: 1,
          ),
          isTrue,
        );
        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(302),
            byteLength: 2,
          ),
          isFalse,
        );

        await service.recordCarrier(
          sha256Hex: _fingerprint(303),
          byteLength: 3,
        );
        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(301),
            byteLength: 1,
          ),
          isTrue,
        );
        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(303),
            byteLength: 3,
          ),
          isTrue,
        );
      });
    },
  );
}

void _registerFailsClosedWhenBothAuthenticatedSlotsAreCorrupt() {
  test('fails closed when both authenticated slots are corrupt', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(401), byteLength: 1);
      await service.recordCarrier(sha256Hex: _fingerprint(402), byteLength: 2);
      final directory = _indexDirectory(documents);
      await _flipLastByte(
        File(path.join(directory.path, 'stego_local_index_a.cvti')),
      );
      await _flipLastByte(
        File(path.join(directory.path, 'stego_local_index_b.cvti')),
      );

      await expectLater(
        service.recognizesCarrier(sha256Hex: _fingerprint(401), byteLength: 1),
        throwsA(
          isA<ToolboxStegoLocalIndexException>().having(
            (error) => error.code,
            'code',
            ToolboxStegoLocalIndexError.corrupt,
          ),
        ),
      );
    });
  });
}

void _registerStrictlyRejectsAppendedBytesAndSlotRelocation() {
  test('strictly rejects appended bytes and slot relocation', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(501), byteLength: 1);
      final slotA = File(
        path.join(_indexDirectory(documents).path, 'stego_local_index_a.cvti'),
      );
      await slotA.writeAsBytes(<int>[
        ...await slotA.readAsBytes(),
        0,
      ], flush: true);

      await expectLater(
        service.recognizesCarrier(sha256Hex: _fingerprint(501), byteLength: 1),
        throwsA(isA<ToolboxStegoLocalIndexException>()),
      );
    });

    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(511), byteLength: 1);
      await service.recordCarrier(sha256Hex: _fingerprint(512), byteLength: 2);
      final directory = _indexDirectory(documents);
      final slotA = File(path.join(directory.path, 'stego_local_index_a.cvti'));
      final slotB = File(path.join(directory.path, 'stego_local_index_b.cvti'));
      final aBytes = await slotA.readAsBytes();
      final bBytes = await slotB.readAsBytes();
      await slotA.writeAsBytes(bBytes, flush: true);
      await slotB.writeAsBytes(aBytes, flush: true);

      await expectLater(
        service.recognizesCarrier(sha256Hex: _fingerprint(511), byteLength: 1),
        throwsA(isA<ToolboxStegoLocalIndexException>()),
      );
    });
  });
}

void _registerFailsClosedForAChangedProtectedRecordAndOversizedSlot() {
  test(
    'fails closed for a changed protected record and oversized slot',
    () async {
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await service.recordCarrier(
          sha256Hex: _fingerprint(601),
          byteLength: 1,
        );
        protectedStore.stored![protectedStore.stored!.length - 1] ^= 0x01;

        await expectLater(
          service.recognizesCarrier(
            sha256Hex: _fingerprint(601),
            byteLength: 1,
          ),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.unavailable,
            ),
          ),
        );
      });

      protectedStore.reset();
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await service.recordCarrier(
          sha256Hex: _fingerprint(611),
          byteLength: 1,
        );
        final slot = File(
          path.join(
            _indexDirectory(documents).path,
            'stego_local_index_a.cvti',
          ),
        );
        await slot.writeAsBytes(List<int>.filled((64 * 1024) + 1, 0));

        await expectLater(
          service.recognizesCarrier(
            sha256Hex: _fingerprint(611),
            byteLength: 1,
          ),
          throwsA(isA<ToolboxStegoLocalIndexException>()),
        );
      });
    },
  );
}

void _registerAuthenticatesAFlushedRandomPendingFileBeforeCommit() {
  test('authenticates a flushed random pending file before commit', () async {
    await _withTempDirectory((documents) async {
      final service = ToolboxStegoLocalIndexService(
        applicationSupportDirectoryProvider: () async => documents,
        protectedStoreSupportedForTesting: true,
        afterPendingWriteForTesting: (pending) async {
          if (!path.basename(pending.path).contains('-index-')) {
            return;
          }
          await _flipLastByte(pending);
        },
      );

      await expectLater(
        service.recordCarrier(sha256Hex: _fingerprint(701), byteLength: 701),
        throwsA(isA<ToolboxStegoLocalIndexException>()),
      );

      final directory = _indexDirectory(documents);
      final names = await directory
          .list(followLinks: false)
          .map((entity) => path.basename(entity.path))
          .toList();
      expect(names.where((name) => name.endsWith('.pending')), isEmpty);
      expect(names.where((name) => name.endsWith('.cvti')), isEmpty);
    });
  });
}

void _registerExclusivePendingReopenNeverTruncatesANonEmptySymlinkVictim() {
  test(
    'exclusive pending reopen never truncates a non-empty symlink victim',
    () async {
      await _withTempDirectory((documents) async {
        final victim = File(path.join(documents.path, 'outside-victim.bin'));
        const marker = <int>[0x41, 0x42, 0x43, 0x44, 0x45];
        await victim.writeAsBytes(marker, flush: true);
        final capabilityProbe = Link(
          path.join(documents.path, 'symlink-capability-probe'),
        );
        try {
          await capabilityProbe.create(victim.path);
        } on FileSystemException {
          return;
        }
        await capabilityProbe.delete();

        String? racedPendingPath;
        var beforeOpenCalls = 0;
        final service = ToolboxStegoLocalIndexService(
          applicationSupportDirectoryProvider: () async => documents,
          protectedStoreSupportedForTesting: true,
          beforePendingOpenForTesting: (pending) async {
            beforeOpenCalls += 1;
            racedPendingPath = pending.path;
            await pending.delete();
            await Link(pending.path).create(victim.path);
          },
        );

        await expectLater(
          service.recordCarrier(sha256Hex: _fingerprint(751), byteLength: 751),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.writeFailed,
            ),
          ),
        );

        expect(beforeOpenCalls, 1);
        expect(await victim.readAsBytes(), orderedEquals(marker));
        expect(racedPendingPath, isNotNull);
        expect(
          await FileSystemEntity.type(racedPendingPath!, followLinks: false),
          FileSystemEntityType.notFound,
          reason: 'failure cleanup must delete only the pending link entry',
        );
      });
    },
  );
}

void _registerBoundedCleanupRemovesOnlyCanonicalRegularPendingFiles() {
  test(
    'bounded cleanup removes only canonical regular pending files',
    () async {
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await service.recordCarrier(
          sha256Hex: _fingerprint(801),
          byteLength: 1,
        );
        final directory = _indexDirectory(documents);
        final pending = File(
          path.join(
            directory.path,
            '.cvt-stego-index-0123456789abcdef0123456789abcdef.pending',
          ),
        );
        final unrelated = File(path.join(directory.path, 'keep.pending'));
        await pending.writeAsBytes(<int>[1, 2, 3]);
        await unrelated.writeAsBytes(<int>[4, 5, 6]);

        await service.recordCarrier(
          sha256Hex: _fingerprint(802),
          byteLength: 2,
        );
        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(801),
            byteLength: 1,
          ),
          isTrue,
        );
        expect(await pending.exists(), isFalse);
        expect(await unrelated.exists(), isTrue);
      });
    },
  );
}

void _registerDoesNotFollowAHostileCanonicalPendingLink() {
  test('does not follow a hostile canonical pending link', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(901), byteLength: 1);
      final outside = File(path.join(documents.path, 'outside.bin'));
      await outside.writeAsBytes(<int>[7, 8, 9]);
      final link = Link(
        path.join(
          _indexDirectory(documents).path,
          '.cvt-stego-index-fedcba9876543210fedcba9876543210.pending',
        ),
      );
      try {
        await link.create(outside.path);
      } on FileSystemException {
        return;
      }

      await expectLater(
        service.recordCarrier(sha256Hex: _fingerprint(902), byteLength: 2),
        throwsA(isA<ToolboxStegoLocalIndexException>()),
      );
      expect(await outside.readAsBytes(), orderedEquals(<int>[7, 8, 9]));
      expect(await link.exists(), isTrue);
    });
  });
}

void _registerClearRemovesSecretsButPreservesOneEmptyStableLockInode() {
  test(
    'clear removes secrets but preserves one empty stable lock inode',
    () async {
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await service.recordCarrier(
          sha256Hex: _fingerprint(1001),
          byteLength: 1,
        );
        final directory = _indexDirectory(documents);
        final activeRecord = Uint8List.fromList(protectedStore.stored!);
        await File(
          path.join(
            directory.path,
            '.cvt-stego-index-00112233445566778899aabbccddeeff.pending',
          ),
        ).writeAsBytes(<int>[1]);

        expect(await service.clear(), isTrue);
        expect(
          protectedStore.stored,
          isNot(orderedEquals(activeRecord)),
          reason: 'clear must replace the active key with a tombstone',
        );
        expect(
          protectedStore.previous,
          isNot(orderedEquals(activeRecord)),
          reason: 'clear must evict the key from the retained previous slot',
        );
        expect(await directory.exists(), isTrue);
        final remaining = await directory
            .list(followLinks: false)
            .map((entity) => path.basename(entity.path))
            .toList();
        expect(remaining, <String>['.stego_local_index.lock']);
        expect(
          await File(path.join(directory.path, '.stego_local_index.lock'))
              .length(),
          0,
        );
        expect(
          await service.recognizesCarrier(
            sha256Hex: _fingerprint(1001),
            byteLength: 1,
          ),
          isFalse,
        );
      });
    },
  );
}

void _registerClearNeverTruncatesANonEmptyLock() {
  test('clear never truncates a non-empty lock', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(1051), byteLength: 1);
      final directory = _indexDirectory(documents);
      final lock = File(path.join(directory.path, '.stego_local_index.lock'));
      const marker = <int>[9, 9, 9, 9];
      await lock.writeAsBytes(marker, flush: true);
      final protectedRecord = Uint8List.fromList(protectedStore.stored!);
      final slot = File(path.join(directory.path, 'stego_local_index_a.cvti'));

      await expectLater(
        service.clear(),
        throwsA(
          isA<ToolboxStegoLocalIndexException>().having(
            (error) => error.code,
            'code',
            ToolboxStegoLocalIndexError.corrupt,
          ),
        ),
      );

      expect(await lock.readAsBytes(), orderedEquals(marker));
      expect(protectedStore.stored, orderedEquals(protectedRecord));
      expect(await slot.exists(), isTrue);
    });
  });
}

void _registerClearPreservesUnrelatedFilesAndReportsAnEmptyIndex() {
  test('clear preserves unrelated files and reports an empty index', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(1101), byteLength: 1);
      final directory = _indexDirectory(documents);
      final unrelated = File(path.join(directory.path, 'keep.txt'));
      await unrelated.writeAsString('keep');

      expect(await service.clear(), isTrue);
      expect(await unrelated.readAsString(), 'keep');
      expect(await service.clear(), isFalse);
      expect(await unrelated.readAsString(), 'keep');
    });
  });
}

void _registerReturnsStableErrorsWithoutFilesystemPaths() {
  test('returns stable errors without filesystem paths', () async {
    await _withTempDirectory((documents) async {
      final service = _service(documents);
      await service.recordCarrier(sha256Hex: _fingerprint(1201), byteLength: 1);
      await _flipLastByte(
        File(
          path.join(
            _indexDirectory(documents).path,
            'stego_local_index_a.cvti',
          ),
        ),
      );

      try {
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1201),
          byteLength: 1,
        );
        fail('Expected authentication failure.');
      } on ToolboxStegoLocalIndexException catch (error) {
        expect(error.toString(), isNot(contains(documents.path)));
        expect(error.toString(), isNot(contains('stego_local_index_a')));
      }
    });
  });
}

void _registerFailsClosedAfterABoundedCrossProcessLockWait() {
  test('fails closed after a bounded cross-process lock wait', () async {
    await _withTempDirectory((documents) async {
      final initial = _service(documents);
      await initial.recordCarrier(sha256Hex: _fingerprint(1251), byteLength: 1);
      final lock = await File(
        path.join(_indexDirectory(documents).path, '.stego_local_index.lock'),
      ).open(mode: FileMode.append);
      await lock.lock(FileLock.exclusive);
      final service = ToolboxStegoLocalIndexService(
        applicationSupportDirectoryProvider: () async => documents,
        protectedStoreSupportedForTesting: true,
        fileLockTimeoutForTesting: const Duration(milliseconds: 80),
        fileLockRetryDelayForTesting: const Duration(milliseconds: 10),
      );
      final stopwatch = Stopwatch()..start();
      try {
        await expectLater(
          service.recognizesCarrier(
            sha256Hex: _fingerprint(1251),
            byteLength: 1,
          ),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.unavailable,
            ),
          ),
        );
        expect(stopwatch.elapsed, lessThan(const Duration(seconds: 2)));
      } finally {
        await lock.unlock();
        await lock.close();
      }
    });
  });
}

void _registerRejectsMalformedFingerprintInputWithoutCreatingStorage() {
  test(
    'rejects malformed fingerprint input without creating storage',
    () async {
      await _withTempDirectory((documents) async {
        final service = _service(documents);
        await expectLater(
          service.recordCarrier(sha256Hex: 'abcd', byteLength: 1),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.invalidInput,
            ),
          ),
        );
        await expectLater(
          service.recordCarrier(
            sha256Hex: _fingerprint(1).toUpperCase(),
            byteLength: 1,
          ),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.invalidInput,
            ),
          ),
        );
        expect(
          await Directory(path.join(documents.path, 'cipher_vault')).exists(),
          isFalse,
        );
      });
    },
  );
}

void _registerMissingProtectedStorePluginFailsClosedWithoutADiskKey() {
  test(
    'missing protected-store plugin fails closed without a disk key',
    () async {
      await _withTempDirectory((applicationSupport) async {
        protectedStore.uninstall();
        final service = _service(applicationSupport);

        await expectLater(
          service.recordCarrier(
            sha256Hex: _fingerprint(1301),
            byteLength: 1301,
          ),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.unavailable,
            ),
          ),
        );

        final directory = _indexDirectory(applicationSupport);
        expect(await directory.exists(), isFalse);
      });
    },
  );
}

void _registerUnsupportedPlatformsAreDisabledBeforeCreatingTraces() {
  test('unsupported platforms are disabled before creating traces', () async {
    await _withTempDirectory((applicationSupport) async {
      final service = ToolboxStegoLocalIndexService(
        applicationSupportDirectoryProvider: () async => applicationSupport,
        protectedStoreSupportedForTesting: false,
      );

      await expectLater(
        service.recordCarrier(sha256Hex: _fingerprint(1302), byteLength: 1302),
        throwsA(
          isA<ToolboxStegoLocalIndexException>().having(
            (error) => error.code,
            'code',
            ToolboxStegoLocalIndexError.unavailable,
          ),
        ),
      );
      expect(await _indexDirectory(applicationSupport).exists(), isFalse);
      expect(protectedStore.calls, isEmpty);
    });
  });
}

void _registerMalformedProtectedRecordFailsUnavailable() {
  test('malformed protected record fails unavailable', () async {
    await _withTempDirectory((applicationSupport) async {
      protectedStore.stored = Uint8List(136);
      final service = _service(applicationSupport);

      await expectLater(
        service.recordCarrier(sha256Hex: _fingerprint(1311), byteLength: 1311),
        throwsA(
          isA<ToolboxStegoLocalIndexException>().having(
            (error) => error.code,
            'code',
            ToolboxStegoLocalIndexError.unavailable,
          ),
        ),
      );
    });
  });
}

void _registerClearResetsAMalformedProtectedRecordAndDeletesSlots() {
  test('clear resets a malformed protected record and deletes slots', () async {
    await _withTempDirectory((applicationSupport) async {
      final service = _service(applicationSupport);
      await service.recordCarrier(
        sha256Hex: _fingerprint(1312),
        byteLength: 1312,
      );
      final directory = _indexDirectory(applicationSupport);
      final activeRecord = Uint8List.fromList(protectedStore.stored!);
      protectedStore.stored![0] ^= 0xff;

      expect(await service.clear(), isTrue);
      expect(
        await File(path.join(directory.path, 'stego_local_index_a.cvti'))
            .exists(),
        isFalse,
      );
      expect(protectedStore.stored, isNot(orderedEquals(activeRecord)));
      expect(protectedStore.previous, isNot(orderedEquals(activeRecord)));
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1312),
          byteLength: 1312,
        ),
        isFalse,
      );
    });
  });
}

void _registerClearDeletesDiskSlotsEvenWhenTheNativeStoreIsUnavailable() {
  test(
    'clear deletes disk slots even when the native store is unavailable',
    () async {
      await _withTempDirectory((applicationSupport) async {
        final service = _service(applicationSupport);
        await service.recordCarrier(
          sha256Hex: _fingerprint(1313),
          byteLength: 1313,
        );
        final slot = File(
          path.join(
            _indexDirectory(applicationSupport).path,
            'stego_local_index_a.cvti',
          ),
        );
        expect(await slot.exists(), isTrue);
        protectedStore.uninstall();

        await expectLater(
          service.clear(),
          throwsA(
            isA<ToolboxStegoLocalIndexException>().having(
              (error) => error.code,
              'code',
              ToolboxStegoLocalIndexError.unavailable,
            ),
          ),
        );
        expect(await slot.exists(), isFalse);
      });
    },
  );
}

void _registerClearRepairsACrashAfterOnlyOneTombstoneWrite() {
  test('clear repairs a crash after only one tombstone write', () async {
    await _withTempDirectory((applicationSupport) async {
      final service = _service(applicationSupport);
      await service.recordCarrier(
        sha256Hex: _fingerprint(1314),
        byteLength: 1314,
      );
      final activeRecord = Uint8List.fromList(protectedStore.stored!);
      expect(await service.clear(), isTrue);
      final tombstone = Uint8List.fromList(protectedStore.stored!);

      // Model the retained Windows A/B state after a crash between the two
      // overwrite rounds: current is a tombstone, previous is the old key.
      protectedStore.stored = Uint8List.fromList(tombstone);
      protectedStore.previous = Uint8List.fromList(activeRecord);

      expect(await service.clear(), isFalse);
      expect(protectedStore.stored, isNot(orderedEquals(activeRecord)));
      expect(protectedStore.previous, isNot(orderedEquals(activeRecord)));
    });
  });
}

void _registerProtectedStoreCASConflictIsRereadAndRetried() {
  test('protected-store CAS conflict is reread and retried', () async {
    await _withTempDirectory((applicationSupport) async {
      protectedStore.conflictsRemaining = 1;
      final service = _service(applicationSupport);

      await service.recordCarrier(
        sha256Hex: _fingerprint(1321),
        byteLength: 1321,
      );

      expect(
        protectedStore.calls.where((call) => call.method == 'compareAndWrite'),
        hasLength(2),
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1321),
          byteLength: 1321,
        ),
        isTrue,
      );
    });
  });
}

void _registerPostCommitPlatformErrorIsReconciledByAnOrderedRead() {
  test('steganography index post-commit platform error is reconciled by an ordered read', () async {
    await _withTempDirectory((applicationSupport) async {
      protectedStore.throwAfterNextWrite = true;
      final service = ToolboxStegoLocalIndexService(
        applicationSupportDirectoryProvider: () async => applicationSupport,
        protectedStoreSupportedForTesting: true,
        protectedStoreCallBudgetForTesting: const Duration(milliseconds: 300),
      );

      await service.recordCarrier(
        sha256Hex: _fingerprint(1331),
        byteLength: 1331,
      );

      expect(
        protectedStore.calls.take(4).map((call) => call.method).toList(),
        <String>['read', 'read', 'compareAndWrite', 'read'],
      );
      expect(
        await service.recognizesCarrier(
          sha256Hex: _fingerprint(1331),
          byteLength: 1331,
        ),
        isTrue,
      );
    });
  });
}

ToolboxStegoLocalIndexService _service(Directory documents) {
  return ToolboxStegoLocalIndexService(
    applicationSupportDirectoryProvider: () async => documents,
    protectedStoreSupportedForTesting: true,
  );
}

Directory _indexDirectory(Directory documents) {
  return Directory(path.join(documents.path, 'cipher_vault', 'steganography'));
}

String _fingerprint(int value) {
  return sha256.convert(utf8.encode('carrier-$value')).toString();
}

Future<void> _flipLastByte(File file) async {
  final bytes = await file.readAsBytes();
  bytes[bytes.length - 1] ^= 0x01;
  await file.writeAsBytes(bytes, flush: true);
}

Future<void> _withTempDirectory(
  Future<void> Function(Directory applicationSupport) body,
) async {
  final applicationSupport = await Directory.systemTemp.createTemp(
    'cvt-stego-support-',
  );
  try {
    await body(applicationSupport);
  } finally {
    if (await applicationSupport.exists()) {
      await applicationSupport.delete(recursive: true);
    }
  }
}

final class ProtectedStoreHarness {
  ProtectedStoreHarness(this.channel);

  final MethodChannel channel;
  final List<MethodCall> calls = <MethodCall>[];

  Uint8List? stored;
  Uint8List? previous;
  String? storageKey;
  int conflictsRemaining = 0;
  bool throwAfterNextWrite = false;

  void install() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, _handle);
  }

  void uninstall() {
    TestDefaultBinaryMessengerBinding.instance.defaultBinaryMessenger
        .setMockMethodCallHandler(channel, null);
  }

  void reset() {
    stored = null;
    previous = null;
    storageKey = null;
    conflictsRemaining = 0;
    throwAfterNextWrite = false;
    calls.clear();
  }

  Future<Object?> _handle(MethodCall call) async {
    calls.add(call);
    final arguments = call.arguments! as Map<Object?, Object?>;
    final callStorageKey = arguments['storageKey']! as String;
    expect(callStorageKey, matches(RegExp(r'^[0-9a-f]{64}$')));
    storageKey ??= callStorageKey;
    expect(callStorageKey, storageKey);

    if (call.method == 'read') {
      return stored == null ? null : Uint8List.fromList(stored!);
    }
    expect(call.method, 'compareAndWrite');
    final expectedPresent = arguments['expectedPresent']! as bool;
    final expected = arguments['expectedBytes'] as Uint8List?;
    final value = arguments['valueBytes']! as Uint8List;
    expect(expectedPresent, expected != null);
    expect(value, hasLength(136));

    if (conflictsRemaining > 0) {
      conflictsRemaining -= 1;
      return 'conflict';
    }
    final casMatches = expectedPresent
        ? _bytesEqual(stored, expected)
        : stored == null;
    if (!casMatches) {
      return 'conflict';
    }
    previous = stored == null ? null : Uint8List.fromList(stored!);
    stored = Uint8List.fromList(value);
    if (throwAfterNextWrite) {
      throwAfterNextWrite = false;
      throw PlatformException(code: 'post_commit_verification_failed');
    }
    return 'written';
  }
}

final class _DirectProtectedStoreChannel extends MethodChannel {
  _DirectProtectedStoreChannel()
    : super('${ToolboxPasswordVaultRollbackAnchorService.channelName}.direct');

  Uint8List? stored;
  Uint8List? lastReadResult;

  @override
  Future<T?> invokeMethod<T>(String method, [dynamic arguments]) async {
    final callArguments = arguments! as Map<Object?, Object?>;
    if (method == 'read') {
      final result = stored == null ? null : Uint8List.fromList(stored!);
      lastReadResult = result;
      return result as T?;
    }
    expect(method, 'compareAndWrite');
    final expectedPresent = callArguments['expectedPresent']! as bool;
    final expected = callArguments['expectedBytes'] as Uint8List?;
    final value = callArguments['valueBytes']! as Uint8List;
    final matches = expectedPresent
        ? _bytesEqual(stored, expected)
        : stored == null;
    if (!matches) {
      return 'conflict' as T;
    }
    stored = Uint8List.fromList(value);
    return 'written' as T;
  }
}

bool _bytesEqual(Uint8List? left, Uint8List? right) {
  if (left == null || right == null || left.length != right.length) {
    return left == null && right == null;
  }
  var difference = 0;
  for (var index = 0; index < left.length; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference == 0;
}
