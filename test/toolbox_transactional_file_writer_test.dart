import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory directory;

void main() {
  group('ToolboxCryptoTransactionalFileWriter', () {
    setUp(() async {
      directory = await Directory.systemTemp.createTemp(
        'cipher_vault_transactional_writer_',
      );
    });

    tearDown(() async {
      if (await directory.exists()) {
        await directory.delete(recursive: true);
      }
    });

    _registerWritesRereadsAndCommitsAPreviouslyAbsentTarget();

    _registerPreCancelledDirectorySetupCreatesNoParentSegment();

    _registerNeverTruncatesANonEmptyVictimSwappedInAsASymlink();

    _registerAnExistingTargetIsRejectedAndRemainsExact();

    _registerExplicitReplacementCommitsVerifiedBytesAndRemovesBackup();

    _registerReplacementRejectsATargetChangedAfterSelection();

    _registerCancellationBeforeCommitPreservesANewlyAppearedTarget();

    _registerRunningCancellationStopsAfterABoundedWriteChunk();

    _registerDoesNotApplyALateCancellationCheckAfterRenameCommit();

    _registerUniqueFallbackKeepsAnEarlierExportByteForByteIntact();

    _registerUniqueFallbackReservesItsRandomAndPendingSuffixBudget();

    _registerRejectsDeceptiveAndPlatformSpecialLeafNamesBeforeMutation();

    _registerRejectsUnsafeDirectTargetPathsBeforeFilesystemMutation();
  });
}

void _registerWritesRereadsAndCommitsAPreviouslyAbsentTarget() {
  test('writes, rereads, and commits a previously absent target', () async {
    final target = File(
      '${directory.path}${Platform.pathSeparator}committed.bin',
    );
    final bytes = Uint8List.fromList(
      List<int>.generate(131071, (index) => (index * 37 + 11) & 0xff),
    );

    final result = await ToolboxCryptoTransactionalFileWriter().writeNew(
      target: target,
      bytes: bytes,
    );

    expect(result.outputPath, target.absolute.path);
    expect(result.length, bytes.length);
    expect(result.sha256, hasLength(64));
    expect(await target.readAsBytes(), bytes);
    expect(await _pendingLeaves(directory), isEmpty);
  });
}

void _registerPreCancelledDirectorySetupCreatesNoParentSegment() {
  test('pre-cancelled directory setup creates no parent segment', () async {
    final child = Directory(
      '${directory.path}${Platform.pathSeparator}must-not-exist',
    );

    await expectLater(
      ToolboxCryptoTransactionalFileWriter().ensureDirectoryChain(
        root: directory,
        segments: const <String>['must-not-exist', 'nested'],
        cancellationCheckpoint: () => throw const _TestCancellation(),
      ),
      throwsA(isA<_TestCancellation>()),
    );

    expect(await child.exists(), isFalse);
  });
}

void _registerNeverTruncatesANonEmptyVictimSwappedInAsASymlink() {
  test('never truncates a non-empty victim swapped in as a symlink', () async {
    final victim = File('${directory.path}${Platform.pathSeparator}victim.bin');
    final victimSnapshot = Uint8List.fromList(
      List<int>.generate(1025, (index) => (index * 19 + 7) & 0xff),
    );
    await victim.writeAsBytes(victimSnapshot, flush: true);
    final probe = Link(
      '${directory.path}${Platform.pathSeparator}symlink-probe',
    );
    try {
      await probe.create(victim.path);
      await probe.delete();
    } on FileSystemException {
      return;
    }
    final target = File(
      '${directory.path}${Platform.pathSeparator}safe-output.bin',
    );
    final writer = ToolboxCryptoTransactionalFileWriter(
      beforePendingOpenForTesting: (pending) async {
        await pending.delete();
        await Link(pending.path).create(victim.path);
      },
    );

    await expectLater(
      writer.writeNew(
        target: target,
        bytes: Uint8List.fromList(<int>[1, 2, 3, 4, 5]),
      ),
      throwsA(
        isA<ToolboxCryptoFileWriteException>().having(
          (error) => error.code,
          'code',
          ToolboxCryptoFileWriteError.pendingFileChanged,
        ),
      ),
    );

    expect(await victim.readAsBytes(), victimSnapshot);
    expect(await target.exists(), isFalse);
    expect(await _pendingLeaves(directory), isEmpty);
  });
}

void _registerAnExistingTargetIsRejectedAndRemainsExact() {
  test('an existing target is rejected and remains exact', () async {
    final target = File(
      '${directory.path}${Platform.pathSeparator}old-target.bin',
    );
    final oldBytes = Uint8List.fromList(<int>[99, 98, 97, 96]);
    await target.writeAsBytes(oldBytes, flush: true);

    await expectLater(
      ToolboxCryptoTransactionalFileWriter().writeNew(
        target: target,
        bytes: Uint8List.fromList(<int>[1, 2, 3]),
      ),
      throwsA(
        isA<ToolboxCryptoFileWriteException>().having(
          (error) => error.code,
          'code',
          ToolboxCryptoFileWriteError.targetAlreadyExists,
        ),
      ),
    );

    expect(await target.readAsBytes(), oldBytes);
    expect(await _pendingLeaves(directory), isEmpty);
  });
}

void _registerExplicitReplacementCommitsVerifiedBytesAndRemovesBackup() {
  test(
    'explicit replacement commits verified bytes and removes backup',
    () async {
      final target = File(
        '${directory.path}${Platform.pathSeparator}replace-output.bin',
      );
      final original = Uint8List.fromList(<int>[9, 9, 8, 8, 7, 7]);
      final replacement = Uint8List.fromList(
        List<int>.generate(131077, (index) => (index * 13 + 5) & 0xff),
      );
      await target.writeAsBytes(original, flush: true);

      final result = await ToolboxCryptoTransactionalFileWriter()
          .writeReplacing(target: target, bytes: replacement);

      expect(result.outputPath, target.absolute.path);
      expect(result.length, replacement.length);
      expect(await target.readAsBytes(), replacement);
      expect(await _transactionLeaves(directory), isEmpty);
    },
  );
}

void _registerReplacementRejectsATargetChangedAfterSelection() {
  test('replacement validates the actual displaced file', () async {
    final target = await File('${directory.path}/commit-race')
        .writeAsBytes([1, 2, 3]);
    var edited = false;
    await expectLater(
      ToolboxCryptoTransactionalFileWriter(
        beforeDisplacementForTesting: (file) {
          file.writeAsBytesSync([4, 5, 6]);
          edited = true;
        },
      ).writeReplacing(target: target, bytes: Uint8List.fromList([7, 8, 9])),
      throwsA(
        isA<ToolboxCryptoFileWriteException>().having(
          (e) => e.code,
          'code',
          ToolboxCryptoFileWriteError.replacementTargetChanged,
        ),
      ),
    );
    expect(edited, isTrue);
    expect(await target.readAsBytes(), [4, 5, 6]);
  });

  test('replacement rejects a target changed after selection', () async {
    final target = File(
      '${directory.path}${Platform.pathSeparator}replace-race.bin',
    );
    final initial = Uint8List.fromList(<int>[1, 3, 5, 7]);
    final changed = Uint8List.fromList(<int>[2, 4, 6, 8]);
    await target.writeAsBytes(initial, flush: true);
    var changedOnce = false;
    final writer = ToolboxCryptoTransactionalFileWriter(
      beforeCommitForTesting: (_) async {
        if (!changedOnce) {
          changedOnce = true;
          await target.writeAsBytes(changed, flush: true);
        }
      },
    );

    await expectLater(
      writer.writeReplacing(
        target: target,
        bytes: Uint8List.fromList(<int>[10, 20, 30]),
      ),
      throwsA(
        isA<ToolboxCryptoFileWriteException>().having(
          (error) => error.code,
          'code',
          ToolboxCryptoFileWriteError.replacementTargetChanged,
        ),
      ),
    );

    expect(await target.readAsBytes(), changed);
    expect(await _transactionLeaves(directory), isEmpty);
  });
}

void _registerCancellationBeforeCommitPreservesANewlyAppearedTarget() {
  test(
    'cancellation before commit preserves a newly appeared target',
    () async {
      final target = File(
        '${directory.path}${Platform.pathSeparator}appearing-target.bin',
      );
      final oldBytes = Uint8List.fromList(<int>[4, 8, 15, 16, 23, 42]);
      var cancelled = false;
      final writer = ToolboxCryptoTransactionalFileWriter(
        beforeCommitForTesting: (_) async {
          await target.writeAsBytes(oldBytes, flush: true);
          cancelled = true;
        },
      );

      await expectLater(
        writer.writeNew(
          target: target,
          bytes: Uint8List.fromList(
            List<int>.generate(4096, (index) => index & 0xff),
          ),
          cancellationCheckpoint: () {
            if (cancelled) {
              throw const _TestCancellation();
            }
          },
        ),
        throwsA(isA<_TestCancellation>()),
      );

      expect(await target.readAsBytes(), oldBytes);
      expect(await _pendingLeaves(directory), isEmpty);
    },
  );
}

void _registerRunningCancellationStopsAfterABoundedWriteChunk() {
  test('running cancellation stops after a bounded write chunk', () async {
    final target = File(
      '${directory.path}${Platform.pathSeparator}cancel-mid-write.bin',
    );
    final bytes =
        Uint8List(ToolboxCryptoTransactionalFileWriter.readChunkBytes * 2 + 17)
          ..fillRange(
            0,
            ToolboxCryptoTransactionalFileWriter.readChunkBytes * 2 + 17,
            0x5a,
          );
    var cancelled = false;
    final writer = ToolboxCryptoTransactionalFileWriter(
      afterChunkWrittenForTesting: (persistedBytes) {
        expect(
          persistedBytes,
          ToolboxCryptoTransactionalFileWriter.readChunkBytes,
        );
        cancelled = true;
      },
    );

    await expectLater(
      writer.writeNew(
        target: target,
        bytes: bytes,
        cancellationCheckpoint: () {
          if (cancelled) {
            throw const _TestCancellation();
          }
        },
      ),
      throwsA(isA<_TestCancellation>()),
    );

    expect(await target.exists(), isFalse);
    expect(await _pendingLeaves(directory), isEmpty);
    expect(bytes, everyElement(0x5a));
  });
}

void _registerDoesNotApplyALateCancellationCheckAfterRenameCommit() {
  test(
    'does not apply a late cancellation check after rename commit',
    () async {
      final target = File(
        '${directory.path}${Platform.pathSeparator}commit-boundary.bin',
      );
      final bytes = Uint8List.fromList(<int>[10, 20, 30, 40]);

      final result = await ToolboxCryptoTransactionalFileWriter().writeNew(
        target: target,
        bytes: bytes,
        cancellationCheckpoint: () {
          if (target.existsSync()) {
            throw const _TestCancellation();
          }
        },
      );

      expect(result.outputPath, target.absolute.path);
      expect(await target.readAsBytes(), bytes);
      expect(await _pendingLeaves(directory), isEmpty);
    },
  );
}

void _registerUniqueFallbackKeepsAnEarlierExportByteForByteIntact() {
  test(
    'unique fallback keeps an earlier export byte-for-byte intact',
    () async {
      final existing = File(
        '${directory.path}${Platform.pathSeparator}export.bin',
      );
      final existingBytes = Uint8List.fromList(<int>[7, 7, 7, 7]);
      final newBytes = Uint8List.fromList(<int>[8, 6, 7, 5, 3, 0, 9]);
      await existing.writeAsBytes(existingBytes, flush: true);

      final result = await ToolboxCryptoTransactionalFileWriter().writeUnique(
        directory: directory,
        preferredFileName: 'export.bin',
        bytes: newBytes,
      );

      expect(result.outputPath, isNot(existing.absolute.path));
      expect(await existing.readAsBytes(), existingBytes);
      expect(await File(result.outputPath).readAsBytes(), newBytes);
      expect(await _pendingLeaves(directory), isEmpty);
    },
  );
}

void _registerUniqueFallbackReservesItsRandomAndPendingSuffixBudget() {
  test(
    'unique fallback reserves its random and pending suffix budget',
    () async {
      final preferred = '${List<String>.filled(176, 'a').join()}.bin';
      final existing = File(
        '${directory.path}${Platform.pathSeparator}$preferred',
      );
      await existing.writeAsBytes(<int>[1], flush: true);

      final result = await ToolboxCryptoTransactionalFileWriter().writeUnique(
        directory: directory,
        preferredFileName: preferred,
        bytes: Uint8List.fromList(<int>[2, 3, 4]),
      );

      expect(result.outputPath, isNot(existing.absolute.path));
      expect(await existing.readAsBytes(), <int>[1]);
      expect(await File(result.outputPath).readAsBytes(), <int>[2, 3, 4]);
      expect(await _pendingLeaves(directory), isEmpty);
    },
  );
}

void _registerRejectsDeceptiveAndPlatformSpecialLeafNamesBeforeMutation() {
  test(
    'rejects deceptive and platform-special leaf names before mutation',
    () async {
      final writer = ToolboxCryptoTransactionalFileWriter();
      final invalidNames = <String>[
        'report:stream.bin',
        'CON.txt',
        'CON .txt',
        'LPT1.bin',
        'trailing-dot.',
        'trailing-space ',
        'bidirectional\u202Etxt.bin',
        'control\u0001.bin',
        'lone-${String.fromCharCode(0xd800)}.bin',
        '${List<String>.filled(61, '密').join()}.bin',
      ];

      for (final name in invalidNames) {
        await expectLater(
          writer.writeUnique(
            directory: directory,
            preferredFileName: name,
            bytes: Uint8List.fromList(<int>[1, 2, 3]),
          ),
          throwsA(
            isA<ToolboxCryptoFileWriteException>().having(
              (error) => error.code,
              'code',
              ToolboxCryptoFileWriteError.outputCannotBeCreated,
            ),
          ),
        );
      }

      final validUnicode = await writer.writeUnique(
        directory: directory,
        preferredFileName: '安全导出.bin',
        bytes: Uint8List.fromList(<int>[9, 8, 7]),
      );
      expect(await File(validUnicode.outputPath).readAsBytes(), <int>[9, 8, 7]);
      await File(validUnicode.outputPath).delete();
      expect(await directory.list(followLinks: false).toList(), isEmpty);
    },
  );
}

void _registerRejectsUnsafeDirectTargetPathsBeforeFilesystemMutation() {
  test(
    'rejects unsafe direct target paths before filesystem mutation',
    () async {
      final writer = ToolboxCryptoTransactionalFileWriter();
      final targets = <File>[
        File('relative-output.bin'),
        File('${directory.path}${Platform.pathSeparator}report:stream.bin'),
        File(
          '${directory.path}${Platform.pathSeparator}nested'
          '${Platform.pathSeparator}..${Platform.pathSeparator}escape.bin',
        ),
        File(
          '${directory.path}${Platform.pathSeparator}'
          'reversed\u202Egnp.bin',
        ),
        if (Platform.isWindows) File(r'\\?\C:\unsafe-device-path.bin'),
        if (Platform.isWindows)
          File(
            '${directory.path}${Platform.pathSeparator}folder:stream'
            '${Platform.pathSeparator}output.bin',
          ),
      ];

      for (final target in targets) {
        await expectLater(
          writer.writeNew(
            target: target,
            bytes: Uint8List.fromList(<int>[4, 5, 6]),
          ),
          throwsA(
            isA<ToolboxCryptoFileWriteException>().having(
              (error) => error.code,
              'code',
              ToolboxCryptoFileWriteError.outputCannotBeCreated,
            ),
          ),
        );
      }

      expect(await directory.list(followLinks: false).toList(), isEmpty);
    },
  );
}

final class _TestCancellation implements Exception {
  const _TestCancellation();
}

Future<List<FileSystemEntity>> _pendingLeaves(Directory directory) {
  return directory
      .list()
      .where((entity) => entity.path.contains('.pending.'))
      .toList();
}

Future<List<FileSystemEntity>> _transactionLeaves(Directory directory) {
  return directory
      .list(followLinks: false)
      .where(
        (entity) =>
            entity.path.contains('.pending.') ||
            entity.path.contains('.cvt-replace-') ||
            entity.path.contains('.cvt-displaced-') ||
            entity.path.contains('.cvt.backup.'),
      )
      .toList();
}
