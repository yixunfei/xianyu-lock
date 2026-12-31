import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as path;

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_security_work_admission_controller.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_save_support.dart'
    show
        persistCryptoFileAfterTypedSaveSelection,
        sanitizeCryptoFallbackFileName;
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerStaleSaveDoesNotOpenPicker();
  _registerFileExportRollback();
  _registerExportNameLimits();
  _registerDesktopCancelRemainsCancelledBeforeCommit();

  _registerDesktopSaveSelectionReplacesAnExistingRegularFile();

  _registerMobileProviderTimeoutIsIndeterminateAndBounded();

  _registerSuccessfulMobileProviderExposesBasenameOnly();

  _registerSuccessfulWebDownloadMayCommitWithoutADisclosedPath();

  _registerInactiveResultWaitsForResumeBeforeLocalWrite();

  _registerHiddenBoundaryRejectsLateDesktopPathWithoutWriting();

  _registerSecondSavePickerAtomicallyReplacesTheFirst();

  _registerMaterializationFocusLossCancelsBeforeLocalCommit();

  _registerHostileRawPathIsRejectedBeforeLocalWriterInvocation();

  for (final invalidPath in <String>[
    'L:\\safe\\nul\u0000name.bin',
    'L:\\safe\\c1\u0085name.bin',
    'L:\\safe\\bidi\u2066name.bin',
    'L:\\safe\\surrogate${String.fromCharCode(0xd800)}.bin',
    'L:\\${List<String>.filled(4097, 'x').join()}.bin',
  ]) {
    test('raw save path rejects hostile metadata before local I/O', () async {
      var localCalls = 0;
      final operation = saveCryptoBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'hostile-path-matrix',
        bytes: _bytes(),
        isCurrent: () => true,
        picker: _pickerReturning(invalidPath),
        localSave:
            ({
              required pickedPath,
              required bytes,
              required cancellationCheckpoint,
            }) async {
              localCalls += 1;
              return pickedPath;
            },
      );

      await expectLater(operation, throwsA(isA<ToolboxCryptoException>()));
      expect(localCalls, 0);
    });
  }

  _registerTransactionalRenameUncertaintyMapsToIndeterminate();

  _registerUnimplementedPickerUsesAppOwnedFallbackWithoutProviderClaim();

  group('purpose-bound path-only save picker', () {
    _registerInactiveResultIsAdoptedOnlyAfterTheSameHostResumes();

    _registerHiddenBoundaryRejectsALatePathBeforeAnyWrite();

    _registerSecondPathPickerAtomicallyRevokesTheFirstCapability();

    _registerTimeoutIsBoundedAndCannotBecomeIndeterminate();

    _registerUnimplementedPathPickerExplicitlyRequestsSafeFallback();

    _registerHostilePathMetadataIsRejectedBeforeWriterHandoff();
  });
}

void _registerStaleSaveDoesNotOpenPicker() {
  test('stale save never opens a path or byte-accepting picker', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    addTearDown(coordinator.dispose);
    for (final eager in [false, true]) {
      final result = await saveCryptoBytesPurposeBoundForTesting(
        interactionCoordinator: coordinator,
        purpose: 'stale-byte',
        bytes: _bytes(),
        isCurrent: () => false,
        platformWritesBytes: eager,
        picker: ({
          required dialogTitle,
          required fileName,
          required extension,
          required bytes,
        }) => fail('stale picker received bytes'),
      );
      expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
      expect(result.platformCopyIrrevocable, isFalse);
    }
    final result = await pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'stale-path',
      isCurrent: () => false,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          fail('stale picker requested a path'),
    );
    expect(result.outcome, ToolboxPickerSavePathOutcome.cancelledBeforeCommit);
    expect(coordinator.active, isNull);
  });
}

void _registerExportNameLimits() {
  test('app-owned filenames preserve whole Unicode scalars and extension', () {
    expect(
      sanitizeCryptoFallbackFileName('${'文' * 84}.png'),
      '${'文' * 83}.png',
    );
    expect(
      sanitizeCryptoFallbackFileName('${'😀' * 63}.VSC'),
      '${'😀' * 62}.VSC',
    );
    expect(
      sanitizeCryptoFallbackFileName('${'文' * 83}ab.bin'),
      '${'文' * 83}ab.bin',
    );
    expect(sanitizeCryptoFallbackFileName('.hidden'), '_hidden');
    expect(sanitizeCryptoFallbackFileName('CON.tar.gz'), '_CON.tar.gz');
    expect(sanitizeCryptoFallbackFileName('lPt2 .tar.gz'), '_lPt2 .tar.gz');
    expect(
      sanitizeCryptoFallbackFileName('${'文' * 71}.bin', maxBytes: 214),
      '${'文' * 70}.bin',
    );
    expect(
      sanitizeCryptoFallbackFileName('name.cvt-pending'),
      'name_cvt-pending',
    );
  });
  test('file-backed export uses short hidden siblings for pending and rollback files', () async {
    final directory = await Directory.systemTemp.createTemp('cvt-long-stego-');
    addTearDown(() => directory.delete(recursive: true));
    final source = File(path.join(directory.path, 'source'));
    final name = '${'文' * 74}ab.png';
    expect(utf8.encode(name), hasLength(228));
    final target = File(path.join(directory.path, name));
    await source.writeAsBytes([1, 2]);
    await target.writeAsBytes([3, 4]);
    final transient = <String>{};
    await persistCryptoFileAfterTypedSaveSelection(
      pickedPath: target.path,
      fallbackRequired: false,
      sourcePath: source.path,
      fallbackSegments: const [],
      fallbackFileName: name,
      maximumBytes: 64,
      cancellationCheckpoint: () {
        for (final file in directory.listSync()) {
          final leaf = path.basename(file.path);
          if (leaf.contains('.pending.') || leaf.contains('.backup.')) {
            transient.add(leaf);
          }
        }
      },
    );
    expect(transient, hasLength(2));
    for (final leaf in transient) {
      expect(utf8.encode(leaf).length, lessThanOrEqualTo(255));
      expect(leaf, startsWith('.'));
    }
    expect(await target.readAsBytes(), [1, 2]);
    expect(directory.listSync(), hasLength(2));
  });
}

void _registerFileExportRollback() {
  for (final edit in [
    [7, 8, 9],
    [7, 8, 9, 10],
  ]) {
    test(
      'file export keeps concurrent edit of length ${edit.length}',
      () async {
        final dir = await Directory.systemTemp.createTemp('cvt-edit-');
        addTearDown(() => dir.delete(recursive: true));
        final source = await File('${dir.path}/src').writeAsBytes([1, 2, 3]);
        final target = await File('${dir.path}/dst').writeAsBytes([4, 5, 6]);
        var edited = false;
        await expectLater(
          persistCryptoFileAfterTypedSaveSelection(
            pickedPath: target.path,
            fallbackRequired: false,
            sourcePath: source.path,
            fallbackSegments: const [],
            fallbackFileName: 'dst',
            maximumBytes: 64,
            cancellationCheckpoint: () {
              if (!edited &&
                  dir.listSync().any((e) => e.path.contains('.pending.'))) {
                target.writeAsBytesSync(edit);
                edited = true;
              }
            },
          ),
          throwsA(isA<Exception>()),
        );
        expect(edited, isTrue);
        expect(await target.readAsBytes(), edit);
      },
    );
  }

  for (final occupied in [false, true]) {
    test(
      'cancelled file replacement preserves the original, destination occupied: $occupied',
      () async {
        final directory = await Directory.systemTemp.createTemp(
          'file-export-rollback-',
        );
        addTearDown(() => directory.delete(recursive: true));
        final source = File('${directory.path}/output.bin');
        final target = File('${directory.path}/existing.bin');
        await source.writeAsBytes([1, 2]);
        await target.writeAsBytes([3, 4]);
        await expectLater(
          persistCryptoFileAfterTypedSaveSelection(
            pickedPath: target.path,
            fallbackRequired: false,
            sourcePath: source.path,
            fallbackSegments: const [],
            fallbackFileName: 'unused',
            maximumBytes: 64,
            cancellationCheckpoint: () {
              if (target.existsSync()) return;
              if (occupied) target.writeAsBytesSync([5, 6]);
              throw const ToolboxSecurityWorkCancelledException();
            },
          ),
          throwsA(isA<ToolboxSecurityWorkCancelledException>()),
        );
        expect(await target.readAsBytes(), occupied ? [5, 6] : [3, 4]);
        final backups = await directory
            .list()
            .where((f) => f.path.contains('.backup.'))
            .toList();
        if (occupied) {
          expect(await File(backups.single.path).readAsBytes(), [3, 4]);
        } else {
          expect(backups, isEmpty);
        }
      },
    );
  }
}

void _registerDesktopCancelRemainsCancelledBeforeCommit() {
  test('desktop cancel remains cancelled before commit', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    var localCalls = 0;
    final result = await saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'desktop-cancel',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning(null),
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localCalls += 1;
            return 'should-not-write.bin';
          },
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
    expect(result.displayedName, isNull);
    expect(result.platformCopyIrrevocable, isFalse);
    expect(localCalls, 0);
  });
}

void _registerDesktopSaveSelectionReplacesAnExistingRegularFile() {
  test('desktop save selection replaces an existing regular file', () async {
    final directory = await Directory.systemTemp.createTemp(
      'cipher_vault_save_replace_',
    );
    try {
      final target = File(
        '${directory.path}${Platform.pathSeparator}existing-output.bin',
      );
      await target.writeAsBytes(<int>[9, 8, 7], flush: true);
      final replacement = _bytes(0x5a);

      final result = await saveCryptoBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'desktop-existing-output',
        bytes: replacement,
        isCurrent: () => true,
        picker: _pickerReturning(target.path),
      );

      expect(result.outcome, ToolboxPickerSaveOutcome.committed);
      expect(result.displayedName, 'existing-output.bin');
      expect(await target.readAsBytes(), replacement);
    } finally {
      await directory.delete(recursive: true);
    }
  });
}

void _registerMobileProviderTimeoutIsIndeterminateAndBounded() {
  test('mobile provider timeout is indeterminate and bounded', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    final result = await saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'mobile-timeout',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => picker.future,
      platformWritesBytes: true,
      pickerTimeout: const Duration(milliseconds: 10),
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
    expect(result.platformCopyIrrevocable, isTrue);
    picker.complete(r'L:\private\late.bin');
    await Future<void>.delayed(Duration.zero);
  });
}

void _registerSuccessfulMobileProviderExposesBasenameOnly() {
  test('successful mobile provider exposes basename only', () async {
    final result = await saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'mobile-commit',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning(r'L:\private\account\export.bin'),
      platformWritesBytes: true,
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.committed);
    expect(result.displayedName, 'export.bin');
    expect(result.displayedName, isNot(contains('private')));
    expect(result.platformCopyIrrevocable, isTrue);
  });
}

void _registerSuccessfulWebDownloadMayCommitWithoutADisclosedPath() {
  test('successful Web download may commit without a disclosed path', () async {
    final result = await saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'web-commit',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning(null),
      platformWritesBytes: true,
      webDownload: true,
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.committed);
    expect(result.displayedName, isNull);
    expect(result.platformCopyIrrevocable, isTrue);
  });
}

void _registerInactiveResultWaitsForResumeBeforeLocalWrite() {
  test('inactive result waits for resume before local write', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    var localCalls = 0;
    final operation = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'desktop-inactive',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => picker.future,
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localCalls += 1;
            cancellationCheckpoint();
            return pickedPath;
          },
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    picker.complete(r'L:\safe\inactive.bin');
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 0);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    final result = await operation;
    expect(localCalls, 1);
    expect(result.outcome, ToolboxPickerSaveOutcome.committed);
    expect(result.displayedName, 'inactive.bin');
  });
}

void _registerHiddenBoundaryRejectsLateDesktopPathWithoutWriting() {
  test('hidden boundary rejects late desktop path without writing', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    var localCalls = 0;
    final operation = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'desktop-hidden',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => picker.future,
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localCalls += 1;
            return pickedPath;
          },
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);
    final result = await operation;
    expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
    picker.complete(r'L:\private\late-hidden.bin');
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 0);
  });
}

void _registerSecondSavePickerAtomicallyReplacesTheFirst() {
  test('second save picker atomically replaces the first', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final firstPicker = Completer<String?>();
    final secondPicker = Completer<String?>();
    var localCalls = 0;
    final first = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'first-save',
      bytes: _bytes(0x31),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => firstPicker.future,
    );
    final second = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'second-save',
      bytes: _bytes(0x41),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
        required bytes,
      }) => secondPicker.future,
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localCalls += 1;
            cancellationCheckpoint();
            return pickedPath;
          },
    );

    expect(
      (await first).outcome,
      ToolboxPickerSaveOutcome.cancelledBeforeCommit,
    );
    secondPicker.complete(r'L:\safe\winner.bin');
    final secondResult = await second;
    expect(secondResult.outcome, ToolboxPickerSaveOutcome.committed);
    expect(secondResult.displayedName, 'winner.bin');
    expect(localCalls, 1);

    firstPicker.complete(r'L:\private\stale.bin');
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 1);
  });
}

void _registerMaterializationFocusLossCancelsBeforeLocalCommit() {
  test('materialization focus loss cancels before local commit', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final enteredWrite = Completer<void>();
    final releaseWrite = Completer<void>();
    final operation = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'focus-loss-write',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning(r'L:\safe\focus.bin'),
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            enteredWrite.complete();
            await releaseWrite.future;
            cancellationCheckpoint();
            return pickedPath;
          },
    );

    await enteredWrite.future;
    coordinator.updateViewFocused(false);
    releaseWrite.complete();
    final result = await operation;
    expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
  });
}

void _registerHostileRawPathIsRejectedBeforeLocalWriterInvocation() {
  test('hostile raw path is rejected before local writer invocation', () async {
    var localCalls = 0;
    final operation = saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'hostile-path',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning('L:\\safe\\bad\u202Ename.bin'),
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            localCalls += 1;
            return pickedPath;
          },
    );

    await expectLater(operation, throwsA(isA<ToolboxCryptoException>()));
    expect(localCalls, 0);
  });
}

void _registerTransactionalRenameUncertaintyMapsToIndeterminate() {
  test('transactional rename uncertainty maps to indeterminate', () async {
    final result = await saveCryptoBytesPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'local-indeterminate',
      bytes: _bytes(),
      isCurrent: () => true,
      picker: _pickerReturning(r'L:\safe\uncertain.bin'),
      localSave:
          ({
            required pickedPath,
            required bytes,
            required cancellationCheckpoint,
          }) async {
            throw const ToolboxCryptoFileWriteException(
              ToolboxCryptoFileWriteError.commitIndeterminate,
              'commit uncertain',
            );
          },
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
    expect(result.platformCopyIrrevocable, isFalse);
  });
}

void _registerUnimplementedPickerUsesAppOwnedFallbackWithoutProviderClaim() {
  test(
    'unimplemented picker uses app-owned fallback without provider claim',
    () async {
      String? receivedPath = 'not-called';
      final result = await saveCryptoBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'fallback-save',
        bytes: _bytes(),
        isCurrent: () => true,
        picker: ({
          required dialogTitle,
          required fileName,
          required extension,
          required bytes,
        }) => Future<String?>.error(UnimplementedError()),
        localSave:
            ({
              required pickedPath,
              required bytes,
              required cancellationCheckpoint,
            }) async {
              receivedPath = pickedPath;
              cancellationCheckpoint();
              return r'L:\fallback\output.bin';
            },
        platformWritesBytes: true,
      );

      expect(receivedPath, isNull);
      expect(result.outcome, ToolboxPickerSaveOutcome.committed);
      expect(result.displayedName, 'output.bin');
      expect(result.platformCopyIrrevocable, isFalse);
    },
  );
}

void _registerInactiveResultIsAdoptedOnlyAfterTheSameHostResumes() {
  test('inactive result is adopted only after the same host resumes', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    final operation = pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          picker.future,
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    picker.complete(r'L:\safe\streamed.bin');
    var settled = false;
    operation.whenComplete(() => settled = true);
    await Future<void>.delayed(Duration.zero);
    expect(settled, isFalse);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    final result = await operation;
    expect(result.outcome, ToolboxPickerSavePathOutcome.selected);
    expect(result.path, r'L:\safe\streamed.bin');
  });
}

void _registerHiddenBoundaryRejectsALatePathBeforeAnyWrite() {
  test('hidden boundary rejects a late path before any write', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    final operation = pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'hidden-stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          picker.future,
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);
    final result = await operation;
    expect(result.outcome, ToolboxPickerSavePathOutcome.cancelledBeforeCommit);
    expect(result.path, isNull);
    picker.complete(r'L:\private\late.bin');
    await Future<void>.delayed(Duration.zero);
  });
}

void _registerSecondPathPickerAtomicallyRevokesTheFirstCapability() {
  test('second path picker atomically revokes the first capability', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final firstPicker = Completer<String?>();
    final secondPicker = Completer<String?>();
    final first = pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'first-stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          firstPicker.future,
    );
    final second = pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'second-stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          secondPicker.future,
    );

    expect(
      (await first).outcome,
      ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
    );
    secondPicker.complete(r'L:\safe\winner.bin');
    final result = await second;
    expect(result.outcome, ToolboxPickerSavePathOutcome.selected);
    expect(result.path, r'L:\safe\winner.bin');

    firstPicker.complete(r'L:\private\stale.bin');
    await Future<void>.delayed(Duration.zero);
  });
}

void _registerTimeoutIsBoundedAndCannotBecomeIndeterminate() {
  test('timeout is bounded and cannot become indeterminate', () async {
    final picker = Completer<String?>();
    final result = await pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'timed-stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          picker.future,
      pickerTimeout: const Duration(milliseconds: 10),
    );

    expect(result.outcome, ToolboxPickerSavePathOutcome.cancelledBeforeCommit);
    expect(result.path, isNull);
    picker.complete(r'L:\private\late-timeout.bin');
    await Future<void>.delayed(Duration.zero);
  });
}

void _registerUnimplementedPathPickerExplicitlyRequestsSafeFallback() {
  test('unimplemented path picker explicitly requests safe fallback', () async {
    final result = await pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'fallback-stream-export-path',
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          Future<String?>.error(UnimplementedError()),
    );

    expect(result.outcome, ToolboxPickerSavePathOutcome.fallbackRequired);
    expect(result.path, isNull);
  });
}

void _registerHostilePathMetadataIsRejectedBeforeWriterHandoff() {
  test('hostile path metadata is rejected before writer handoff', () async {
    final operation = pickCryptoSavePathPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'hostile-stream-export-path',
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
      }) async => 'L:\\safe\\bad\u202Ename.bin',
    );

    await expectLater(operation, throwsA(isA<ToolboxCryptoException>()));
  });
}

CryptoSavePickerForTesting _pickerReturning(String? path) {
  return ({
    required dialogTitle,
    required fileName,
    required extension,
    required bytes,
  }) async => path;
}

Uint8List _bytes([int seed = 0x21]) {
  return Uint8List.fromList(
    List<int>.generate(64, (index) => (seed + index) & 0xff),
  );
}
