@Tags(<String>['slow'])
library;

import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/i18n/app_i18n_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

final pickerCancellationActions =
    <String, void Function(ToolboxPickerInteractionCoordinator)>{
      'hidden': (coordinator) =>
          coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden),
      'paused': (coordinator) =>
          coordinator.updateLifecycle(ToolboxPickerHostLifecycle.paused),
      'detached': (coordinator) =>
          coordinator.updateLifecycle(ToolboxPickerHostLifecycle.detached),
      'reset': (coordinator) => coordinator.reset(),
      'dispose': (coordinator) => coordinator.dispose(),
    };

void main() {
  tearDown(AppI18nCatalog.resetForTesting);

  _registerVeraCryptDesktopSaveCommitsTransactionallyExposesBasenameAnd();

  _registerVeraCryptDesktopSaveNeverTruncatesAnExistingDestination();

  _registerVeraCryptInactiveAndUnfocusedPickerWaitsForTheSameHostBefore();

  for (final action in pickerCancellationActions.entries) {
    test(
      'VeraCrypt ${action.key} boundary wipes bytes and ignores a late picker',
      () async {
        final coordinator = ToolboxPickerInteractionCoordinator();
        final picker = Completer<String?>();
        final ownedBytes = _ownedBytes(0x61);
        var localCalls = 0;
        final operation = saveOwnedVeraCryptBytesPurposeBoundForTesting(
          interactionCoordinator: coordinator,
          purpose: 'veracrypt-${action.key}-late-picker',
          ownedBytes: ownedBytes,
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

        action.value(coordinator);
        final result = await operation;
        expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
        expect(localCalls, 0);
        expect(ownedBytes, everyElement(0));

        picker.complete(r'L:\private\late-container.hc');
        await Future<void>.delayed(Duration.zero);
        expect(localCalls, 0);
      },
    );
  }

  _registerVeraCryptFocusLossDuringLocalMaterializationCancelsBeforeCommit();

  _registerVeraCryptMobileProviderTimeoutIsIndeterminateAndWipesItsLocal();

  _registerVeraCryptProviderAdoptionTimeoutIsIndeterminateWhileInactive();

  _registerVeraCryptMobileProviderCommitExposesOnlyABasenameAndWipesBytes();

  _registerUnverifiedProviderCopies();

  _registerVeraCryptSecondSaveReplacesAndWipesTheFirstInteraction();

  _registerVeraCryptPathOnlyFATExportWaitsForResumeAndRefocusWithout();

  _registerVeraCryptPathOnlyFATExportRejectsALateHiddenPickerPath();

  _registerVeraCryptPathOnlyFATExportUsesAUniqueAppOwnedFallbackOnly();

  _registerVeraCryptPathOnlyFATExportKeepsCancellationDistinctFromFallback();

  _registerVeraCryptCreateActionsRemainUsableAt375dpAnd48dp();
}

void _registerVeraCryptDesktopSaveCommitsTransactionallyExposesBasenameAnd() {
  test('VeraCrypt desktop save commits transactionally, exposes basename, and '
      'wipes its owned buffer', () async {
    final directory = Directory.systemTemp.createTempSync(
      'cvt_veracrypt_save_',
    );
    addTearDown(() {
      if (directory.existsSync()) {
        directory.deleteSync(recursive: true);
      }
    });
    final target = File('${directory.path}/created-container.hc');
    final ownedBytes = _ownedBytes(0x31);
    final expected = Uint8List.fromList(ownedBytes);

    final result = await saveOwnedVeraCryptBytesPurposeBoundForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      purpose: 'veracrypt-create-container-save',
      ownedBytes: ownedBytes,
      isCurrent: () => true,
      picker: _pickerReturning(target.path),
    );

    expect(result.outcome, ToolboxPickerSaveOutcome.committed);
    expect(result.displayedName, 'created-container.hc');
    expect(result.displayedName, isNot(contains(directory.path)));
    expect(await target.readAsBytes(), expected);
    expect(ownedBytes, everyElement(0));
    expected.fillRange(0, expected.length, 0);
  });
}

void _registerVeraCryptDesktopSaveNeverTruncatesAnExistingDestination() {
  test(
    'VeraCrypt desktop save never truncates an existing destination',
    () async {
      final directory = Directory.systemTemp.createTempSync(
        'cvt_veracrypt_existing_',
      );
      addTearDown(() {
        if (directory.existsSync()) {
          directory.deleteSync(recursive: true);
        }
      });
      final target = File('${directory.path}/existing.hc');
      final sentinel = Uint8List.fromList(<int>[9, 8, 7, 6, 5]);
      await target.writeAsBytes(sentinel, flush: true);
      final ownedBytes = _ownedBytes(0x41);

      await expectLater(
        saveOwnedVeraCryptBytesPurposeBoundForTesting(
          interactionCoordinator: ToolboxPickerInteractionCoordinator(),
          purpose: 'veracrypt-create-container-existing',
          ownedBytes: ownedBytes,
          isCurrent: () => true,
          picker: _pickerReturning(target.path),
        ),
        throwsA(isA<ToolboxCryptoFileWriteException>()),
      );

      expect(await target.readAsBytes(), sentinel);
      expect(ownedBytes, everyElement(0));
    },
  );
}

void _registerVeraCryptInactiveAndUnfocusedPickerWaitsForTheSameHostBefore() {
  test('VeraCrypt inactive and unfocused picker waits for the same host before '
      'borrowing bytes', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    final ownedBytes = _ownedBytes(0x51);
    var localCalls = 0;
    Uint8List? borrowedBytes;
    final operation = saveOwnedVeraCryptBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'veracrypt-provider-wait',
      ownedBytes: ownedBytes,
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
            borrowedBytes = bytes;
            cancellationCheckpoint();
            return pickedPath;
          },
    );

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    picker.complete(r'L:\safe\resumed-container.hc');
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 0);
    expect(ownedBytes, isNot(everyElement(0)));

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(localCalls, 0);

    coordinator.updateViewFocused(true);
    final result = await operation;
    expect(result.outcome, ToolboxPickerSaveOutcome.committed);
    expect(result.displayedName, 'resumed-container.hc');
    expect(identical(borrowedBytes, ownedBytes), isTrue);
    expect(ownedBytes, everyElement(0));
  });
}

void
_registerVeraCryptFocusLossDuringLocalMaterializationCancelsBeforeCommit() {
  test(
    'VeraCrypt focus loss during local materialization cancels before commit '
    'and wipes bytes',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final enteredMaterialization = Completer<void>();
      final releaseMaterialization = Completer<void>();
      final ownedBytes = _ownedBytes(0x66);
      final operation = saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: coordinator,
        purpose: 'veracrypt-materialization-focus-loss',
        ownedBytes: ownedBytes,
        isCurrent: () => true,
        picker: _pickerReturning(r'L:\safe\focus-loss-container.hc'),
        localSave:
            ({
              required pickedPath,
              required bytes,
              required cancellationCheckpoint,
            }) async {
              enteredMaterialization.complete();
              await releaseMaterialization.future;
              cancellationCheckpoint();
              return pickedPath;
            },
      );

      await enteredMaterialization.future;
      coordinator.updateViewFocused(false);
      releaseMaterialization.complete();
      final result = await operation;
      expect(result.outcome, ToolboxPickerSaveOutcome.cancelledBeforeCommit);
      expect(ownedBytes, everyElement(0));
    },
  );
}

void _registerVeraCryptMobileProviderTimeoutIsIndeterminateAndWipesItsLocal() {
  test('VeraCrypt mobile provider timeout is indeterminate and wipes its local '
      'buffer before a late result', () async {
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    final ownedBytes = _ownedBytes(0x71);
    Uint8List? providerBytes;

    final result = await saveOwnedVeraCryptBytesPurposeBoundForTesting(
      interactionCoordinator: coordinator,
      purpose: 'veracrypt-provider-timeout',
      ownedBytes: ownedBytes,
      isCurrent: () => true,
      picker:
          ({
            required dialogTitle,
            required fileName,
            required extension,
            required bytes,
          }) {
            providerBytes = bytes;
            return picker.future;
          },
      platformWritesBytes: true,
      pickerTimeout: const Duration(milliseconds: 10),
    );

    expect(identical(providerBytes, ownedBytes), isTrue);
    expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
    expect(result.platformCopyIrrevocable, isTrue);
    expect(ownedBytes, everyElement(0));

    picker.complete(r'L:\private\late-provider-container.hc');
    await Future<void>.delayed(Duration.zero);
    expect(coordinator.active, isNull);
  });
}

void _registerVeraCryptProviderAdoptionTimeoutIsIndeterminateWhileInactive() {
  test(
    'VeraCrypt provider adoption timeout is indeterminate while inactive',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final picker = Completer<String?>();
      final ownedBytes = _ownedBytes(0x74);
      var localCalls = 0;
      final operation = saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: coordinator,
        purpose: 'veracrypt-provider-adoption-timeout',
        ownedBytes: ownedBytes,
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
        platformWritesBytes: true,
        adoptionTimeout: const Duration(milliseconds: 10),
      );

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
      picker.complete(r'L:\private\inactive-provider-container.hc');
      final result = await operation;

      expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
      expect(result.platformCopyIrrevocable, isTrue);
      expect(localCalls, 0);
      expect(ownedBytes, everyElement(0));
      expect(coordinator.active, isNull);
    },
  );
}

void _registerVeraCryptMobileProviderCommitExposesOnlyABasenameAndWipesBytes() {
  test(
    'VeraCrypt mobile provider commit exposes only a basename and wipes bytes',
    () async {
      final root = await Directory.systemTemp.createTemp('cvt-provider-');
      addTearDown(() => root.delete(recursive: true));
      final ownedBytes = _ownedBytes(0x76);
      Uint8List? providerBytes;
      final result = await saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'veracrypt-mobile-provider-commit',
        ownedBytes: ownedBytes,
        isCurrent: () => true,
        picker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) async {
              providerBytes = bytes;
              final file = File(path.join(root.path, 'mobile-container.hc'));
              await file.writeAsBytes(bytes!, flush: true);
              return file.path;
            },
        platformWritesBytes: true,
      );

      expect(identical(providerBytes, ownedBytes), isTrue);
      expect(result.outcome, ToolboxPickerSaveOutcome.committed);
      expect(result.displayedName, 'mobile-container.hc');
      expect(result.displayedName, isNot(contains('private')));
      expect(result.platformCopyIrrevocable, isTrue);
      expect(ownedBytes, everyElement(0));
    },
  );
}

void _registerUnverifiedProviderCopies() {
  for (final mutation in ['short', 'long', 'changed', 'missing']) {
    test('VeraCrypt provider copy is unconfirmed when $mutation', () async {
      final root = await Directory.systemTemp.createTemp('cvt-readback-');
      addTearDown(() => root.delete(recursive: true));
      final owned = _ownedBytes(0x44);
      final result = await saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'veracrypt-provider-readback',
        ownedBytes: owned,
        isCurrent: () => true,
        picker:
            ({
              required dialogTitle,
              required fileName,
              required extension,
              required bytes,
            }) async {
              final file = File(path.join(root.path, 'copy.hc'));
              final copy = bytes!.toList();
              switch (mutation) {
                case 'short':
                  copy.removeLast();
                case 'long':
                  copy.add(1);
                case 'changed':
                  copy.last ^= 1;
                case 'missing':
                  return file.path;
              }
              await file.writeAsBytes(copy, flush: true);
              return file.path;
            },
        platformWritesBytes: true,
      );
      expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
      expect(result.displayedName, isNull);
      expect(result.platformCopyIrrevocable, isTrue);
      expect(owned, everyElement(0));
    });
  }
  test(
    'VeraCrypt cannot confirm a download without a readable target',
    () async {
      final ownedBytes = _ownedBytes(0x79);
      final result = await saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'veracrypt-web-download-commit',
        ownedBytes: ownedBytes,
        isCurrent: () => true,
        picker: _pickerReturning(null),
        platformWritesBytes: true,
        webDownload: true,
      );

      expect(result.outcome, ToolboxPickerSaveOutcome.indeterminate);
      expect(result.displayedName, isNull);
      expect(result.platformCopyIrrevocable, isTrue);
      expect(ownedBytes, everyElement(0));
    },
  );
}

void _registerVeraCryptSecondSaveReplacesAndWipesTheFirstInteraction() {
  test(
    'VeraCrypt second save replaces and wipes the first interaction',
    () async {
      final coordinator = ToolboxPickerInteractionCoordinator();
      final firstPicker = Completer<String?>();
      final secondPicker = Completer<String?>();
      final firstBytes = _ownedBytes(0x81);
      final secondBytes = _ownedBytes(0x91);
      var localCalls = 0;

      final first = saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: coordinator,
        purpose: 'veracrypt-first-save',
        ownedBytes: firstBytes,
        isCurrent: () => true,
        picker: ({
          required dialogTitle,
          required fileName,
          required extension,
          required bytes,
        }) => firstPicker.future,
      );
      final second = saveOwnedVeraCryptBytesPurposeBoundForTesting(
        interactionCoordinator: coordinator,
        purpose: 'veracrypt-second-save',
        ownedBytes: secondBytes,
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
      expect(firstBytes, everyElement(0));

      secondPicker.complete(r'L:\safe\winning-container.hc');
      final secondResult = await second;
      expect(secondResult.outcome, ToolboxPickerSaveOutcome.committed);
      expect(secondResult.displayedName, 'winning-container.hc');
      expect(secondBytes, everyElement(0));
      expect(localCalls, 1);

      firstPicker.complete(r'L:\private\stale-container.hc');
      await Future<void>.delayed(Duration.zero);
      expect(localCalls, 1);
    },
  );
}

void _registerVeraCryptPathOnlyFATExportWaitsForResumeAndRefocusWithout() {
  test('VeraCrypt path-only FAT export waits for resume and refocus without '
      'creating output', () async {
    final directory = Directory.systemTemp.createTempSync(
      'cvt_veracrypt_path_wait_',
    );
    addTearDown(() {
      if (directory.existsSync()) {
        directory.deleteSync(recursive: true);
      }
    });
    final target = File('${directory.path}/selected-export.bin');
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    var settled = false;
    final operation = resolveVeraCryptNativeFatExportDestinationForTesting(
      interactionCoordinator: coordinator,
      isCurrent: () => true,
      picker: ({required dialogTitle, required fileName, required extension}) =>
          picker.future,
      fallbackDirectory: directory,
    ).whenComplete(() => settled = true);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    picker.complete(target.path);
    await Future<void>.delayed(Duration.zero);
    expect(settled, isFalse);
    expect(target.existsSync(), isFalse);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(settled, isFalse);
    coordinator.updateViewFocused(true);

    expect(await operation, path.normalize(target.absolute.path));
    expect(target.existsSync(), isFalse);
  });
}

void _registerVeraCryptPathOnlyFATExportRejectsALateHiddenPickerPath() {
  test(
    'VeraCrypt path-only FAT export rejects a late hidden picker path',
    () async {
      final directory = Directory.systemTemp.createTempSync(
        'cvt_veracrypt_path_hidden_',
      );
      addTearDown(() {
        if (directory.existsSync()) {
          directory.deleteSync(recursive: true);
        }
      });
      final target = File('${directory.path}/late-export.bin');
      final coordinator = ToolboxPickerInteractionCoordinator();
      final picker = Completer<String?>();
      final operation = resolveVeraCryptNativeFatExportDestinationForTesting(
        interactionCoordinator: coordinator,
        isCurrent: () => true,
        picker: ({
          required dialogTitle,
          required fileName,
          required extension,
        }) => picker.future,
        fallbackDirectory: directory,
      );

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);
      expect(await operation, isNull);
      picker.complete(target.path);
      await Future<void>.delayed(Duration.zero);
      expect(target.existsSync(), isFalse);
    },
  );
}

void _registerVeraCryptPathOnlyFATExportUsesAUniqueAppOwnedFallbackOnly() {
  test('VeraCrypt path-only FAT export uses a unique app-owned fallback only '
      'when the picker is unimplemented', () async {
    final directory = Directory.systemTemp.createTempSync(
      'cvt_veracrypt_path_fallback_',
    );
    addTearDown(() {
      if (directory.existsSync()) {
        directory.deleteSync(recursive: true);
      }
    });
    final existing = File('${directory.path}/veracrypt-export.bin');
    await existing.writeAsBytes(const <int>[1, 2, 3], flush: true);

    final selected = await resolveVeraCryptNativeFatExportDestinationForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      isCurrent: () => true,
      picker: ({
        required dialogTitle,
        required fileName,
        required extension,
      }) async => throw UnimplementedError(),
      fallbackDirectory: directory,
    );

    expect(
      selected,
      path.normalize(
        File('${directory.path}/veracrypt-export (1).bin').absolute.path,
      ),
    );
    expect(await existing.readAsBytes(), const <int>[1, 2, 3]);
    expect(File(selected!).existsSync(), isFalse);
  });
}

void
_registerVeraCryptPathOnlyFATExportKeepsCancellationDistinctFromFallback() {
  test(
    'VeraCrypt path-only FAT export keeps cancellation distinct from fallback',
    () async {
      final directory = Directory.systemTemp.createTempSync(
        'cvt_veracrypt_path_cancel_',
      );
      addTearDown(() {
        if (directory.existsSync()) {
          directory.deleteSync(recursive: true);
        }
      });

      final selected =
          await resolveVeraCryptNativeFatExportDestinationForTesting(
            interactionCoordinator: ToolboxPickerInteractionCoordinator(),
            isCurrent: () => true,
            picker: ({
              required dialogTitle,
              required fileName,
              required extension,
            }) async => null,
            fallbackDirectory: directory,
          );

      expect(selected, isNull);
      expect(directory.listSync().whereType<File>(), isEmpty);
    },
  );
}

void _registerVeraCryptCreateActionsRemainUsableAt375dpAnd48dp() {
  testWidgets('VeraCrypt create actions remain usable at 375dp and 48dp', (
    tester,
  ) async {
    tester.view.physicalSize = const Size(375, 812);
    tester.view.devicePixelRatio = 1;
    addTearDown(tester.view.resetPhysicalSize);
    addTearDown(tester.view.resetDevicePixelRatio);
    AppI18nCatalog.installForTesting(const <String, Map<String, String>>{
      'en': <String, String>{
        'toolbox.crypto.veracrypt.title': 'VeraCrypt',
        'toolbox.crypto.veracrypt.subtitle': 'Inspect or create a container.',
        'toolbox.crypto.veracrypt.tab.manage': 'Manage',
        'toolbox.crypto.veracrypt.tab.create': 'Create',
        'toolbox.crypto.veracrypt.create.section': 'Create container',
        'toolbox.crypto.veracrypt.create.pick_file': 'Pick source',
        'toolbox.crypto.veracrypt.create.button': 'Create',
      },
    });

    await tester.pumpWidget(
      MaterialApp(home: buildVeraCryptToolPageForTesting()),
    );
    await tester.pumpAndSettle();

    final tabs = tester.widget<SegmentedButton<VeraCryptPageSection>>(
      find.byKey(const ValueKey<String>('crypto_veracrypt_section_tabs')),
    );
    tabs.onSelectionChanged!(const <VeraCryptPageSection>{
      VeraCryptPageSection.create,
    });
    await tester.pumpAndSettle();

    final pickButton = find.byKey(
      const ValueKey<String>('crypto_veracrypt_create_pick_file_button'),
    );
    final createButton = find.byKey(
      const ValueKey<String>('crypto_veracrypt_create_container_button'),
    );
    await tester.ensureVisible(pickButton);
    await tester.pumpAndSettle();

    expect(tester.getSize(pickButton).height, greaterThanOrEqualTo(48));
    expect(tester.getSize(createButton).height, greaterThanOrEqualTo(48));
    expect(tester.takeException(), isNull);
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

Uint8List _ownedBytes(int seed) {
  return Uint8List.fromList(
    List<int>.generate(128, (index) => (seed + index) & 0xff),
  );
}
