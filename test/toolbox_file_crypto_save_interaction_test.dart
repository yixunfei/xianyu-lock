import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/ui/features/file_crypto/file_crypto_output_export.dart'
    show resolveFileCryptoTemporaryExportTarget;

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/pages/toolbox_crypto_security_test_api.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  _registerFileCryptoPathOnlyCancellationNeverBecomesAFallbackExport();

  _registerFileCryptoPathOnlyPickerWaitsForResumeAndRefocusBefore();

  _registerFileCryptoHiddenBoundaryRejectsALatePathWithoutFilesystemIO();

  _registerSecondFileCryptoSavePathPickerReplacesAStaleProviderError();

  _registerFileCryptoSavePathTimeoutRejectsItsLatePlatformResult();

  _registerFileCryptoUsesAUniqueAppOwnedFallbackOnlyForUnimplemented();
  _registerLongExportNames();

  _registerFileCryptoRejectsRelativeSavePathsBeforeExportWork();

  _registerFileCryptoCurrentStateLossCancelsBeforeFallbackDirectoryWork();
}

void _registerFileCryptoPathOnlyCancellationNeverBecomesAFallbackExport() {
  test(
    'File Crypto path-only cancellation never becomes a fallback export',
    () async {
      final directory = _temporaryDirectory('cancel');
      final result = await resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        isCurrent: () => true,
        savePicker: () async => null,
        fallbackExportDirectory: directory,
      );

      expect(
        result.outcome,
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
      expect(result.path, isNull);
      expect(directory.listSync(), isEmpty);
    },
  );
}

void _registerFileCryptoPathOnlyPickerWaitsForResumeAndRefocusBefore() {
  test('File Crypto path-only picker waits for resume and refocus before '
      'authorizing a target', () async {
    final directory = _temporaryDirectory('resume');
    final target = File(path.join(directory.path, 'resumed-output.bin'));
    final coordinator = ToolboxPickerInteractionCoordinator();
    final picker = Completer<String?>();
    var authorizeCalls = 0;
    var settled = false;
    final operation = resolveFileCryptoTemporaryExportTargetForTesting(
      interactionCoordinator: coordinator,
      isCurrent: () => true,
      savePicker: () => picker.future,
      fallbackExportDirectory: directory,
      authorizeAfterPicker: () async {
        authorizeCalls += 1;
        return true;
      },
    ).whenComplete(() => settled = true);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.inactive);
    coordinator.updateViewFocused(false);
    picker.complete(target.path);
    await Future<void>.delayed(Duration.zero);
    expect(settled, isFalse);
    expect(authorizeCalls, 0);

    coordinator.updateLifecycle(ToolboxPickerHostLifecycle.resumed);
    await Future<void>.delayed(Duration.zero);
    expect(settled, isFalse);
    coordinator.updateViewFocused(true);

    final result = await operation;
    expect(result.outcome, ToolboxPickerSavePathOutcome.selected);
    expect(result.path, path.normalize(target.absolute.path));
    expect(authorizeCalls, 1);
    expect(target.existsSync(), isFalse);
  });
}

void _registerFileCryptoHiddenBoundaryRejectsALatePathWithoutFilesystemIO() {
  test(
    'File Crypto hidden boundary rejects a late path without filesystem I/O',
    () async {
      final directory = _temporaryDirectory('hidden');
      final target = File(path.join(directory.path, 'late-output.bin'));
      final coordinator = ToolboxPickerInteractionCoordinator();
      final picker = Completer<String?>();
      final operation = resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: coordinator,
        isCurrent: () => true,
        savePicker: () => picker.future,
        fallbackExportDirectory: directory,
      );

      coordinator.updateLifecycle(ToolboxPickerHostLifecycle.hidden);
      final result = await operation;
      expect(
        result.outcome,
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
      picker.complete(target.path);
      await Future<void>.delayed(Duration.zero);
      expect(target.existsSync(), isFalse);
      expect(directory.listSync(), isEmpty);
    },
  );
}

void _registerSecondFileCryptoSavePathPickerReplacesAStaleProviderError() {
  test(
    'second File Crypto save-path picker replaces a stale provider error',
    () async {
      final directory = _temporaryDirectory('replace');
      final target = File(path.join(directory.path, 'winning-output.bin'));
      final coordinator = ToolboxPickerInteractionCoordinator();
      final firstPicker = Completer<String?>();
      final secondPicker = Completer<String?>();

      final first = resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: coordinator,
        isCurrent: () => true,
        savePicker: () => firstPicker.future,
        fallbackExportDirectory: directory,
      );
      final second = resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: coordinator,
        isCurrent: () => true,
        savePicker: () => secondPicker.future,
        fallbackExportDirectory: directory,
      );

      expect(
        (await first).outcome,
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
      secondPicker.complete(target.path);
      final secondResult = await second;
      expect(secondResult.outcome, ToolboxPickerSavePathOutcome.selected);
      expect(secondResult.path, path.normalize(target.absolute.path));

      firstPicker.completeError(StateError(r'provider failed at L:\private'));
      await Future<void>.delayed(Duration.zero);
      expect(target.existsSync(), isFalse);
    },
  );
}

void _registerFileCryptoSavePathTimeoutRejectsItsLatePlatformResult() {
  test(
    'File Crypto save-path timeout rejects its late platform result',
    () async {
      final directory = _temporaryDirectory('timeout');
      final target = File(path.join(directory.path, 'late-timeout.bin'));
      final picker = Completer<String?>();
      final result = await resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        isCurrent: () => true,
        savePicker: () => picker.future,
        fallbackExportDirectory: directory,
        pickerTimeout: const Duration(milliseconds: 10),
      );

      expect(
        result.outcome,
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
      picker.complete(target.path);
      await Future<void>.delayed(Duration.zero);
      expect(target.existsSync(), isFalse);
      expect(directory.listSync(), isEmpty);
    },
  );
}

void _registerFileCryptoUsesAUniqueAppOwnedFallbackOnlyForUnimplemented() {
  test('File Crypto uses a unique app-owned fallback only for unimplemented '
      'desktop pickers', () async {
    final directory = _temporaryDirectory('fallback');
    final existing = File(path.join(directory.path, 'file-crypto-export.bin'))
      ..writeAsBytesSync(const <int>[1, 2, 3], flush: true);
    var authorizeCalls = 0;

    final result = await resolveFileCryptoTemporaryExportTargetForTesting(
      interactionCoordinator: ToolboxPickerInteractionCoordinator(),
      isCurrent: () => true,
      savePicker: () async => throw UnimplementedError(),
      fallbackExportDirectory: directory,
      authorizeAfterPicker: () async {
        authorizeCalls += 1;
        return true;
      },
    );

    expect(result.outcome, ToolboxPickerSavePathOutcome.selected);
    expect(
      result.path,
      path.normalize(
        File(path.join(directory.path, 'file-crypto-export_1.bin'))
            .absolute
            .path,
      ),
    );
    expect(result.automatic, isTrue);
    expect(authorizeCalls, 1);
    expect(existing.readAsBytesSync(), const <int>[1, 2, 3]);
    expect(File(result.path!).existsSync(), isFalse);
  });
}

void _registerLongExportNames() {
  test(
    'fallback export budgets UTF-8 for the actual collision number',
    () async {
      final directory = _temporaryDirectory('names');
      final name = '${'文' * 83}a.vsc';
      expect(utf8.encode(name), hasLength(254));
      final original = File(path.join(directory.path, name));
      await original.writeAsBytes([42]);
      for (var index = 1; index <= 10; index++) {
        final result = await resolveFileCryptoTemporaryExportTarget(
          dialogTitle: 'Test',
          fileName: name,
          extension: 'vsc',
          interactionCoordinator: ToolboxPickerInteractionCoordinator(),
          isCurrent: () => true,
          savePicker: () async => throw UnimplementedError(),
          fallbackExportDirectoryForTesting: directory,
        );
        final leaf = path.basename(result.path!);
        expect(utf8.encode(leaf).length, lessThanOrEqualTo(255));
        expect(leaf, '${'文' * (index == 10 ? 82 : 83)}_$index.vsc');
        await File(result.path!).writeAsBytes([index]);
      }
      expect(await original.readAsBytes(), [42]);
    },
  );
}

void _registerFileCryptoRejectsRelativeSavePathsBeforeExportWork() {
  test('File Crypto rejects relative save paths before export work', () async {
    final directory = _temporaryDirectory('relative');

    await expectLater(
      resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        isCurrent: () => true,
        savePicker: () async => r'relative\output.bin',
        fallbackExportDirectory: directory,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(directory.listSync(), isEmpty);
  });
}

void _registerFileCryptoCurrentStateLossCancelsBeforeFallbackDirectoryWork() {
  test(
    'File Crypto current-state loss cancels before fallback directory work',
    () async {
      final directory = _temporaryDirectory('current');
      var current = true;

      final result = await resolveFileCryptoTemporaryExportTargetForTesting(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        isCurrent: () => current,
        savePicker: () async => throw UnimplementedError(),
        fallbackExportDirectory: directory,
        authorizeAfterPicker: () async {
          current = false;
          return true;
        },
      );

      expect(
        result.outcome,
        ToolboxPickerSavePathOutcome.cancelledBeforeCommit,
      );
      expect(directory.listSync(), isEmpty);
    },
  );
}

Directory _temporaryDirectory(String suffix) {
  final directory = Directory.systemTemp.createTempSync(
    'cvt_file_crypto_save_${suffix}_',
  );
  addTearDown(() {
    if (directory.existsSync()) {
      directory.deleteSync(recursive: true);
    }
  });
  return directory;
}
