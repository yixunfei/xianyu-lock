@Tags(<String>['slow'])
library;

import 'dart:io';

import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_page_streaming_creation.dart';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/veracrypt/veracrypt_management_picker.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('staging cleanup only removes an acquired session', () async {
    final root = await Directory.systemTemp.createTemp('staging-test-');
    addTearDown(() => root.delete(recursive: true));
    final existing = await root.createTemp('session_');
    final marker = await File('${existing.path}/old.hc').writeAsBytes([7]);
    final failed = VeraCryptCreationStaging();
    await expectLater(
      failed.createIn(_FailingRoot(root)),
      throwsA(isA<FileSystemException>()),
    );
    await failed.clear();
    final active = VeraCryptCreationStaging();
    final child = await active.createIn(root);
    await active.clear();
    expect(await child.exists(), isFalse);
    expect(await marker.readAsBytes(), [7]);
  });
  _registerFilePickerTest();
  _registerRejectsActiveContainerTest();
  _registerFolderPickerTest();
  _registerFolderRevalidationTest();
}

void _registerFilePickerTest() {
  test('management file picker adopts validated regular files', () async {
    final root = await Directory.systemTemp.createTemp('vc-mgmt-picker-');
    try {
      final first = File('${root.path}${Platform.pathSeparator}first.bin');
      final second = File('${root.path}${Platform.pathSeparator}second.txt');
      final container = File(
        '${root.path}${Platform.pathSeparator}container.hc',
      );
      await first.writeAsBytes(<int>[1, 2, 3], flush: true);
      await second.writeAsBytes(<int>[], flush: true);
      await container.writeAsBytes(List<int>.filled(64, 0), flush: true);

      final selected = await pickVeraCryptManagementFilesPurposeBound(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'management-picker-test',
        allowMultiple: true,
        excludedContainerPath: container.path,
        pickerForTesting: ({required purpose, required allowMultiple}) async {
          expect(purpose, 'management-picker-test');
          expect(allowMultiple, isTrue);
          return <PlatformFile>[
            PlatformFile(
              name: 'provider-name-is-not-authoritative.bin',
              path: first.path,
              size: 3,
            ),
            PlatformFile(name: 'second.txt', path: second.path, size: 0),
          ];
        },
      );

      expect(selected, isNotNull);
      expect(selected!.map((file) => file.name), <String>[
        'first.bin',
        'second.txt',
      ]);
      expect(
        selected.every((file) => file.relativeParentSegments.isEmpty),
        isTrue,
      );
    } finally {
      await root.delete(recursive: true);
    }
  });
}

void _registerRejectsActiveContainerTest() {
  test(
    'management file picker rejects the active container as a source',
    () async {
      final root = await Directory.systemTemp.createTemp('vc-mgmt-self-');
      try {
        final container = File(
          '${root.path}${Platform.pathSeparator}container.hc',
        );
        await container.writeAsBytes(List<int>.filled(64, 0), flush: true);

        await expectLater(
          pickVeraCryptManagementFilesPurposeBound(
            interactionCoordinator: ToolboxPickerInteractionCoordinator(),
            purpose: 'management-picker-self-test',
            allowMultiple: false,
            excludedContainerPath: container.path,
            pickerForTesting:
                ({required purpose, required allowMultiple}) async {
                  return <PlatformFile>[
                    PlatformFile(
                      name: 'tiny-test.txt',
                      path: container.path,
                      size: 64,
                    ),
                  ];
                },
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
      } finally {
        await root.delete(recursive: true);
      }
    },
  );
}

void _registerFolderPickerTest() {
  test('folder picker creates a bounded relative import plan', () async {
    final parent = await Directory.systemTemp.createTemp('vc-mgmt-folder-');
    final root = Directory('${parent.path}${Platform.pathSeparator}bundle');
    try {
      await root.create();
      final nested = Directory('${root.path}${Platform.pathSeparator}nested');
      final empty = Directory('${root.path}${Platform.pathSeparator}empty');
      await nested.create();
      await empty.create();
      await File('${root.path}${Platform.pathSeparator}root.txt')
          .writeAsString('root', flush: true);
      await File('${nested.path}${Platform.pathSeparator}child.bin')
          .writeAsBytes(<int>[4, 5, 6], flush: true);

      final plan = await pickVeraCryptManagementFolderPurposeBound(
        interactionCoordinator: ToolboxPickerInteractionCoordinator(),
        purpose: 'management-folder-test',
        excludedContainerPath:
            '${parent.path}${Platform.pathSeparator}container.hc',
        directoryPickerForTesting: () async => root.path,
      );

      expect(plan, isNotNull);
      expect(plan!.files.map((file) => file.name).toSet(), <String>{
        'root.txt',
        'child.bin',
      });
      expect(
        plan.files
            .singleWhere((file) => file.name == 'child.bin')
            .relativeParentSegments,
        <String>['bundle', 'nested'],
      );
      expect(plan.relativeDirectories, contains(equals(<String>['bundle'])));
      expect(
        plan.relativeDirectories,
        contains(equals(<String>['bundle', 'empty'])),
      );
      expect(
        plan.relativeDirectories,
        contains(equals(<String>['bundle', 'nested'])),
      );
    } finally {
      await parent.delete(recursive: true);
    }
  });
}

void _registerFolderRevalidationTest() {
  test('folder source revalidation rejects a path outside the root', () async {
    final parent = await Directory.systemTemp.createTemp('vc-mgmt-outside-');
    final root = Directory('${parent.path}${Platform.pathSeparator}root');
    final outside = File('${parent.path}${Platform.pathSeparator}outside.bin');
    try {
      await root.create();
      await outside.writeAsBytes(<int>[1], flush: true);
      final plan = VeraCryptManagementFolderPlan(
        rootAbsolutePath: root.path,
        files: const <VeraCryptManagementPickedFile>[],
        relativeDirectories: const <List<String>>[],
      );
      final source = VeraCryptManagementPickedFile(
        absolutePath: outside.path,
        name: 'outside.bin',
      );

      await expectLater(
        validateVeraCryptManagementFolderSource(plan, source),
        throwsA(isA<ToolboxCryptoException>()),
      );
    } finally {
      await parent.delete(recursive: true);
    }
  });
}

final class _FailingRoot extends Fake implements Directory {
  _FailingRoot(this.root);
  final Directory root;
  @override
  Future<Directory> createTemp([String? prefix]) async =>
      throw const FileSystemException();
  @override
  Future<bool> exists() => root.exists();
  @override
  Future<FileSystemEntity> delete({bool recursive = false}) =>
      root.delete(recursive: recursive);
}
