import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/workspace/veracrypt_secure_cleanup.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_veracrypt_workspace.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  _registerOverwriteAndDeleteTest();
  _registerSymlinkBoundaryTest();
  _registerWorkspaceCleanupTest();
  _registerCleanupFailureTest();
  _registerDamagedManifestRecoveryTest();
}

void _registerOverwriteAndDeleteTest() {
  test('secure cleanup overwrites every byte before unlinking', () async {
    final root = await Directory.systemTemp.createTemp('vc_secure_cleanup_');
    addTearDown(() => _deleteTreeIfPresent(root));
    final file = File(path.join(root.path, 'plaintext.bin'));
    final plaintext = Uint8List.fromList(
      List<int>.generate(600000, (index) => (index % 251) + 1),
    );
    await file.writeAsBytes(plaintext, flush: true);

    await VeraCryptSecureCleanup.overwrite(file);

    expect(await file.length(), plaintext.length);
    expect(await file.readAsBytes(), everyElement(0));
    await file.writeAsBytes(plaintext, flush: true);
    await VeraCryptSecureCleanup.overwriteAndDelete(file);
    expect(await file.exists(), isFalse);
  });
}

void _registerSymlinkBoundaryTest() {
  test(
    'secure cleanup rejects a symlink without touching its target',
    () async {
      final root = await Directory.systemTemp.createTemp('vc_cleanup_link_');
      addTearDown(() => _deleteTreeIfPresent(root));
      final target = File(path.join(root.path, 'outside.txt'));
      final link = Link(path.join(root.path, 'workspace-content.txt'));
      await target.writeAsString('must remain untouched', flush: true);
      try {
        await link.create(target.path);
      } on FileSystemException {
        return;
      }

      await expectLater(
        VeraCryptSecureCleanup.overwriteAndDelete(File(link.path)),
        throwsA(isA<FileSystemException>()),
      );

      expect(
        await FileSystemEntity.type(link.path, followLinks: false),
        FileSystemEntityType.link,
      );
      expect(await target.readAsString(), 'must remain untouched');
    },
  );
}

void _registerWorkspaceCleanupTest() {
  test('workspace deletion securely removes the plaintext stage', () async {
    final root = await Directory.systemTemp.createTemp('vc_workspace_delete_');
    addTearDown(() => _deleteTreeIfPresent(root));
    final observed = <String>[];
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
      secureDelete: (file) async {
        observed.add(path.basename(file.path));
        await VeraCryptSecureCleanup.overwriteAndDelete(file);
      },
    );
    final allocation = await store.allocateWorkspaceDirectory();
    final stage = File(path.join(allocation.directory.path, 'content.docx'));
    await stage.writeAsString('private document body', flush: true);

    await store.deleteWorkspace(allocation.workspaceId);

    expect(observed, contains('content.docx'));
    expect(await stage.exists(), isFalse);
    expect(await allocation.directory.exists(), isFalse);
  });
}

void _registerCleanupFailureTest() {
  test(
    'workspace cleanup failure keeps plaintext controlled for retry',
    () async {
      final root = await Directory.systemTemp.createTemp('vc_cleanup_retry_');
      addTearDown(() => _deleteTreeIfPresent(root));
      final store = ToolboxVeraCryptWorkspaceStore(
        rootDirectoryProvider: () async => root,
        secureDelete: (_) async {
          throw const FileSystemException('simulated open editor handle');
        },
      );
      final allocation = await store.allocateWorkspaceDirectory();
      final stage = File(path.join(allocation.directory.path, 'content.pdf'));
      await stage.writeAsString('pending cleanup', flush: true);

      await expectLater(
        store.deleteWorkspace(allocation.workspaceId),
        throwsA(isA<FileSystemException>()),
      );

      expect(await stage.exists(), isTrue);
      expect(await allocation.directory.exists(), isTrue);
    },
  );
}

void _registerDamagedManifestRecoveryTest() {
  test('startup purge removes a workspace with damaged manifests', () async {
    final root = await Directory.systemTemp.createTemp('vc_orphan_purge_');
    addTearDown(() => _deleteTreeIfPresent(root));
    final store = ToolboxVeraCryptWorkspaceStore(
      rootDirectoryProvider: () async => root,
    );
    final allocation = await store.allocateWorkspaceDirectory();
    await File(path.join(allocation.directory.path, '.manifest.a.json'))
        .writeAsString('{ damaged', flush: true);
    await File(path.join(allocation.directory.path, 'content.pdf'))
        .writeAsString('orphaned plaintext', flush: true);

    expect(await store.purgeAll(), 1);
    expect(await allocation.directory.exists(), isFalse);
  });
}

Future<void> _deleteTreeIfPresent(Directory directory) async {
  if (await directory.exists()) {
    await directory.delete(recursive: true);
  }
}
