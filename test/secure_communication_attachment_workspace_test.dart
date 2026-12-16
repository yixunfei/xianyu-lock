import 'dart:io';

import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_artifact_io.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_attachment_export.dart';
import 'package:cipher_vault_toolbox/src/ui/features/secure_communication/secure_communication_attachment_workspace.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  late Directory root;
  late SecureCommunicationAttachmentWorkspace workspace;
  setUp(() async {
    root = await Directory.systemTemp.createTemp('cvt-attachment-workspace-');
    workspace = SecureCommunicationAttachmentWorkspace(root.path, 'session');
  });
  tearDown(() => root.delete(recursive: true));

  test('empty attempts do not consume capacity or remove other work', () async {
    final empty = await workspace.createDirectory();
    for (var i = 0; i < 64; i++) {
      await workspace.createDirectory();
    }
    expect(await workspace.entries(), isEmpty);
    await workspace.cleanupAfterFailure(empty);
    expect(await Directory(empty).exists(), isFalse);
    final other = SecureCommunicationAttachmentWorkspace(root.path, 'other');
    final unrelated = await other.createDirectory();
    await expectLater(
      workspace.reclaimInactive(unrelated),
      throwsFormatException,
    );
    expect(await Directory(unrelated).exists(), isTrue);
  });

  test('quota counts both directions, preserves retired records and permits restart', () async {
    await workspace.directory.create(recursive: true);
    for (var i = 0; i < 64; i++) {
      final prefix = i.isEven ? 'a-' : 'r-';
      final dir = Directory(
        path.join(
          workspace.directory.path,
          prefix + i.toRadixString(16).padLeft(32, '0'),
        ),
      );
      await dir.create();
      await File(path.join(dir.path, 'records.lock')).create();
    }
    final entries = await workspace.entries();
    expect(entries, hasLength(64));
    await expectLater(
      workspace.createDirectory(),
      throwsA(isA<AttachmentCapacityReached>()),
    );
    await File(path.join(entries.first, '.inactive')).create();
    final restarted = SecureCommunicationAttachmentWorkspace(
      root.path,
      'session',
    );
    expect(await restarted.entries(), entries.skip(1).toList());
    final newPath = await restarted.createDirectory();
    await File(path.join(newPath, 'records.lock')).create();
    expect(await restarted.entries(), hasLength(64));
    expect(
      await File(path.join(entries.first, 'records.lock')).exists(),
      isTrue,
    );
  });

  test('attachment export reports cancellation, unknown commit, verification failure or saved', () async {
    final target = path.join(root.path, 'export.bin');
    await expectLater(
      exportVerifiedAttachment(
        destination: null,
        plaintextBytes: 3,
        publish: (_) async => fail('unexpected publication'),
      ),
      throwsA(SecureCommunicationArtifactSaveFailure.cancelled),
    );
    await expectLater(
      exportVerifiedAttachment(
        destination: target,
        plaintextBytes: 3,
        publish: (_) async => throw const FileSystemException(),
      ),
      throwsA(SecureCommunicationArtifactSaveFailure.indeterminate),
    );
    Future<String> write(int size) => exportVerifiedAttachment(
      destination: target,
      plaintextBytes: 3,
      publish: (destination) async {
        await File(destination).writeAsBytes(List.filled(size, 0));
      },
    );
    await expectLater(
      write(2),
      throwsA(isA<AttachmentExportVerificationFailed>()),
    );
    expect(await write(3), target);
  });
}
