import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/ui/features/public_space/public_space_upload_source.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory sandbox;

  setUp(() async {
    sandbox = await Directory.systemTemp.createTemp(
      'public_space_source_test_',
    );
  });

  tearDown(() async {
    if (await sandbox.exists()) {
      await sandbox.delete(recursive: true);
    }
  });

  test(
    'streams the selected regular file without a full memory copy',
    () async {
      final file = File('${sandbox.path}${Platform.pathSeparator}source.bin');
      await file.writeAsBytes(<int>[1, 2, 3, 4], flush: true);
      final source = await createPublicSpaceUploadSource(
        PlatformFile(name: 'source.bin', size: 4, path: file.path),
      );

      final chunks = await source.createPayload().openStream().toList();

      expect(chunks.expand((chunk) => chunk), <int>[1, 2, 3, 4]);
      expect(source.fileName, 'source.bin');
      expect(source.sizeBytes, 4);
    },
  );

  test('rejects a picker size that does not match the regular file', () async {
    final file = File('${sandbox.path}${Platform.pathSeparator}mismatch.bin');
    await file.writeAsBytes(<int>[1, 2, 3], flush: true);

    await expectLater(
      createPublicSpaceUploadSource(
        PlatformFile(name: 'mismatch.bin', size: 4, path: file.path),
      ),
      throwsA(
        isA<ToolboxPublicShareException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicShareFailureKind.sourceChanged,
        ),
      ),
    );
  });

  test('detects replacement or length changes before upload starts', () async {
    final file = File('${sandbox.path}${Platform.pathSeparator}changed.bin');
    await file.writeAsBytes(<int>[1, 2, 3], flush: true);
    final source = await createPublicSpaceUploadSource(
      PlatformFile(name: 'changed.bin', size: 3, path: file.path),
    );
    await file.writeAsBytes(<int>[1, 2, 3, 4], flush: true);

    await expectLater(
      source.createPayload().openStream().drain<void>(),
      throwsA(
        isA<ToolboxPublicShareException>().having(
          (error) => error.kind,
          'kind',
          ToolboxPublicShareFailureKind.sourceChanged,
        ),
      ),
    );
  });
}
