@Tags(<String>['slow'])
library;

import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/fat32/veracrypt_fat_name.dart';

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/veracrypt/infrastructure/management/veracrypt_management_source.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory root;

  setUp(() async {
    root = await Directory.systemTemp.createTemp('cvt-vc-import-source-');
  });

  tearDown(() async {
    if (await root.exists()) {
      await root.delete(recursive: true);
    }
  });

  test(
    'preflight enforces byte budgets before hashing or journaling',
    () async {
      final file = File('${root.path}/large.bin');
      final handle = await file.open(mode: FileMode.write);
      await handle.truncate(64 * 1024 * 1024 + 1);
      await handle.close();
      expect(ToolboxVeraCryptImportSource.maximumFileBytes, 64 * 1024 * 1024);
      await expectLater(
        ToolboxVeraCryptImportSource.bind(file: file, name: 'large.bin'),
        throwsA(isA<FileSystemException>()),
      );
      expect(ToolboxVeraCryptImportSource.validComponent('中' * 85), isTrue);
      expect(
        ToolboxVeraCryptImportSource.validComponent('${'中' * 84}.txt'),
        isFalse,
      );
      expect(ToolboxVeraCryptImportSource.validComponent('😀' * 63), isTrue);
      expect(ToolboxVeraCryptImportSource.validComponent('😀' * 64), isFalse);
    },
  );

  test('keep both respects FAT units as the counter grows', () {
    final names = <String>{};
    for (var n = 2; n <= 10; n++) {
      final name = veracryptAllocateUniqueDisplayName(
        '${'x' * 245}😀xxx.png',
        names,
      );
      expect(name, endsWith(' ($n).png'));
      expect(name.length, lessThanOrEqualTo(255));
      expect(String.fromCharCodes(name.runes), name);
      expect(names.add(name.toUpperCase()), isTrue);
    }
  });

  test('binds one open source handle to length and SHA-256', () async {
    final file = File('${root.path}${Platform.pathSeparator}source.bin');
    await file.writeAsBytes(<int>[1, 2, 3, 4], flush: true);

    final source = await ToolboxVeraCryptImportSource.bind(
      file: file,
      name: 'source.bin',
      relativeParentSegments: const <String>['folder'],
    );
    addTearDown(source.close);

    expect(source.size, 4);
    expect(
      source.expectedSha256,
      '9f64a747e1b97f131fabb6b447296c9b6f0201e79fb3c5356e6c77e89b6a806a',
    );
    expect(await source.readChunk(1, 2), Uint8List.fromList(<int>[2, 3]));
  });

  test('rejects links and invalid relative names', () async {
    final file = File('${root.path}${Platform.pathSeparator}source.bin');
    await file.writeAsBytes(<int>[1], flush: true);

    await expectLater(
      ToolboxVeraCryptImportSource.bind(file: file, name: '../source.bin'),
      throwsFormatException,
    );
  });

  test('closes idempotently and rejects late reads', () async {
    final file = File('${root.path}${Platform.pathSeparator}source.bin');
    await file.writeAsBytes(<int>[1, 2], flush: true);
    final source = await ToolboxVeraCryptImportSource.bind(
      file: file,
      name: 'source.bin',
    );

    await source.close();
    await source.close();

    expect(() => source.readChunk(0, 1), throwsStateError);
  });
}
