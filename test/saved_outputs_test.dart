import 'dart:io';

import 'package:cipher_vault_toolbox/src/ui/features/crypto_security_hub/saved_outputs_store.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

void main() {
  late Directory documents;
  late SavedOutputsStore store;
  bool current() => true;

  Future<File> output(SavedOutputFolder folder, String name) async {
    final dir = Directory(path.joinAll([documents.path, ...folder.segments]));
    await dir.create(recursive: true);
    return File(path.join(dir.path, name)).writeAsBytes([4, 5, 6]);
  }

  setUp(() async {
    documents = await Directory.systemTemp.createTemp('saved-outputs-');
    store = SavedOutputsStore(documents: () async => documents);
  });
  tearDown(() async {
    await documents.delete(recursive: true);
  });

  test(
    'only published outputs are listed and equal names stay distinct',
    () async {
      for (final group in SavedOutputFolder.values) {
        await output(group, 'same.bin');
      }
      await output(SavedOutputFolder.text, 'work.cvt-pending');
      await output(SavedOutputFolder.downloads, '.cvt-123.pending');
      await File(path.join(documents.path, 'other')).writeAsString('ignored');
      final list = await store.list(current);
      expect(list.incomplete, isFalse);
      expect(
        list.items.map((e) => e.folder),
        unorderedEquals(SavedOutputFolder.values),
      );
      final item = list.items.first;
      expect(await store.readForBytePicker(item, current), [4, 5, 6]);
      await store.delete(item, current);
      final reopened = SavedOutputsStore(documents: () async => documents);
      final remaining = (await reopened.list(current)).items;
      expect(remaining, hasLength(2));
      expect(remaining.map((e) => e.folder), isNot(contains(item.folder)));
    },
  );
  _replacementTest(() => store, output);
  test('changed files and revocation stop export and deletion', () async {
    final file = await output(SavedOutputFolder.files, 'a.bin');
    final item = (await store.list(current)).items.single;
    await expectLater(
      store.delete(item, () => false),
      throwsA(isA<FileSystemException>()),
    );
    await expectLater(
      store.readForBytePicker(item, () => false),
      throwsA(isA<FileSystemException>()),
    );
    await file.writeAsBytes([1, 2, 3, 4]);
    await expectLater(
      store.delete(item, current),
      throwsA(isA<FileSystemException>()),
    );
    await expectLater(
      store.readForBytePicker(item, current),
      throwsA(isA<FileSystemException>()),
    );
    expect(await file.readAsBytes(), [1, 2, 3, 4]);
  });
  test(
    'oversized files stay manageable without whole-file allocation',
    () async {
      final file = await output(SavedOutputFolder.files, 'large.bin');
      final writer = await file.open(mode: FileMode.write);
      try {
        await writer.truncate(16 * 1024 * 1024 + 1);
      } finally {
        await writer.close();
      }
      final item = (await store.list(current)).items.single;
      expect(item.fitsBytePicker, isFalse);
      await expectLater(
        store.readForBytePicker(item, current),
        throwsA(isA<FileSystemException>()),
      );
      await store.delete(item, current);
      expect(await file.exists(), isFalse);
    },
  );
  _linkedDirectoryTest(() => documents, () => store, output, current);
}

void _linkedDirectoryTest(
  Directory Function() getDocuments,
  SavedOutputsStore Function() getStore,
  Future<File> Function(SavedOutputFolder, String) output,
  bool Function() current,
) {
  test(
    'linked output directories cannot expose or remove another folder',
    () async {
      final documents = getDocuments();
      final store = getStore();
      final source = await output(SavedOutputFolder.files, 'a.bin');
      final item = (await store.list(current)).items.single;
      final outside = await source.parent.rename(
        path.join(documents.path, 'other'),
      );
      final link = Link(source.parent.path);
      await link.create(outside.path);
      try {
        final result = await store.list(current);
        expect(result.items, isEmpty);
        expect(result.incomplete, isTrue);
        await expectLater(
          store.delete(item, current),
          throwsA(isA<FileSystemException>()),
        );
        await expectLater(
          store.readForBytePicker(item, current),
          throwsA(isA<FileSystemException>()),
        );
        expect(await File(path.join(outside.path, 'a.bin')).exists(), isTrue);
      } finally {
        await link.delete();
      }
    },
  );
}

void _replacementTest(
  SavedOutputsStore Function() getStore,
  Future<File> Function(SavedOutputFolder, String) output,
) {
  bool current() => true;
  test(
    'replacement after validation is preserved even with matching size',
    () async {
      final store = getStore();
      final file = await output(SavedOutputFolder.downloads, 'example.bin');
      final item = (await store.list(current)).items.single;
      var checks = 0;
      await expectLater(
        store.delete(item, () {
          if (++checks == 6) {
            file.renameSync('${file.path}.old');
            file.writeAsBytesSync([7, 8, 9]);
            file.setLastModifiedSync(item.modified);
          }
          return true;
        }),
        throwsA(isA<FileSystemException>()),
      );
      expect(await file.readAsBytes(), [7, 8, 9]);
      expect((await store.list(current)).items, hasLength(2));
    },
  );
}
