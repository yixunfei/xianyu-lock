import 'dart:async';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/picker_cache_copy.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_temp_session_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_platform_file_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/shared/crypto_picker/crypto_open_picker.dart';
import 'package:file_picker/file_picker.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as p;

late Directory temporary;
late ToolboxPickerInteractionCoordinator coordinator;

void main() {
  setUp(() async {
    temporary = await Directory.systemTemp.createTemp('picker-copy-test-');
    coordinator = ToolboxPickerInteractionCoordinator();
  });
  tearDown(() async {
    coordinator.dispose();
    await temporary.delete(recursive: true);
  });
  _registerOwnershipTests();
  _registerCancellationTests();
}

PlatformFile metadata(File file, {bool ios = false}) => PlatformFile(
  path: file.path,
  name: p.basename(file.path),
  size: file.lengthSync(),
  identifier: ios ? file.uri.toString() : 'content://documents/item',
);

Future<PlatformFile> pick({bool android = true, String text = 'a'}) async {
  final result = await pickCacheCopiesForTesting(
    temporary: temporary,
    android: android,
    pick: () async {
      final parent = android
          ? await Directory(
              p.join(temporary.path, 'file_picker', '1700000000000'),
            ).create(recursive: true)
          : temporary;
      final file = await File(p.join(parent.path, 'input.csv'))
          .writeAsString(text);
      return [metadata(file, ios: !android)];
    },
  );
  return result.single;
}

void _registerOwnershipTests() {
  test('Android byte import releases only its picker copy', () async {
    final other = await File(p.join(temporary.path, 'other'))
        .writeAsString('b');
    final source = await pick();
    final result = await pickCryptoFilePurposeBound(
      interactionCoordinator: coordinator,
      purpose: 'test',
      maxBytes: 256,
      pickerForTesting: () async => [source],
    );
    expect(result!.bytes, [97]);
    expect(await File(source.path!).exists(), isFalse);
    expect(await other.readAsString(), 'b');
    expect(
      await Directory(p.join(temporary.path, 'file_picker')).list().isEmpty,
      isTrue,
    );
  });

  test('same-name iOS imports retain separate paths until disposed', () async {
    final first = await pick(android: false);
    final result = await pickCryptoFilePathPurposeBound(
      interactionCoordinator: coordinator,
      purpose: 'test',
      maxBytes: 256,
      allowProviderMaterialization: false,
      pickerForTesting: () async => [first],
    );
    final second = await pick(android: false, text: 'b');
    expect(result!.ownedByApp, isTrue);
    expect(await File(result.path).readAsString(), 'a');
    await result.dispose();
    expect(await File(result.path).exists(), isFalse);
    expect(await File(second.path!).readAsString(), 'b');
    await releasePickerCacheCopies([second]);
    expect(await File(second.path!).exists(), isFalse);
  });

  test(
    'external sources and pre-existing entries never grant ownership',
    () async {
      final previous = await File(p.join(temporary.path, 'input.csv'))
          .writeAsString('a');
      final external = await Directory(p.join(temporary.path, 'elsewhere'))
          .create();
      final result = await pickCacheCopiesForTesting(
        temporary: temporary,
        android: false,
        pick: () async {
          final source = await File(p.join(external.path, 'input.csv'))
              .writeAsString('b');
          return [metadata(previous, ios: true), metadata(source, ios: true)];
        },
      );
      for (final item in result) {
        expect(takePickerCacheCopy(item), isNull);
        expect(await File(item.path!).exists(), isTrue);
      }
      final picked = await pick();
      final samePath = metadata(File(picked.path!));
      expect(takePickerCacheCopy(samePath), isNull);
      await releasePickerCacheCopies([picked]);
    },
  );

  test('a replaced file and unrelated sibling survive disposal', () async {
    final source = await pick();
    final owned = File(source.path!);
    final sibling = await File(p.join(owned.parent.path, 'other'))
        .writeAsString('b');
    await owned.writeAsString('replacement');
    await releasePickerCacheCopies([source]);
    expect(await owned.readAsString(), 'replacement');
    expect(await sibling.exists(), isTrue);
  });
}

void _registerCancellationTests() {
  test(
    'iOS file encryption transfers ownership to the active session',
    () async {
      final source = await pick(android: false);
      final lease = await const ToolboxCryptoTempSessionStore().open(
        Directory(p.join(temporary.path, 'sessions')),
      );
      try {
        final copy = takePickerCacheCopy(source)!;
        final target = await copy.moveToSession(lease);
        await copy.dispose();
        expect(await File(source.path!).exists(), isFalse);
        expect(p.isWithin(lease.directory.path, target), isTrue);
        expect(await File(target).readAsString(), 'a');
        await lease.deleteOwnedFile(target);
        expect(await File(target).exists(), isFalse);
      } finally {
        await lease.dispose();
      }
    },
  );

  test('materialization error releases the tracked copy', () async {
    final source = await pick();
    await expectLater(
      runPurposeBoundPlatformFilePicker<int>(
        interactionCoordinator: coordinator,
        purpose: 'test',
        picker: () async => source,
        materialize: (_) => throw const FormatException(),
        disposeMaterialized: (_) {},
      ),
      throwsFormatException,
    );
    expect(await File(source.path!).exists(), isFalse);
  });

  test('a late picker reply is reclaimed after cancellation', () async {
    final response = Completer<List<PlatformFile>?>();
    final pending = pickCryptoFilePurposeBound(
      interactionCoordinator: coordinator,
      purpose: 'test',
      maxBytes: 256,
      pickerForTesting: () => response.future,
    );
    final cancelled = expectLater(pending, throwsA(isA<Exception>()));
    coordinator.dispose();
    await cancelled;
    final source = await pick();
    response.complete([source]);
    final copied = File(source.path!);
    for (var i = 0; i < 100 && await copied.exists(); i++) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(await copied.exists(), isFalse);
  });
}
