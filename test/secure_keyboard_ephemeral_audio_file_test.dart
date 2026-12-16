import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/secure_input/secure_keyboard_ephemeral_audio_file.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'ephemeral audio uses a random directory and deletes it after use',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cvt_secure_keyboard_audio_test_',
      );
      addTearDown(() async {
        if (await root.exists()) {
          await root.delete(recursive: true);
        }
      });
      final bytes = Uint8List.fromList(<int>[1, 2, 3, 4, 5]);
      final ephemeral = await SecureKeyboardEphemeralAudioFile.create(
        bytes,
        parentDirectory: root,
      );
      final directoryPath = ephemeral.directory.path;

      expect(await ephemeral.file.readAsBytes(), bytes);
      expect(directoryPath, isNot(root.path));
      expect(ephemeral.directory.parent.path, root.path);
      expect(ephemeral.file.path, endsWith('signal.wav'));

      await ephemeral.dispose();
      await ephemeral.dispose();

      expect(bytes.every((value) => value == 0), isTrue);
      expect(await ephemeral.file.exists(), isFalse);
      expect(await Directory(directoryPath).exists(), isFalse);
    },
  );

  test('ephemeral audio rejects a non-directory parent', () async {
    final root = await Directory.systemTemp.createTemp(
      'cvt_secure_keyboard_audio_parent_test_',
    );
    addTearDown(() async {
      if (await root.exists()) {
        await root.delete(recursive: true);
      }
    });
    final parentFile = File(
      '${root.path}${Platform.pathSeparator}not_a_directory',
    );
    await parentFile.writeAsBytes(const <int>[1], flush: true);
    final bytes = Uint8List.fromList(<int>[1, 2, 3]);

    await expectLater(
      SecureKeyboardEphemeralAudioFile.create(
        bytes,
        parentDirectory: Directory(parentFile.path),
      ),
      throwsStateError,
    );

    expect(await parentFile.readAsBytes(), const <int>[1]);
  });

  test(
    'ephemeral audio fails closed when its open file changes length',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cvt_secure_keyboard_audio_tamper_test_',
      );
      addTearDown(() async {
        if (await root.exists()) {
          await root.delete(recursive: true);
        }
      });
      final bytes = Uint8List.fromList(<int>[1, 2, 3, 4, 5]);
      final ephemeral = await SecureKeyboardEphemeralAudioFile.create(
        bytes,
        parentDirectory: root,
      );

      await ephemeral.file.writeAsBytes(
        <int>[6],
        mode: FileMode.append,
        flush: true,
      );

      await expectLater(ephemeral.dispose(), throwsStateError);
      await ephemeral.dispose();
      expect(bytes.every((value) => value == 0), isTrue);
      expect(await ephemeral.file.exists(), isFalse);
      expect(await ephemeral.directory.exists(), isFalse);
    },
  );
}
