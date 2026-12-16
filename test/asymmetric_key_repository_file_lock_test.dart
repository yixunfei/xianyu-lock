import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/domain/asymmetric_key_repository_models.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_repository_file_io.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'repository file lock serializes independent storage instances',
    () async {
      final root = await Directory.systemTemp.createTemp(
        'cipher-vault-asymmetric-lock-',
      );
      final firstIo = _fileIo(root);
      final secondIo = _fileIo(root);
      final firstEntered = Completer<void>();
      final releaseFirst = Completer<void>();
      var secondEntered = false;
      try {
        final first = firstIo.runWithRepositoryLock(() async {
          firstEntered.complete();
          await releaseFirst.future;
        });
        await firstEntered.future.timeout(const Duration(seconds: 2));
        final second = secondIo.runWithRepositoryLock(() async {
          secondEntered = true;
        });

        await Future<void>.delayed(const Duration(milliseconds: 50));
        expect(secondEntered, isFalse);
        releaseFirst.complete();
        await first.timeout(const Duration(seconds: 2));
        await second.timeout(const Duration(seconds: 2));
        expect(secondEntered, isTrue);

        await expectLater(
          firstIo.runWithRepositoryLock<void>(() async {
            throw StateError('injected operation failure');
          }),
          throwsStateError,
        );
        expect(
          await secondIo
              .runWithRepositoryLock(() async => 42)
              .timeout(const Duration(seconds: 2)),
          42,
        );
      } finally {
        if (!releaseFirst.isCompleted) releaseFirst.complete();
        await root.delete(recursive: true);
      }
    },
  );

  test('failed public-file verification removes the committed file', () async {
    final root = await Directory.systemTemp.createTemp(
      'cipher-vault-asymmetric-public-',
    );
    final io = AsymmetricKeyRepositoryFileIo(
      directoryProvider: () async => root,
      repositoryDirectoryName: 'asymmetric_keys',
      afterExclusiveCommitForTesting: (target) async {
        await target.writeAsBytes(const <int>[4, 5, 6], flush: true);
      },
    );
    try {
      final directory = await io.repositoryDirectory(create: true);
      final target = File('${directory.path}${Platform.pathSeparator}key.pem');

      await expectLater(
        io.writePemIfAbsent(
          target,
          Uint8List.fromList(const <int>[1, 2, 3]),
          expectedDigest: '0' * 64,
          maximumBytes: 1024,
        ),
        throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
      );
      expect(await target.exists(), isFalse);
    } finally {
      await root.delete(recursive: true);
    }
  });
}

AsymmetricKeyRepositoryFileIo _fileIo(Directory root) =>
    AsymmetricKeyRepositoryFileIo(
      directoryProvider: () async => root,
      repositoryDirectoryName: 'asymmetric_keys',
    );
