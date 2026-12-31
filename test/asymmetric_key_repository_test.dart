import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_key_repository_file_io.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:path/path.dart' as path;

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';

late Directory temporaryDirectory;
late ToolboxAsymmetricKeyRepository repository;

void main() {
  setUp(() async {
    temporaryDirectory = await Directory.systemTemp.createTemp(
      'cipher-vault-asymmetric-keys-',
    );
    repository = ToolboxAsymmetricKeyRepository(
      directoryProvider: () async => temporaryDirectory,
    );
  });

  tearDown(() async {
    if (await temporaryDirectory.exists()) {
      await temporaryDirectory.delete(recursive: true);
    }
  });

  _registerAsymmetricKeyRepositoryPersistenceTests();
  _registerNativePrivateKeyHandleTests();
  _registerAsymmetricKeyRepositoryNameConflictTest();
  _registerAsymmetricKeyRepositoryConflictRetryTest();
  _registerAsymmetricKeyRepositoryPendingWriteSafetyTests();
  _registerConcurrentCatalogReadTest();
  _registerAsymmetricKeyRepositoryCatalogRecoveryTest();
  _registerAsymmetricKeyRepositoryTransactionRecoveryTests();
  _registerCurrentKeyCatalogTests();
}

void _registerCurrentKeyCatalogTests() {
  test(
    'creating a signing key leaves the previous repository directory intact',
    () async {
      final oldCatalog = File(
        path.join(
          temporaryDirectory.path,
          'cipher_vault',
          'asymmetric_keys',
          'catalog_v1.json',
        ),
      );
      await oldCatalog.parent.create(recursive: true);
      const previous = '{"version":1,"entries":[{"algorithm":"rsa"}]}';
      await oldCatalog.writeAsString(previous);
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      );
      addTearDown(generated.dispose);
      final credential = createAutoDisposedNativeTestCredential(
        'synthetic repository test',
      );
      final record = await repository.importPrivateKeyHandle(
        displayName: 'Signature',
        privateKey: generated.key,
        repositoryPassphrase: credential,
      );
      final restored = await repository.loadEncryptedPrivateKeyHandle(
        fingerprint: record.fingerprint,
        passphrase: credential,
      );
      addTearDown(restored.dispose);
      expect(restored.info.algorithm, CryptoNativeAsymmetricAlgorithm.mlDsa65);
      expect(
        await repository.loadPublicKey(record.fingerprint),
        generated.publicKeyText,
      );
      expect(await oldCatalog.readAsString(), previous);
    },
  );
  test(
    'restored PEM files must match the selected catalog fingerprint',
    () async {
      final pair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      addTearDown(pair.dispose);
      final passphrase = createAutoDisposedNativeTestCredential(
        'public fixture credential',
      );
      final record = await repository.importPrivateKeyHandle(
        displayName: 'Test key',
        privateKey: pair.key,
        repositoryPassphrase: passphrase,
      );
      final folder = path.join(
        temporaryDirectory.path,
        'cipher_vault',
        'asymmetric_keys_v1',
      );
      final mismatched = List.filled(64, '0').join();
      final catalog = File(path.join(folder, 'catalog_v1.json'));
      await catalog.writeAsString(
        (await catalog.readAsString()).replaceAll(
          record.fingerprint,
          mismatched,
        ),
      );
      for (final suffix in ['public.pem', 'private.pem']) {
        await File(path.join(folder, '${record.fingerprint}.$suffix'))
            .rename(path.join(folder, '$mismatched.$suffix'));
      }
      await expectLater(
        repository.loadPublicKey(mismatched),
        throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
      );
      await expectLater(
        repository.loadEncryptedPrivateKeyHandle(
          fingerprint: mismatched,
          passphrase: passphrase,
        ),
        throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
      );
    },
  );
}

void _registerAsymmetricKeyRepositoryPersistenceTests() {
  test(
    'stores public PEM and only Argon2id-protected private material',
    () async {
      final repositoryPassphrase = createNativeTestCredential(
        'repository passphrase',
      );
      final replacementPassphrase = createNativeTestCredential(
        'replacement passphrase',
      );
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      CryptoNativeAsymmetricKey? loadedPrivate;
      try {
        final publicRecord = await repository.importPublicKey(
          displayName: 'Recipient',
          publicKeyPem: generated.publicKeyText,
        );
        expect(publicRecord.hasPrivateKey, isFalse);
        final duplicatePublic = await repository.importPublicKey(
          displayName: 'Recipient alias',
          publicKeyPem: generated.publicKeyText,
        );
        expect(duplicatePublic.displayName, 'Recipient');

        final privateRecord = await repository.importPrivateKeyHandle(
          displayName: 'Recipient alias',
          privateKey: generated.key,
          repositoryPassphrase: repositoryPassphrase,
        );
        expect(privateRecord.hasPrivateKey, isTrue);
        expect(privateRecord.fingerprint, publicRecord.fingerprint);

        final loadedPublic = await repository.loadPublicKey(
          privateRecord.fingerprint,
        );
        loadedPrivate = await repository.loadEncryptedPrivateKeyHandle(
          fingerprint: privateRecord.fingerprint,
          passphrase: repositoryPassphrase,
        );
        expect(loadedPublic, generated.publicKeyText);
        expect(loadedPrivate.info.isPrivate, isTrue);
        expect(loadedPrivate.info.sourceWasEncrypted, isTrue);
        final storedPrivate = await File(
          path.join(
            temporaryDirectory.path,
            'cipher_vault',
            'asymmetric_keys_v1',
            '${privateRecord.fingerprint}.private.pem',
          ),
        ).readAsString();
        expect(
          storedPrivate,
          startsWith('-----BEGIN CIPHER VAULT ENCRYPTED PRIVATE KEY-----'),
        );
        expect(storedPrivate, isNot(contains('-----BEGIN PRIVATE KEY-----')));
        final duplicatePrivate = await repository.importPrivateKeyHandle(
          displayName: 'Another alias',
          privateKey: generated.key,
          repositoryPassphrase: replacementPassphrase,
        );
        expect(duplicatePrivate.displayName, 'Recipient');

        final listed = await repository.list();
        expect(listed, hasLength(1));
        expect(listed.single.displayName, 'Recipient');
        expect(listed.single.hasPrivateKey, isTrue);

        final renamed = await repository.rename(
          fingerprint: privateRecord.fingerprint,
          displayName: 'Signing key',
        );
        expect(renamed.displayName, 'Signing key');

        await repository.remove(privateRecord.fingerprint);
        expect(await repository.list(), isEmpty);
      } finally {
        loadedPrivate?.dispose();
        generated.dispose();
        replacementPassphrase.dispose();
        repositoryPassphrase.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerNativePrivateKeyHandleTests() {
  test(
    'stores a borrowed native key and reloads only an opaque native handle',
    () async {
      final repositoryPassphrase = createNativeTestCredential(
        'repository passphrase',
      );
      final wrongPassphrase = createNativeTestCredential('wrong passphrase');
      final sourceKey = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      CryptoNativeAsymmetricKey? loadedKey;
      try {
        final record = await repository.importPrivateKeyHandle(
          displayName: 'Native signing key',
          privateKey: sourceKey.key,
          repositoryPassphrase: repositoryPassphrase,
        );
        expect(record.hasPrivateKey, isTrue);

        loadedKey = await repository.loadEncryptedPrivateKeyHandle(
          fingerprint: record.fingerprint,
          passphrase: repositoryPassphrase,
        );
        expect(loadedKey.info.isPrivate, isTrue);
        expect(loadedKey.info.algorithm, CryptoNativeAsymmetricAlgorithm.p256);

        await expectLater(
          repository.loadEncryptedPrivateKeyHandle(
            fingerprint: record.fingerprint,
            passphrase: wrongPassphrase,
          ),
          throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
        );
      } finally {
        loadedKey?.dispose();
        sourceKey.dispose();
        wrongPassphrase.dispose();
        repositoryPassphrase.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerAsymmetricKeyRepositoryNameConflictTest() {
  test(
    'accepts weak repository protection but rejects duplicate names',
    () async {
      final first = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      final second = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
      );
      try {
        await repository.importPublicKey(
          displayName: 'Recipient',
          publicKeyPem: first.publicKeyText,
        );

        await expectLater(
          repository.importPublicKey(
            displayName: 'recipient',
            publicKeyPem: second.publicKeyText,
          ),
          throwsA(
            isA<ToolboxAsymmetricKeyRepositoryException>()
                .having(
                  (error) => error.code,
                  'code',
                  ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict,
                )
                .having(
                  (error) => error.conflictingFingerprint,
                  'conflictingFingerprint',
                  first.publicKeyFingerprint,
                ),
          ),
        );
        final shortPassphrase = createNativeTestCredential('short');
        try {
          final imported = await repository.importPrivateKeyHandle(
            displayName: 'SM2',
            privateKey: second.key,
            repositoryPassphrase: shortPassphrase,
          );
          expect(imported.hasPrivateKey, isTrue);
        } finally {
          shortPassphrase.dispose();
        }

        final records = await repository.list();
        expect(
          ToolboxAsymmetricKeyNamePolicy.suggest(records, ' Recipient '),
          'Recipient (2)',
        );
        expect(
          ToolboxAsymmetricKeyNamePolicy.conflicts(records, '  recipient  '),
          isTrue,
        );
      } finally {
        second.dispose();
        first.dispose();
      }
    },
  );
}

void _registerAsymmetricKeyRepositoryConflictRetryTest() {
  test('accepts a unique name after a reported name conflict', () async {
    final first = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    final second = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2,
    );
    try {
      await repository.importPublicKey(
        displayName: 'Recipient',
        publicKeyPem: first.publicKeyText,
      );
      await expectLater(
        repository.importPublicKey(
          displayName: 'recipient',
          publicKeyPem: second.publicKeyText,
        ),
        throwsA(
          isA<ToolboxAsymmetricKeyRepositoryException>().having(
            (error) => error.code,
            'code',
            ToolboxAsymmetricKeyRepositoryErrorCode.nameConflict,
          ),
        ),
      );

      final retried = await repository.importPublicKey(
        displayName: 'Recipient (2)',
        publicKeyPem: second.publicKeyText,
      );

      expect(retried.displayName, 'Recipient (2)');
      expect(await repository.list(), hasLength(2));
    } finally {
      second.dispose();
      first.dispose();
    }
  });
}

void _registerAsymmetricKeyRepositoryPendingWriteSafetyTests() {
  test(
    'pending symlink exchange cannot truncate a managed-key victim',
    () async {
      final repositoryDirectory = Directory(
        path.join(
          temporaryDirectory.path,
          'cipher_vault',
          'asymmetric_keys_v1',
        ),
      );
      await repositoryDirectory.create(recursive: true);
      final victim = File(path.join(repositoryDirectory.path, 'victim.bin'));
      final victimBytes = List<int>.generate(
        513,
        (index) => (index * 29 + 3) & 0xff,
      );
      await victim.writeAsBytes(victimBytes, flush: true);
      if (!await _supportsRepositoryLinks(repositoryDirectory, victim)) {
        return;
      }

      var exchanged = false;
      final guardedRepository = ToolboxAsymmetricKeyRepository(
        directoryProvider: () async => temporaryDirectory,
        beforePendingOpenForTesting: (pending) async {
          if (exchanged) {
            return;
          }
          exchanged = true;
          await pending.delete();
          await Link(pending.path).create(victim.path);
        },
      );
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      try {
        await expectLater(
          guardedRepository.importPublicKey(
            displayName: 'Race-safe recipient',
            publicKeyPem: generated.publicKeyText,
          ),
          throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
        );
      } finally {
        generated.dispose();
      }

      expect(exchanged, isTrue);
      expect(await victim.readAsBytes(), victimBytes);
    },
  );

  test(
    'native private staging digest mismatch never reaches final path',
    () async {
      final passphrase = createNativeTestCredential('repository passphrase');
      final key = _MismatchedDigestPrivateKey();
      try {
        await expectLater(
          repository.importPrivateKeyHandle(
            displayName: 'Rejected private key',
            privateKey: key,
            repositoryPassphrase: passphrase,
          ),
          throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
        );

        final repositoryDirectory = Directory(
          path.join(
            temporaryDirectory.path,
            'cipher_vault',
            'asymmetric_keys_v1',
          ),
        );
        final privateFile = File(
          path.join(
            repositoryDirectory.path,
            '${key.fingerprintHex}.private.pem',
          ),
        );
        expect(await privateFile.exists(), isFalse);
        final temporaryFiles = await repositoryDirectory
            .list(followLinks: false)
            .where((entity) => path.basename(entity.path).endsWith('.tmp'))
            .toList();
        expect(temporaryFiles, isEmpty);
      } finally {
        key.dispose();
        passphrase.dispose();
      }
    },
  );
}

void _registerConcurrentCatalogReadTest() {
  test(
    'a second repository cannot restore the old index during publication',
    () async {
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      addTearDown(generated.dispose);
      final record = await repository.importPublicKey(
        displayName: 'Original',
        publicKeyPem: generated.publicKeyText,
      );
      final entered = Completer<void>();
      final reader = ToolboxAsymmetricKeyRepository(
        directoryProvider: () async {
          if (!entered.isCompleted) entered.complete();
          return temporaryDirectory;
        },
      );
      late Future<List<ToolboxAsymmetricKeyRecord>> listing;
      final writer = ToolboxAsymmetricKeyRepository(
        directoryProvider: () async => temporaryDirectory,
        afterBackupForTesting: (file) async {
          expect(await file.exists(), isFalse);
          listing = reader.list();
          await entered.future;
          await Future<void>.delayed(Duration.zero);
          expect(await file.exists(), isFalse);
        },
      );
      await writer.rename(
        fingerprint: record.fingerprint,
        displayName: 'Updated',
      );
      expect((await listing).single.displayName, 'Updated');
      expect((await repository.list()).single.displayName, 'Updated');
      expect(
        await reader.loadPublicKey(record.fingerprint),
        generated.publicKeyText,
      );
    },
  );
}

void _registerAsymmetricKeyRepositoryCatalogRecoveryTest() {
  test(
    'restores the previous catalog after an interrupted replacement',
    () async {
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      try {
        final record = await repository.importPublicKey(
          displayName: 'Recovered recipient',
          publicKeyPem: generated.publicKeyText,
        );
        final repositoryDirectory = Directory(
          path.join(
            temporaryDirectory.path,
            'cipher_vault',
            'asymmetric_keys_v1',
          ),
        );
        final catalog = File(
          path.join(repositoryDirectory.path, 'catalog_v1.json'),
        );
        final backup = File('${catalog.path}.previous');
        await catalog.rename(backup.path);

        final recoveredRepository = ToolboxAsymmetricKeyRepository(
          directoryProvider: () async => temporaryDirectory,
        );
        final recovered = await recoveredRepository.list();

        expect(recovered, hasLength(1));
        expect(recovered.single.fingerprint, record.fingerprint);
        expect(await catalog.exists(), isTrue);
        expect(await backup.exists(), isFalse);
      } finally {
        generated.dispose();
      }
    },
  );
}

void _registerAsymmetricKeyRepositoryTransactionRecoveryTests() {
  test(
    'failed catalog commit removes the newly exported private key',
    () async {
      final passphrase = createNativeTestCredential('repository passphrase');
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      final failingRepository = ToolboxAsymmetricKeyRepository(
        directoryProvider: () async => temporaryDirectory,
        beforePendingOpenForTesting: (pending) {
          if (path.basename(pending.path).startsWith('catalog_v1.json.')) {
            throw const FileSystemException('injected catalog failure');
          }
        },
      );
      try {
        await expectLater(
          failingRepository.importPrivateKeyHandle(
            displayName: 'Retryable key',
            privateKey: generated.key,
            repositoryPassphrase: passphrase,
          ),
          throwsA(isA<FileSystemException>()),
        );
        final privateFile = _privateRepositoryFile(
          generated.publicKeyFingerprint,
        );
        expect(await privateFile.exists(), isFalse);
        expect(
          await File(
            privateFile.path.replaceFirst('.private.pem', '.public.pem'),
          ).exists(),
          isFalse,
        );

        final retried = await repository.importPrivateKeyHandle(
          displayName: 'Retryable key',
          privateKey: generated.key,
          repositoryPassphrase: passphrase,
        );
        expect(retried.hasPrivateKey, isTrue);
      } finally {
        generated.dispose();
        passphrase.dispose();
      }
    },
  );

  test(
    'catalog replacement verification failure restores prior bytes',
    () async {
      final target = File(path.join(temporaryDirectory.path, 'catalog.json'));
      final original = Uint8List.fromList(<int>[1, 2, 3, 4]);
      final replacement = Uint8List.fromList(<int>[5, 6, 7, 8]);
      await target.writeAsBytes(original, flush: true);
      final fileIo = AsymmetricKeyRepositoryFileIo(
        directoryProvider: () async => temporaryDirectory,
        repositoryDirectoryName: 'unused',
        afterReplaceCommitForTesting: (committed) async {
          await committed.writeAsBytes(<int>[9, 9, 9, 9], flush: true);
        },
      );

      await expectLater(
        fileIo.replaceFile(target, replacement),
        throwsA(isA<ToolboxAsymmetricKeyRepositoryException>()),
      );

      expect(await target.readAsBytes(), original);
      expect(await File('${target.path}.previous').exists(), isFalse);
    },
  );

  test(
    'remove retries cleanup when the catalog entry is already absent',
    () async {
      final fingerprint = List<String>.filled(32, '42').join();
      final privateFile = _privateRepositoryFile(fingerprint);
      await privateFile.parent.create(recursive: true);
      await privateFile.writeAsBytes(<int>[7, 7, 7], flush: true);

      await repository.remove(fingerprint);

      expect(await privateFile.exists(), isFalse);
    },
  );
}

File _privateRepositoryFile(String fingerprint) => File(
  path.join(
    temporaryDirectory.path,
    'cipher_vault',
    'asymmetric_keys_v1',
    '$fingerprint.private.pem',
  ),
);

Future<bool> _supportsRepositoryLinks(Directory directory, File victim) async {
  final probe = Link(path.join(directory.path, 'link-capability-probe'));
  try {
    await probe.create(victim.path);
    await probe.delete();
    return true;
  } on FileSystemException {
    return false;
  }
}

final class _MismatchedDigestPrivateKey implements CryptoNativeAsymmetricKey {
  static final Uint8List _fingerprintBytes = Uint8List.fromList(
    List<int>.filled(32, 0x42),
  );

  String get fingerprintHex => List<String>.filled(32, '42').join();

  @override
  CryptoNativeAsymmetricKeyInfo get info => const CryptoNativeAsymmetricKeyInfo(
    algorithm: CryptoNativeAsymmetricAlgorithm.p256,
    bits: 256,
    isPrivate: true,
    sourceWasEncrypted: false,
  );

  @override
  Uint8List exportPublicKeyPem() => Uint8List.fromList(<int>[1, 2, 3, 4]);

  @override
  Uint8List exportPrivateKeyToFile({
    required String path,
    CryptoNativeCredentialHandle? passphrase,
  }) {
    File(path).writeAsBytesSync(<int>[9, 8, 7, 6], flush: true);
    return Uint8List(32);
  }

  @override
  Uint8List fingerprint() => Uint8List.fromList(_fingerprintBytes);

  @override
  CryptoNativePreparedRecipient prepareRecipient() =>
      throw UnsupportedError('not used');

  @override
  Uint8List recoverRecipient({
    required Uint8List capsule,
    required Uint8List derivationSalt,
  }) => throw UnsupportedError('not used');

  @override
  Uint8List sign(Uint8List message) => throw UnsupportedError('not used');

  @override
  bool verify({required Uint8List message, required Uint8List signature}) =>
      throw UnsupportedError('not used');

  @override
  void dispose() {}
}
