import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/password_vault_v1_test_support.dart';

late Directory directory;
late ToolboxPasswordVaultCatalogStore catalog;
late PasswordVaultV1Store store;

void main() {
  setUp(() async {
    directory = await Directory.systemTemp.createTemp(
      'password_vault_v1_recovery_',
    );
    catalog = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
    store = _store(vaultIdFactory: () => _vaultIdA);
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  _registerRecoveryMetadataPreservationTests();
  _registerRecoveryReconciliationTests();
  _registerCompleteRecoveryReconciliationTest();
  _registerIncompleteRecoveryObservationTest();
  _registerRecoveryPromotionTest();
  _registerRecoveryPurgeTest();
}

void _registerRecoveryMetadataPreservationTests() {
  test(
    'catalog metadata survives a missing target with a recovery sidecar',
    () async {
      final created = await _createVault(marker: 0x41);
      final sidecar = await _moveToRecovery(
        created.entry.file,
        token: 'a' * 32,
      );

      final inventory = await store.inspectCatalogStorage();

      expect(inventory.observationComplete, isTrue);
      expect(inventory.items, hasLength(1));
      expect(
        inventory.items.single.status,
        PasswordVaultV1LocalStorageStatus.recoveryRequired,
      );
      expect(inventory.items.single.hasRecoveryCandidates, isTrue);
      expect(await store.list(), isEmpty);
      expect((await catalog.readEntries()).containsKey(_vaultIdA), isTrue);
      expect(await sidecar.exists(), isTrue);
    },
  );
}

void _registerRecoveryReconciliationTests() {
  test(
    'interrupted create preserves metadata when only recovery remains',
    () async {
      final interrupted = PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        fileStore: _fileStore(),
        catalogStore: catalog,
        vaultIdFactory: () => _vaultIdA,
        atomicWriteForTesting:
            ({
              required file,
              required bytes,
              required expectedSha256,
              required validator,
            }) async {
              await validator(bytes);
              await file.parent.create(recursive: true);
              await File('${file.path}.${'1' * 32}.recovery')
                  .writeAsBytes(bytes, flush: true);
              throw const ToolboxPasswordVaultFileStoreException(
                ToolboxPasswordVaultFileStoreError.writeFailed,
                'interrupted after recovery capture',
              );
            },
      );

      await expectLater(
        interrupted.create(
          displayName: 'Interrupted',
          passwordHint: '',
          encryptedContainer: _container(0x40),
        ),
        throwsA(
          _fileStoreError(ToolboxPasswordVaultFileStoreError.writeFailed),
        ),
      );

      final inventory = await interrupted.inspectCatalogStorage();
      expect(
        inventory.items.single.status,
        PasswordVaultV1LocalStorageStatus.recoveryRequired,
      );
      expect((await catalog.readEntries()).containsKey(_vaultIdA), isTrue);
    },
  );
}

void _registerCompleteRecoveryReconciliationTest() {
  test(
    'complete reconciliation removes metadata only after all storage is gone',
    () async {
      final created = await _createVault(marker: 0x42);
      final sidecar = await _moveToRecovery(
        created.entry.file,
        token: 'b' * 32,
      );
      await store.inspectCatalogStorage();
      await sidecar.delete();

      final inventory = await store.inspectCatalogStorage();

      expect(
        inventory.items.single.status,
        PasswordVaultV1LocalStorageStatus.missing,
      );
      expect(inventory.removedCatalogVaultIds, contains(_vaultIdA));
      expect(await catalog.readEntries(), isEmpty);
    },
  );
}

void _registerIncompleteRecoveryObservationTest() {
  test(
    'incomplete sidecar observation preserves every catalog entry',
    () async {
      await catalog.create(
        vaultId: _vaultIdA,
        containerVaultId: testPasswordVaultV1ContainerId(1),
        displayName: 'First',
        passwordHint: '',
      );
      await catalog.create(
        vaultId: _vaultIdB,
        containerVaultId: testPasswordVaultV1ContainerId(2),
        displayName: 'Second',
        passwordHint: '',
      );
      final bounded = _store(
        fileStore: _fileStore(maxRecoveryCandidates: 1),
        vaultIdFactory: () => _vaultIdA,
      );
      await _writeRecoverySidecar(
        await bounded.fileFor(_vaultIdA),
        token: 'c' * 32,
        marker: 0x43,
      );
      await _writeRecoverySidecar(
        await bounded.fileFor(_vaultIdB),
        token: 'd' * 32,
        marker: 0x44,
      );

      final inventory = await bounded.inspectCatalogStorage();

      expect(inventory.observationComplete, isFalse);
      expect(inventory.removedCatalogVaultIds, isEmpty);
      expect((await catalog.readEntries()).keys.toSet(), <String>{
        _vaultIdA,
        _vaultIdB,
      });
    },
  );
}

void _registerRecoveryPromotionTest() {
  test(
    'promotion authenticates a Store receipt and ignores injected entry paths',
    () async {
      final created = await _createVault(marker: 0x45);
      final sidecar = await _moveToRecovery(
        created.entry.file,
        token: 'e' * 32,
      );
      final outside = File(
        '${directory.path}${Platform.pathSeparator}outside.vspvault',
      );
      await outside.writeAsBytes(<int>[1, 2, 3], flush: true);
      final injectedEntry = PasswordVaultV1LocalEntry(
        vaultId: created.entry.vaultId,
        containerVaultId: created.entry.containerVaultId,
        displayName: created.entry.displayName,
        passwordHint: created.entry.passwordHint,
        file: outside,
      );
      final inventory = await store.inspectRecovery(entry: injectedEntry);
      final receipt = inventory.candidates.single;

      await expectLater(
        store.promoteRecoveryCandidate(
          entry: injectedEntry,
          candidate: receipt,
          authenticator: (_) => throw const FormatException('wrong credential'),
          userAuthorized: true,
        ),
        throwsA(_fileStoreError(ToolboxPasswordVaultFileStoreError.corrupt)),
      );
      expect(await created.entry.file.exists(), isFalse);
      expect(await sidecar.exists(), isTrue);

      final secondStore = _store(vaultIdFactory: () => _vaultIdB);
      await expectLater(
        secondStore.promoteRecoveryCandidate(
          entry: injectedEntry,
          candidate: receipt,
          authenticator: (_) {},
          userAuthorized: true,
        ),
        throwsA(
          _fileStoreError(ToolboxPasswordVaultFileStoreError.invalidInput),
        ),
      );
      expect(await sidecar.exists(), isTrue);

      final promoted = await store.promoteRecoveryCandidate(
        entry: injectedEntry,
        candidate: receipt,
        authenticator: (bytes) => expect(bytes.last, 0x45),
        userAuthorized: true,
      );

      expect(promoted.version.matches(receipt.version!), isTrue);
      expect(await created.entry.file.exists(), isTrue);
      expect(await sidecar.exists(), isFalse);
      expect(await outside.readAsBytes(), <int>[1, 2, 3]);
    },
  );
}

void _registerRecoveryPurgeTest() {
  test(
    'purge authenticates the candidate and reconciles the last metadata',
    () async {
      final created = await _createVault(marker: 0x46);
      final sidecar = await _moveToRecovery(
        created.entry.file,
        token: 'f' * 32,
      );
      final inventory = await store.inspectRecovery(entry: created.entry);
      final receipt = inventory.candidates.single;

      await expectLater(
        store.purgeRecoveryCandidate(
          entry: created.entry,
          candidate: receipt,
          authenticator: (_) => throw const FormatException('wrong credential'),
          userAuthorized: true,
        ),
        throwsA(_fileStoreError(ToolboxPasswordVaultFileStoreError.corrupt)),
      );
      expect(await sidecar.exists(), isTrue);

      final purged = await store.purgeRecoveryCandidate(
        entry: created.entry,
        candidate: receipt,
        authenticator: (bytes) => expect(bytes.last, 0x46),
        userAuthorized: true,
      );

      expect(purged.deletedVersion.matches(receipt.version!), isTrue);
      expect(purged.catalogMetadataRemoved, isTrue);
      expect(purged.catalogReconcileFailed, isFalse);
      expect(await sidecar.exists(), isFalse);
      expect(await catalog.readEntries(), isEmpty);
    },
  );
}

PasswordVaultV1Store _store({
  ToolboxPasswordVaultFileStore? fileStore,
  required String Function() vaultIdFactory,
}) {
  return PasswordVaultV1Store(
    applicationSupportDirectory: () async => directory,
    fileStore: fileStore ?? _fileStore(),
    catalogStore: catalog,
    vaultIdFactory: vaultIdFactory,
  );
}

ToolboxPasswordVaultFileStore _fileStore({int maxRecoveryCandidates = 256}) {
  return ToolboxPasswordVaultFileStore(
    maxBytes: 16 * 1024 * 1024,
    maxRecoveryCandidates: maxRecoveryCandidates,
    secureFileHandleProviderForTesting:
        const ToolboxPlatformSecureFileHandleProvider(
          supportedPlatformForTesting: false,
        ),
  );
}

Future<PasswordVaultV1CreatedContainer> _createVault({required int marker}) {
  return store.create(
    displayName: 'Recovery vault',
    passwordHint: '',
    encryptedContainer: _container(marker),
  );
}

Future<File> _moveToRecovery(File target, {required String token}) async {
  final sidecar = File('${target.path}.$token.recovery');
  await target.rename(sidecar.path);
  return sidecar;
}

Future<File> _writeRecoverySidecar(
  File target, {
  required String token,
  required int marker,
}) async {
  await target.parent.create(recursive: true);
  final sidecar = File('${target.path}.$token.recovery');
  await sidecar.writeAsBytes(_container(marker), flush: true);
  return sidecar;
}

Matcher _fileStoreError(ToolboxPasswordVaultFileStoreError code) {
  return isA<ToolboxPasswordVaultFileStoreException>().having(
    (error) => error.code,
    'code',
    code,
  );
}

Uint8List _container(int marker) =>
    testPasswordVaultV1Container(marker: marker);

const _vaultIdA = 'AAAAAAAAAAAAAAAAAAAAAA';
const _vaultIdB = 'BBBBBBBBBBBBBBBBBBBBBB';
