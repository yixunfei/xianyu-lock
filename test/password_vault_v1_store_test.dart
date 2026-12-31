import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/password_vault_v1_test_support.dart';

late Directory directory;
late PasswordVaultV1Store store;

void main() {
  _registerPasswordVaultV1StoreFixture();
  _registerPasswordVaultV1StoreLifecycleTests();
  _registerPasswordVaultV1StoreManagedPathTests();
  _registerPasswordVaultV1StoreValidationTests();
  _registerPasswordVaultV1StoreDeleteScopeTests();
  _registerPasswordVaultV1StoreDiscardAdmissionTests();
  _registerPasswordVaultV1StoreDiscardOutcomeTests();
}

void _registerPasswordVaultV1StoreFixture() {
  setUp(() async {
    directory = await Directory.systemTemp.createTemp('password_vault_v1_');
    store = PasswordVaultV1Store(
      applicationSupportDirectory: () async => directory,
      fileStore: ToolboxPasswordVaultFileStore(
        maxBytes: 16 * 1024 * 1024,
        secureFileHandleProviderForTesting:
            const ToolboxPlatformSecureFileHandleProvider(
              supportedPlatformForTesting: false,
            ),
      ),
      catalogStore: ToolboxPasswordVaultCatalogStore(
        directoryProvider: () async => directory,
      ),
      vaultIdFactory: () => 'A' * 22,
    );
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });
}

void _registerPasswordVaultV1StoreLifecycleTests() {
  test(
    'inventory never prunes a concurrent creation in another store',
    () async {
      final paused = Completer<void>();
      final resume = Completer<void>();
      var calls = 0;
      final reader = PasswordVaultV1Store(
        applicationSupportDirectory: () async {
          if (++calls == 2) {
            paused.complete();
            await resume.future;
          }
          return directory;
        },
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => directory,
        ),
      );
      final scan = reader.inspectCatalogStorage();
      await paused.future;
      final bytes = _container(0x11);
      final creation = store.create(
        displayName: 'Concurrent',
        passwordHint: '',
        encryptedContainer: bytes,
      );
      await Future<void>.delayed(Duration.zero);
      resume.complete();
      expect((await scan).removedCatalogVaultIds, isEmpty);
      final created = await creation;
      expect((await reader.list()).single.vaultId, created.entry.vaultId);
      expect((await store.read(created.entry)).bytes, bytes);
    },
  );

  test('create read and CAS update preserve only v1 containers', () async {
    final first = _container(0x11);
    final created = await store.create(
      displayName: 'Main vault',
      passwordHint: 'local hint',
      encryptedContainer: first,
    );

    final listed = await store.list();
    expect(listed, hasLength(1));
    expect(listed.single.vaultId, 'A' * 22);
    final loaded = await store.read(created.entry);
    expect(loaded.bytes, orderedEquals(first));
    expect(loaded.version.matches(created.version), isTrue);

    final second = _container(0x22);
    final committed = await store.write(
      entry: created.entry,
      encryptedContainer: second,
      expectedVersion: loaded.version,
    );
    expect((await store.read(created.entry)).bytes, orderedEquals(second));
    expect(committed.version.matches(loaded.version), isFalse);
    expect(committed.recoveryCleanupFailed, isFalse);

    await expectLater(
      store.write(
        entry: created.entry,
        encryptedContainer: _container(0x33),
        expectedVersion: loaded.version,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.conflict,
        ),
      ),
    );
  });
}

void _registerPasswordVaultV1StoreManagedPathTests() {
  test(
    'managed operations ignore injected paths and preserve container id',
    () async {
      final first = testPasswordVaultV1Container(
        marker: 0x24,
        identityMarker: 4,
      );
      final created = await store.create(
        displayName: 'Managed path',
        passwordHint: '',
        encryptedContainer: first,
      );
      final outsideBytes = testPasswordVaultV1Container(
        marker: 0x25,
        identityMarker: 5,
      );
      final outside = File(
        '${directory.path}${Platform.pathSeparator}outside.vspvault',
      );
      await outside.writeAsBytes(outsideBytes, flush: true);
      final injected = PasswordVaultV1LocalEntry(
        vaultId: created.entry.vaultId,
        containerVaultId: created.entry.containerVaultId,
        displayName: created.entry.displayName,
        passwordHint: created.entry.passwordHint,
        file: outside,
      );

      final loaded = await store.read(injected);
      expect(loaded.bytes, orderedEquals(first));
      final second = testPasswordVaultV1Container(
        marker: 0x26,
        identityMarker: 4,
      );
      await store.write(
        entry: injected,
        encryptedContainer: second,
        expectedVersion: loaded.version,
      );
      expect(await created.entry.file.readAsBytes(), orderedEquals(second));
      expect(await outside.readAsBytes(), orderedEquals(outsideBytes));

      final current = await store.read(created.entry);
      await expectLater(
        store.write(
          entry: injected,
          encryptedContainer: testPasswordVaultV1Container(
            marker: 0x27,
            identityMarker: 6,
          ),
          expectedVersion: current.version,
        ),
        throwsFormatException,
      );
      expect(await created.entry.file.readAsBytes(), orderedEquals(second));
      expect(await outside.readAsBytes(), orderedEquals(outsideBytes));
    },
  );
}

void _registerPasswordVaultV1StoreValidationTests() {
  test(
    'legacy and malformed containers fail before catalog creation',
    () async {
      final legacy = Uint8List.fromList(<int>[...ToolboxPasswordVaultV1.magic]);
      legacy[legacy.length - 1] = 0x35;

      await expectLater(
        store.create(
          displayName: 'Rejected vault',
          passwordHint: '',
          encryptedContainer: legacy,
        ),
        throwsFormatException,
      );
      expect(await store.list(), isEmpty);
    },
  );

  test(
    'delete authenticates the exact v1 file version before removal',
    () async {
      final created = await store.create(
        displayName: 'Delete me',
        passwordHint: '',
        encryptedContainer: _container(0x44),
      );
      final scope = await store.inspectDeleteScope(
        entry: created.entry,
        expectedVersion: created.version,
      );

      final deleted = await store.delete(
        entry: created.entry,
        expectedScope: scope,
      );

      expect(deleted.catalogMetadataRemoved, isTrue);
      expect(await created.entry.file.exists(), isFalse);
      expect(await store.list(), isEmpty);
    },
  );

  test('write preserves a committed recovery cleanup warning', () async {
    final first = _container(0x71);
    final expected = ToolboxPasswordVaultFileVersion.fromBytes(first);
    final warningCatalog = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
    await warningCatalog.create(
      vaultId: 'B' * 22,
      containerVaultId: testPasswordVaultV1ContainerId(0),
      displayName: 'Warning vault',
      passwordHint: '',
    );
    final warningStore = PasswordVaultV1Store(
      applicationSupportDirectory: () async => directory,
      catalogStore: warningCatalog,
      atomicWriteForTesting:
          ({
            required file,
            required bytes,
            required expectedSha256,
            required validator,
          }) async {
            await validator(bytes);
            return ToolboxPasswordVaultFileWriteResult(
              length: bytes.length,
              sha256Hex: ToolboxPasswordVaultFileVersion.fromBytes(bytes)
                  .sha256Hex,
              previousLength: expected.length,
              previousSha256Hex: expectedSha256,
              transactionRecoveryCleanupFailed: true,
            );
          },
    );

    final committed = await warningStore.write(
      entry: PasswordVaultV1LocalEntry(
        vaultId: 'B' * 22,
        containerVaultId: testPasswordVaultV1ContainerId(0),
        displayName: 'Warning vault',
        passwordHint: '',
        file: File('${directory.path}${Platform.pathSeparator}warning.vspv1'),
      ),
      encryptedContainer: _container(0x72),
      expectedVersion: expected,
    );

    expect(committed.recoveryCleanupFailed, isTrue);
    expect(committed.version.matches(expected), isFalse);
  });
}

void _registerPasswordVaultV1StoreDeleteScopeTests() {
  test('delete scope rejects a stale caller version', () async {
    final created = await store.create(
      displayName: 'Keep me',
      passwordHint: '',
      encryptedContainer: _container(0x55),
    );
    final stale = ToolboxPasswordVaultFileVersion.fromBytes(_container(0x66));

    await expectLater(
      store.inspectDeleteScope(entry: created.entry, expectedVersion: stale),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.conflict,
        ),
      ),
    );
    expect(await created.entry.file.exists(), isTrue);
  });

  test(
    'managed discard ignores an injected path and removes exact sidecars',
    () async {
      final created = await store.create(
        displayName: 'Corrupt managed vault',
        passwordHint: '',
        encryptedContainer: _container(0x81),
      );
      await created.entry.file.writeAsBytes(<int>[], flush: true);
      final sidecar = File('${created.entry.file.path}.${'a' * 32}.recovery');
      await sidecar.writeAsBytes(<int>[4, 5, 6], flush: true);
      final outside = File(
        '${directory.path}${Platform.pathSeparator}outside-discard.bin',
      );
      await outside.writeAsBytes(<int>[7, 8, 9], flush: true);
      final injected = PasswordVaultV1LocalEntry(
        vaultId: created.entry.vaultId,
        containerVaultId: created.entry.containerVaultId,
        displayName: created.entry.displayName,
        passwordHint: created.entry.passwordHint,
        file: outside,
      );

      final admission = await store.inspectManagedLocalVaultDiscard(
        entry: injected,
      );
      expect(admission.scope.canonicalSidecarCount, 1);
      final result = await store.discardManagedLocalVault(
        entry: injected,
        admission: admission,
        userAuthorized: true,
      );

      expect(result.ciphertextWasConfirmedRemoved, isTrue);
      expect(
        result.catalogMetadata,
        PasswordVaultV1ManagedDiscardFact.confirmedRemoved,
      );
      expect(await created.entry.file.exists(), isFalse);
      expect(await sidecar.exists(), isFalse);
      expect(await outside.readAsBytes(), orderedEquals(<int>[7, 8, 9]));
    },
  );
}

void _registerPasswordVaultV1StoreDiscardAdmissionTests() {
  test('managed discard requires authorization and its Store owner', () async {
    final created = await store.create(
      displayName: 'Owner-bound discard vault',
      passwordHint: '',
      encryptedContainer: _container(0x86),
    );
    final admission = await store.inspectManagedLocalVaultDiscard(
      entry: created.entry,
    );
    await expectLater(
      store.discardManagedLocalVault(
        entry: created.entry,
        admission: admission,
        userAuthorized: false,
      ),
      throwsA(
        isA<ToolboxPasswordVaultFileStoreException>().having(
          (error) => error.code,
          'code',
          ToolboxPasswordVaultFileStoreError.invalidInput,
        ),
      ),
    );
    final secondStore = PasswordVaultV1Store(
      applicationSupportDirectory: () async => directory,
      fileStore: ToolboxPasswordVaultFileStore(
        maxBytes: 16 * 1024 * 1024,
        secureFileHandleProviderForTesting:
            const ToolboxPlatformSecureFileHandleProvider(
              supportedPlatformForTesting: false,
            ),
      ),
      catalogStore: ToolboxPasswordVaultCatalogStore(
        directoryProvider: () async => directory,
      ),
    );
    await expectLater(
      secondStore.discardManagedLocalVault(
        entry: created.entry,
        admission: admission,
        userAuthorized: true,
      ),
      throwsA(isA<ToolboxPasswordVaultFileStoreException>()),
    );
    expect(await created.entry.file.exists(), isTrue);
  });

  test(
    'managed discard rejects a stale target CAS without deleting it',
    () async {
      final created = await store.create(
        displayName: 'Changed managed vault',
        passwordHint: '',
        encryptedContainer: _container(0x82),
      );
      final admission = await store.inspectManagedLocalVaultDiscard(
        entry: created.entry,
      );
      await created.entry.file.writeAsBytes(_container(0x83), flush: true);

      final result = await store.discardManagedLocalVault(
        entry: created.entry,
        admission: admission,
        userAuthorized: true,
      );

      expect(result.ciphertextWasConfirmedRemoved, isFalse);
      expect(result.failure, PasswordVaultV1ManagedDiscardFailure.conflict);
      expect(await created.entry.file.exists(), isTrue);
    },
  );
}

void _registerPasswordVaultV1StoreDiscardOutcomeTests() {
  test('managed discard rejects a changed sidecar scope', () async {
    final created = await store.create(
      displayName: 'Sidecar race vault',
      passwordHint: '',
      encryptedContainer: _container(0x84),
    );
    final admission = await store.inspectManagedLocalVaultDiscard(
      entry: created.entry,
    );
    final lateSidecar = File('${created.entry.file.path}.${'b' * 32}.pending');
    await lateSidecar.writeAsBytes(<int>[1], flush: true);

    final result = await store.discardManagedLocalVault(
      entry: created.entry,
      admission: admission,
      userAuthorized: true,
    );

    expect(result.failure, PasswordVaultV1ManagedDiscardFailure.conflict);
    expect(await created.entry.file.exists(), isTrue);
    expect(await lateSidecar.exists(), isTrue);
  });

  test(
    'managed discard reports catalog failure after confirmed unlink',
    () async {
      final catalog = ToolboxPasswordVaultCatalogStore(
        directoryProvider: () async => directory,
      );
      final failingStore = PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        fileStore: ToolboxPasswordVaultFileStore(
          maxBytes: 16 * 1024 * 1024,
          secureFileHandleProviderForTesting:
              const ToolboxPlatformSecureFileHandleProvider(
                supportedPlatformForTesting: false,
              ),
        ),
        catalogStore: catalog,
        discardCatalogRemoveForTesting: (_) async {
          throw const FileSystemException('test-only catalog failure');
        },
        vaultIdFactory: () => 'C' * 22,
      );
      final created = await failingStore.create(
        displayName: 'Metadata pending vault',
        passwordHint: '',
        encryptedContainer: _container(0x85),
      );
      final admission = await failingStore.inspectManagedLocalVaultDiscard(
        entry: created.entry,
      );

      final result = await failingStore.discardManagedLocalVault(
        entry: created.entry,
        admission: admission,
        userAuthorized: true,
      );

      expect(result.ciphertextWasConfirmedRemoved, isTrue);
      expect(
        result.catalogMetadata,
        PasswordVaultV1ManagedDiscardFact.indeterminate,
      );
      expect(await created.entry.file.exists(), isFalse);
      expect((await catalog.readEntries()).containsKey('C' * 22), isTrue);
    },
  );
}

Uint8List _container(int marker) =>
    testPasswordVaultV1Container(marker: marker);
