import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/password_vault_v1_test_support.dart';

late Directory directory;
late ToolboxPasswordVaultCatalogStore catalog;
late PasswordVaultV1Store store;

void main() {
  setUp(() async {
    directory = await Directory.systemTemp.createTemp(
      'password_vault_v1_transfer_',
    );
    catalog = ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => directory,
    );
    store = _store(vaultIdFactory: () => _localVaultIdA);
  });

  tearDown(() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  });

  _registerNativeTransferTest();
  _registerEncryptedExportTests();
  _registerAuthenticatedNewImportTest();
  _registerImportAuthenticationFailureTest();
  _registerImportIdentityAndSourceValidationTests();
  _registerSourceMutationDuringAuthenticationTest();
  _registerIdenticalImportTest();
  _registerReplacementTests();
  _registerReceiptOwnerBindingTest();
  _registerStaleImportSourceTest();
  _registerConcurrentIdentityTest();
  _registerInterruptedImportTest();
}

void _registerNativeTransferTest() {
  test('native export imports into a separate store and reopens the original record', () async {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
    addTearDown(
      () => CryptoNative.authorizeUnlockedMemoryForSession(allowed: false),
    );
    final master = createAutoDisposedNativeTestCredential('synthetic transfer');
    final opened = await ToolboxPasswordVaultV1.createAsync(
      primaryCredential: master,
      kdf: const PasswordVaultV1KdfParameters(
        memoryKib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
      ),
    );
    final title = createAutoDisposedNativeTestCredential('Synthetic entry');
    final secret = createAutoDisposedNativeTestCredential(
      'synthetic record value',
    );
    late final Uint8List id;
    late final Uint8List encrypted;
    try {
      id = opened.session.upsertRecord(title: title, secret: secret);
      encrypted = opened.session.serializeEncryptedContainer();
    } finally {
      opened.session.dispose();
    }
    final created = await store.create(
      displayName: 'Source',
      passwordHint: '',
      encryptedContainer: encrypted,
    );
    final export = await store.prepareEncryptedExport(
      entry: created.entry,
      expectedVersion: created.version,
    );
    final source = await _writeSource(
      'transfer.vspvault',
      export.takeEncryptedContainer(),
    );
    final destination = Directory('${directory.path}/destination');
    final receiver = PasswordVaultV1Store(
      applicationSupportDirectory: () async => destination,
      catalogStore: ToolboxPasswordVaultCatalogStore(
        directoryProvider: () async => destination,
      ),
      fileStore: ToolboxPasswordVaultFileStore(
        maxBytes: 16 * 1024 * 1024,
        secureFileHandleProviderForTesting:
            const ToolboxPlatformSecureFileHandleProvider(
              supportedPlatformForTesting: false,
            ),
      ),
      vaultIdFactory: () => _localVaultIdB,
    );
    final receipt = await receiver.prepareEncryptedImport(
      source: source,
      authenticator: PasswordVaultV1NativeImportAuthenticator(
        createAutoDisposedNativeTestCredential('synthetic transfer'),
      ),
    );
    final imported = await receiver.commitNewEncryptedImport(
      receipt: receipt,
      displayName: 'Destination',
      passwordHint: '',
    );
    await source.delete();
    final loaded = await receiver.read(imported.entry);
    final unlocked = await ToolboxPasswordVaultV1.unlockAsync(
      encryptedContainer: loaded.bytes,
      credential: createAutoDisposedNativeTestCredential('synthetic transfer'),
    );
    addTearDown(unlocked.session.dispose);
    expect(unlocked.session.lineage().vaultId, created.entry.containerVaultId);
    expect(unlocked.session.records().single.title, 'Synthetic entry');
    final recovered = unlocked.session.revealField(
      id,
      PasswordVaultV1RecordField.secret,
    );
    addTearDown(recovered.dispose);
    expect(recovered.equals(secret), isTrue);
  }, timeout: const Timeout(Duration(minutes: 2)));
}

void _registerEncryptedExportTests() {
  test(
    'export returns the exact managed ciphertext and ignores entry path',
    () async {
      final bytes = testPasswordVaultV1Container(
        marker: 0x11,
        identityMarker: 1,
      );
      final created = await store.create(
        displayName: 'Export source',
        passwordHint: '',
        encryptedContainer: bytes,
      );
      final outside = File(
        '${directory.path}${Platform.pathSeparator}outside.vspvault',
      );
      await outside.writeAsBytes(const <int>[9, 8, 7], flush: true);
      final injected = PasswordVaultV1LocalEntry(
        vaultId: created.entry.vaultId,
        containerVaultId: created.entry.containerVaultId,
        displayName: created.entry.displayName,
        passwordHint: created.entry.passwordHint,
        file: outside,
      );

      final receipt = await store.prepareEncryptedExport(
        entry: injected,
        expectedVersion: created.version,
      );
      final exported = receipt.takeEncryptedContainer();

      expect(exported, orderedEquals(bytes));
      expect(receipt.version.matches(created.version), isTrue);
      expect(
        receipt.suggestedFileName,
        'cipher_vault_${created.entry.containerVaultId}.vspvault',
      );
      expect(await outside.readAsBytes(), <int>[9, 8, 7]);
      expect(
        receipt.takeEncryptedContainer,
        throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
      );
      exported.fillRange(0, exported.length, 0);
    },
  );

  test(
    'export rejects a caller version after the managed target changes',
    () async {
      final first = testPasswordVaultV1Container(
        marker: 0x12,
        identityMarker: 2,
      );
      final created = await store.create(
        displayName: 'Changing export',
        passwordHint: '',
        encryptedContainer: first,
      );
      await created.entry.file.writeAsBytes(
        testPasswordVaultV1Container(marker: 0x13, identityMarker: 2),
        flush: true,
      );

      await expectLater(
        store.prepareEncryptedExport(
          entry: created.entry,
          expectedVersion: created.version,
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
      );
    },
  );
}

void _registerAuthenticatedNewImportTest() {
  test(
    'authenticated new import preserves exact ciphertext and identity',
    () async {
      final sourceBytes = testPasswordVaultV1Container(
        marker: 0x21,
        identityMarker: 3,
      );
      final source = await _writeSource('new-import.vspvault', sourceBytes);
      Uint8List? authenticationCopy;
      final receipt = await store.prepareEncryptedImport(
        source: source,
        authenticator: _TestImportAuthenticator((bytes) {
          authenticationCopy = bytes;
          expect(bytes, orderedEquals(sourceBytes));
          return _lineage(identityMarker: 3, commitMarker: 0x21);
        }),
      );

      expect(receipt.conflict, PasswordVaultV1ImportConflict.none);
      expect(receipt.containerVaultId, testPasswordVaultV1ContainerId(3));
      expect(authenticationCopy, isNotNull);
      expect(authenticationCopy!.every((value) => value == 0), isTrue);

      final imported = await store.commitNewEncryptedImport(
        receipt: receipt,
        displayName: 'Imported vault',
        passwordHint: 'encrypted backup',
      );

      expect(imported.replacedExisting, isFalse);
      expect(imported.entry.containerVaultId, receipt.containerVaultId);
      expect(
        await imported.entry.file.readAsBytes(),
        orderedEquals(sourceBytes),
      );
      expect(await source.readAsBytes(), orderedEquals(sourceBytes));
      final entries = await catalog.readEntries();
      expect(
        entries[imported.entry.vaultId]?.containerVaultId,
        receipt.containerVaultId,
      );
      expect(receipt.isDisposed, isTrue);
    },
  );
}

void _registerImportAuthenticationFailureTest() {
  test(
    'import maps authenticator failures without changing the catalog',
    () async {
      final source = await _writeSource(
        'wrong-credential.vspvault',
        testPasswordVaultV1Container(marker: 0x22, identityMarker: 4),
      );

      await expectLater(
        store.prepareEncryptedImport(
          source: source,
          authenticator: _TestImportAuthenticator(
            (_) => throw StateError('credential rejected'),
          ),
        ),
        throwsA(
          _transferError(PasswordVaultV1TransferError.authenticationFailed),
        ),
      );
      expect(await catalog.readEntries(), isEmpty);
    },
  );

  test('import preserves native memory-lock failure classification', () async {
    final source = await _writeSource(
      'memory-lock-unavailable.vspvault',
      testPasswordVaultV1Container(marker: 0x24, identityMarker: 4),
    );

    await expectLater(
      store.prepareEncryptedImport(
        source: source,
        authenticator: _TestImportAuthenticator(
          (_) => throw const CryptoNativeException(
            operation: 'vault1_unlock',
            code: 11,
          ),
        ),
      ),
      throwsA(
        _transferError(
          PasswordVaultV1TransferError.memoryProtectionUnavailable,
        ),
      ),
    );
    expect(await catalog.readEntries(), isEmpty);
  });
}

void _registerImportIdentityAndSourceValidationTests() {
  test(
    'import rejects a lineage that does not authenticate the header id',
    () async {
      final source = await _writeSource(
        'identity-mismatch.vspvault',
        testPasswordVaultV1Container(marker: 0x23, identityMarker: 5),
      );

      await expectLater(
        store.prepareEncryptedImport(
          source: source,
          authenticator: _TestImportAuthenticator(
            (_) => _lineage(identityMarker: 6, commitMarker: 0x23),
          ),
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.identityMismatch)),
      );
      expect(await catalog.readEntries(), isEmpty);
    },
  );

  test(
    'import rejects non-file source entities before authentication',
    () async {
      final sourceDirectory = Directory(
        '${directory.path}${Platform.pathSeparator}not-a-file.vspvault',
      );
      await sourceDirectory.create();
      var authenticationAttempts = 0;

      await expectLater(
        store.prepareEncryptedImport(
          source: File(sourceDirectory.path),
          authenticator: _TestImportAuthenticator((_) {
            authenticationAttempts += 1;
            return _lineage(identityMarker: 7, commitMarker: 0x24);
          }),
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.corruptContainer)),
      );
      expect(authenticationAttempts, 0);
    },
  );
}

void _registerSourceMutationDuringAuthenticationTest() {
  test(
    'source mutation during native authentication invalidates preparation',
    () async {
      final source = await _writeSource(
        'authentication-race.vspvault',
        testPasswordVaultV1Container(marker: 0x25, identityMarker: 7),
      );

      await expectLater(
        store.prepareEncryptedImport(
          source: source,
          authenticator: _TestImportAuthenticator((_) async {
            await source.writeAsBytes(
              testPasswordVaultV1Container(marker: 0x26, identityMarker: 7),
              flush: true,
            );
            return _lineage(identityMarker: 7, commitMarker: 0x25);
          }),
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
      );
      expect(await catalog.readEntries(), isEmpty);
    },
  );
}

void _registerIdenticalImportTest() {
  test(
    'identical identity and ciphertext is reported without a rewrite',
    () async {
      final bytes = testPasswordVaultV1Container(
        marker: 0x31,
        identityMarker: 8,
      );
      final existing = await store.create(
        displayName: 'Existing',
        passwordHint: '',
        encryptedContainer: bytes,
      );
      final source = await _writeSource('identical.vspvault', bytes);

      final receipt = await store.prepareEncryptedImport(
        source: source,
        authenticator: _authenticator(identityMarker: 8, commitMarker: 0x31),
      );

      expect(
        receipt.conflict,
        PasswordVaultV1ImportConflict.identicalContainer,
      );
      expect(receipt.existingEntry?.vaultId, existing.entry.vaultId);
      await expectLater(
        store.commitNewEncryptedImport(
          receipt: receipt,
          displayName: 'Duplicate',
          passwordHint: '',
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
      );
      expect(await existing.entry.file.readAsBytes(), orderedEquals(bytes));
      receipt.dispose();
    },
  );
}

void _registerReplacementTests() {
  test(
    'replacement requires authorization and preserves the local identity',
    () async {
      final current = testPasswordVaultV1Container(
        marker: 0x32,
        identityMarker: 9,
      );
      final replacement = testPasswordVaultV1Container(
        marker: 0x33,
        identityMarker: 9,
      );
      final existing = await store.create(
        displayName: 'Replace me',
        passwordHint: '',
        encryptedContainer: current,
      );
      final source = await _writeSource('replacement.vspvault', replacement);
      final receipt = await store.prepareEncryptedImport(
        source: source,
        authenticator: _authenticator(identityMarker: 9, commitMarker: 0x33),
      );
      expect(
        receipt.conflict,
        PasswordVaultV1ImportConflict.replacementRequired,
      );

      await expectLater(
        store.replaceWithEncryptedImport(
          receipt: receipt,
          userAuthorized: false,
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.unauthorized)),
      );
      expect(receipt.isDisposed, isFalse);
      expect(await existing.entry.file.readAsBytes(), orderedEquals(current));

      final imported = await store.replaceWithEncryptedImport(
        receipt: receipt,
        userAuthorized: true,
      );
      expect(imported.replacedExisting, isTrue);
      expect(imported.entry.vaultId, existing.entry.vaultId);
      expect(imported.entry.containerVaultId, existing.entry.containerVaultId);
      expect(
        await existing.entry.file.readAsBytes(),
        orderedEquals(replacement),
      );
      expect(await source.readAsBytes(), orderedEquals(replacement));
    },
  );

  test(
    'replacement rejects a target changed after conflict inspection',
    () async {
      final current = testPasswordVaultV1Container(
        marker: 0x34,
        identityMarker: 10,
      );
      final replacement = testPasswordVaultV1Container(
        marker: 0x35,
        identityMarker: 10,
      );
      final intervening = testPasswordVaultV1Container(
        marker: 0x36,
        identityMarker: 10,
      );
      final existing = await store.create(
        displayName: 'Stale target',
        passwordHint: '',
        encryptedContainer: current,
      );
      final source = await _writeSource('stale-target.vspvault', replacement);
      final receipt = await store.prepareEncryptedImport(
        source: source,
        authenticator: _authenticator(identityMarker: 10, commitMarker: 0x35),
      );
      await existing.entry.file.writeAsBytes(intervening, flush: true);

      await expectLater(
        store.replaceWithEncryptedImport(
          receipt: receipt,
          userAuthorized: true,
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
      );
      expect(
        await existing.entry.file.readAsBytes(),
        orderedEquals(intervening),
      );
    },
  );
}

void _registerReceiptOwnerBindingTest() {
  test('a receipt cannot be reused by another Store instance', () async {
    final source = await _writeSource(
      'owner-bound.vspvault',
      testPasswordVaultV1Container(marker: 0x37, identityMarker: 11),
    );
    final receipt = await store.prepareEncryptedImport(
      source: source,
      authenticator: _authenticator(identityMarker: 11, commitMarker: 0x37),
    );
    final second = _store(vaultIdFactory: () => _localVaultIdB);

    await expectLater(
      second.commitNewEncryptedImport(
        receipt: receipt,
        displayName: 'Injected',
        passwordHint: '',
      ),
      throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
    );
    expect(await catalog.readEntries(), isEmpty);
    receipt.dispose();
  });
}

void _registerStaleImportSourceTest() {
  test('source CAS prevents commit after the selected file changes', () async {
    final source = await _writeSource(
      'stale-source.vspvault',
      testPasswordVaultV1Container(marker: 0x41, identityMarker: 12),
    );
    final receipt = await store.prepareEncryptedImport(
      source: source,
      authenticator: _authenticator(identityMarker: 12, commitMarker: 0x41),
    );
    await source.writeAsBytes(
      testPasswordVaultV1Container(marker: 0x42, identityMarker: 12),
      flush: true,
    );

    await expectLater(
      store.commitNewEncryptedImport(
        receipt: receipt,
        displayName: 'Stale source',
        passwordHint: '',
      ),
      throwsA(_transferError(PasswordVaultV1TransferError.staleReceipt)),
    );
    expect(await catalog.readEntries(), isEmpty);
  });
}

void _registerConcurrentIdentityTest() {
  test(
    'a concurrent identity registration prevents duplicate commit',
    () async {
      final candidate = testPasswordVaultV1Container(
        marker: 0x43,
        identityMarker: 13,
      );
      final source = await _writeSource('identity-race.vspvault', candidate);
      final receipt = await store.prepareEncryptedImport(
        source: source,
        authenticator: _authenticator(identityMarker: 13, commitMarker: 0x43),
      );
      final concurrent = _store(vaultIdFactory: () => _localVaultIdB);
      final winner = await concurrent.create(
        displayName: 'Concurrent winner',
        passwordHint: '',
        encryptedContainer: candidate,
      );

      await expectLater(
        store.commitNewEncryptedImport(
          receipt: receipt,
          displayName: 'Concurrent loser',
          passwordHint: '',
        ),
        throwsA(_transferError(PasswordVaultV1TransferError.conflict)),
      );
      expect((await catalog.readEntries()).keys, <String>[
        winner.entry.vaultId,
      ]);
    },
  );
}

void _registerInterruptedImportTest() {
  test('interrupted new import preserves catalog recovery identity', () async {
    final sourceBytes = testPasswordVaultV1Container(
      marker: 0x44,
      identityMarker: 14,
    );
    final source = await _writeSource('interrupted.vspvault', sourceBytes);
    final interrupted = _store(
      vaultIdFactory: () => _localVaultIdA,
      atomicWriteForTesting:
          ({
            required file,
            required bytes,
            required expectedSha256,
            required validator,
          }) async {
            await validator(bytes);
            await file.parent.create(recursive: true);
            await File('${file.path}.${'a' * 32}.recovery')
                .writeAsBytes(bytes, flush: true);
            throw const ToolboxPasswordVaultFileStoreException(
              ToolboxPasswordVaultFileStoreError.writeFailed,
              'simulated interrupted import',
            );
          },
    );
    final receipt = await interrupted.prepareEncryptedImport(
      source: source,
      authenticator: _authenticator(identityMarker: 14, commitMarker: 0x44),
    );

    await expectLater(
      interrupted.commitNewEncryptedImport(
        receipt: receipt,
        displayName: 'Interrupted import',
        passwordHint: '',
      ),
      throwsA(_transferError(PasswordVaultV1TransferError.writeFailed)),
    );

    final inventory = await interrupted.inspectCatalogStorage();
    expect(inventory.items, hasLength(1));
    expect(
      inventory.items.single.status,
      PasswordVaultV1LocalStorageStatus.recoveryRequired,
    );
    expect(
      inventory.items.single.entry.containerVaultId,
      testPasswordVaultV1ContainerId(14),
    );
  });
}

PasswordVaultV1Store _store({
  required String Function() vaultIdFactory,
  PasswordVaultV1AtomicWrite? atomicWriteForTesting,
}) {
  return PasswordVaultV1Store(
    applicationSupportDirectory: () async => directory,
    catalogStore: catalog,
    fileStore: ToolboxPasswordVaultFileStore(
      maxBytes: 16 * 1024 * 1024,
      secureFileHandleProviderForTesting:
          const ToolboxPlatformSecureFileHandleProvider(
            supportedPlatformForTesting: false,
          ),
    ),
    vaultIdFactory: vaultIdFactory,
    atomicWriteForTesting: atomicWriteForTesting,
  );
}

Future<File> _writeSource(String leafName, Uint8List bytes) async {
  final source = File('${directory.path}${Platform.pathSeparator}$leafName');
  await source.writeAsBytes(bytes, flush: true);
  return source;
}

PasswordVaultV1ImportAuthenticator _authenticator({
  required int identityMarker,
  required int commitMarker,
}) {
  return _TestImportAuthenticator(
    (_) => _lineage(identityMarker: identityMarker, commitMarker: commitMarker),
  );
}

PasswordVaultV1Lineage _lineage({
  required int identityMarker,
  required int commitMarker,
}) {
  final digest = commitMarker.toRadixString(16).padLeft(2, '0') * 32;
  final root =
      ((commitMarker + 1) & 0xff).toRadixString(16).padLeft(2, '0') * 32;
  return PasswordVaultV1Lineage(
    vaultId: testPasswordVaultV1ContainerId(identityMarker),
    viewId: testPasswordVaultV1ContainerId((identityMarker + 64) & 0xff),
    generation: 1,
    credentialGeneration: 1,
    commitIdHex: digest,
    parentCommitIdHex: null,
    partitionRootHex: root,
    partitionLength: 1,
  );
}

Matcher _transferError(PasswordVaultV1TransferError code) {
  return isA<PasswordVaultV1TransferException>().having(
    (error) => error.code,
    'code',
    code,
  );
}

final class _TestImportAuthenticator
    implements PasswordVaultV1ImportAuthenticator {
  const _TestImportAuthenticator(this.callback);

  final FutureOr<PasswordVaultV1Lineage> Function(Uint8List bytes) callback;

  @override
  Future<PasswordVaultV1Lineage> authenticate(
    Uint8List encryptedContainer,
  ) async => callback(encryptedContainer);
}

const _localVaultIdA = 'AAAAAAAAAAAAAAAAAAAAAA';
const _localVaultIdB = 'BBBBBBBBBBBBBBBBBBBBBB';
