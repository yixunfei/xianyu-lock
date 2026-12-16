import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_backend.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:crypto/crypto.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path_provider/path_provider.dart';

import '../test/support/native_credential_test_support.dart';

// Only synthetic material. The test vault carries the recovery key as a
// protected record field so the test never needs a plaintext key export.
// The default runs both roles with separate stores. For two devices build
// this target twice with --dart-define=CVT_TRANSFER_ROLE=source and then
// destination. When synthetic-transfer.ready appears in each isolated app's
// support directory, read (source) or write (destination) just the sealed
// .vspvault file. Check the exact length and digest across the transfer,
// then create synthetic-transfer.done on that device to continue the test.
void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();
  testWidgets('reopen transferred vault and recover both mappings', (
    tester,
  ) async {
    const role = String.fromEnvironment(
      'CVT_TRANSFER_ROLE',
      defaultValue: 'local',
    );
    expect(['local', 'source', 'destination'], contains(role));
    final root = await getApplicationSupportDirectory();
    final transfer = File('${root.path}/synthetic-transfer.vspvault');
    final ready = File('${root.path}/synthetic-transfer.ready');
    final done = File('${root.path}/synthetic-transfer.done');
    for (final file in [transfer, ready, done]) {
      if (await file.exists()) await file.delete();
      addTearDown(() async {
        if (await file.exists()) await file.delete();
      });
    }
    if (role != 'destination') {
      await _export(await _newStore(root), transfer);
    }
    if (role != 'local') {
      await ready.create();
      final deadline = DateTime.now().add(const Duration(seconds: 90));
      while (!await done.exists()) {
        if (DateTime.now().isAfter(deadline)) fail('Test transfer timed out.');
        await Future<void>.delayed(const Duration(milliseconds: 250));
      }
    }
    if (role != 'source') await _recover(await _newStore(root), transfer);
  }, timeout: const Timeout(Duration(minutes: 4)));
}

Future<PasswordVaultV1Store> _newStore(Directory root) async {
  final dir = await root.createTemp('transfer-');
  addTearDown(() => dir.delete(recursive: true));
  return PasswordVaultV1Store(
    applicationSupportDirectory: () async => dir,
    catalogStore: ToolboxPasswordVaultCatalogStore(
      directoryProvider: () async => dir,
    ),
  );
}

CryptoNativeCredentialHandle _master() =>
    createAutoDisposedNativeTestCredential('Synthetic transfer scenario');

Future<String> _mappingDigest(
  PasswordDerivationBackend backend,
  CryptoNativeCredentialHandle factor,
  String salt,
) async {
  final input = createAutoDisposedNativeTestCredential(
    'Synthetic mapping input',
  );
  final digests = <String>[];
  for (final mode in [FingerprintKeyMode.raw, FingerprintKeyMode.combined]) {
    final bytes = await backend.mapKeyFile(
      mode: mode,
      profileSalt: salt,
      factor: factor,
      passphrase: mode == FingerprintKeyMode.raw ? null : input,
    );
    try {
      expect(bytes.length, 32);
      digests.add(sha256.convert(bytes).toString());
    } finally {
      wipeSensitiveBytes(bytes);
    }
  }
  return digests.join('.');
}

Future<void> _export(PasswordVaultV1Store store, File transfer) async {
  final backend = NativePasswordDerivationBackend();
  addTearDown(backend.cancel);
  final factor = backend.randomSecret();
  addTearDown(factor.dispose);
  final salt = base64Url.encode(List.filled(32, 7)).replaceAll('=', '');
  final expected = await _mappingDigest(backend, factor, salt);
  final backup = backend.exportRecovery(factor, salt);
  addTearDown(backup.dispose);
  final opened = await ToolboxPasswordVaultV1.createAsync(
    primaryCredential: _master(),
    kdf: const PasswordVaultV1KdfParameters(
      memoryKib: 19456,
      iterations: 2,
      parallelism: 1,
    ),
  );
  try {
    opened.session.upsertRecord(
      title: createAutoDisposedNativeTestCredential('Synthetic mapping'),
      username: createAutoDisposedNativeTestCredential(salt),
      hint: createAutoDisposedNativeTestCredential(expected),
      notes: createAutoDisposedNativeTestCredential(backup.envelope),
      secret: backup.recoveryKey,
    );
    final created = await store.create(
      displayName: 'Source',
      passwordHint: '',
      encryptedContainer: opened.session.serializeEncryptedContainer(),
    );
    final export = await store.prepareEncryptedExport(
      entry: created.entry,
      expectedVersion: created.version,
    );
    await transfer.writeAsBytes(export.takeEncryptedContainer(), flush: true);
  } finally {
    opened.session.dispose();
  }
}

Future<void> _recover(PasswordVaultV1Store store, File transfer) async {
  final receipt = await store.prepareEncryptedImport(
    source: transfer,
    authenticator: PasswordVaultV1NativeImportAuthenticator(_master()),
  );
  final imported = await store.commitNewEncryptedImport(
    receipt: receipt,
    displayName: 'Destination',
    passwordHint: '',
  );
  await transfer.delete();
  final loaded = await store.read(imported.entry);
  final reopened = await ToolboxPasswordVaultV1.unlockAsync(
    encryptedContainer: loaded.bytes,
    credential: _master(),
  );
  addTearDown(reopened.session.dispose);
  expect(reopened.session.lineage().vaultId, receipt.containerVaultId);
  final record = reopened.session.records().single;
  expect(record.title, 'Synthetic mapping');
  final key = reopened.session.revealField(
    record.id,
    PasswordVaultV1RecordField.secret,
  );
  addTearDown(key.dispose);
  final backend = NativePasswordDerivationBackend();
  addTearDown(backend.cancel);
  final restored = backend.restoreRecovery(
    recoveryKey: key,
    profileSalt: record.username,
    envelope: record.notes,
  );
  addTearDown(restored.dispose);
  expect(
    await _mappingDigest(backend, restored, record.username) == record.hint,
    isTrue,
  );
}
