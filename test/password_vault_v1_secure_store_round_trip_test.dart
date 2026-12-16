import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'toolbox_secure_file_handle/support.dart';

void main() {
  TestWidgetsFlutterBinding.ensureInitialized();

  test(
    'native-created vault survives secure-handle store round trip and unlock',
    () async {
      final directory = await Directory.systemTemp.createTemp(
        'password_vault_v1_secure_round_trip_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });

      final credential = createAutoDisposedNativeTestCredential(
        'password-vault-v1-secure-store-test',
      );
      const kdf = PasswordVaultV1KdfParameters(
        memoryKib: 19 * 1024,
        iterations: 2,
        parallelism: 1,
      );
      final secureHandleProvider = SecureFileHandleTestRecordingProvider();
      final store = PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        fileStore: ToolboxPasswordVaultFileStore(
          maxBytes: 16 * 1024 * 1024,
          secureFileHandleProviderForTesting: secureHandleProvider,
        ),
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => directory,
        ),
        vaultIdFactory: () => 'R' * 22,
      );

      final createdSession = await ToolboxPasswordVaultV1.createAsync(
        primaryCredential: credential,
        kdf: kdf,
      );
      addTearDown(createdSession.session.dispose);
      final originalBytes = createdSession.session
          .serializeEncryptedContainer();

      // Keep this on the secure-handle path: mobile must persist these exact
      // native bytes before a later unlock can decode the container.
      final created = await store.create(
        displayName: 'Secure round trip',
        passwordHint: '',
        encryptedContainer: originalBytes,
      );
      final loaded = await store.read(created.entry);
      expect(loaded.bytes, orderedEquals(originalBytes));
      expect(secureHandleProvider.renameCalls, 1);

      final reopened = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: loaded.bytes,
        credential: credential,
      );
      addTearDown(reopened.session.dispose);
      expect(
        reopened.session.lineage().vaultId,
        createdSession.session.lineage().vaultId,
      );
      expect(reopened.view, PasswordVaultV1View.primary);
    },
  );
}
