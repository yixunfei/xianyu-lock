import 'dart:io';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';
import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:path_provider/path_provider.dart';

import '../test/support/native_credential_test_support.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'mobile secure-file store preserves a newly created vault for unlock',
    (_) async {
      expect(Platform.isAndroid || Platform.isIOS, isTrue);
      const secureFiles = ToolboxPlatformSecureFileHandleProvider();
      expect(
        await secureFiles.support(),
        ToolboxSecureFileHandleSupport.supported,
      );

      final supportDirectory = await getApplicationSupportDirectory();
      final directory = await supportDirectory.createTemp(
        'password_vault_v1_mobile_round_trip_',
      );
      addTearDown(() async {
        if (await directory.exists()) {
          await directory.delete(recursive: true);
        }
      });

      final credential = createAutoDisposedNativeTestCredential(
        'password-vault-v1-mobile-round-trip',
      );
      const kdf = PasswordVaultV1KdfParameters(
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
      );
      final createdSession = await ToolboxPasswordVaultV1.createAsync(
        primaryCredential: credential,
        kdf: kdf,
      );
      addTearDown(createdSession.session.dispose);
      final originalBytes = createdSession.session
          .serializeEncryptedContainer();

      PasswordVaultV1Store createStore() => PasswordVaultV1Store(
        applicationSupportDirectory: () async => directory,
        fileStore: ToolboxPasswordVaultFileStore(maxBytes: 16 * 1024 * 1024),
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => directory,
        ),
        vaultIdFactory: () => 'M' * 22,
      );

      final created = await createStore().create(
        displayName: 'Mobile secure round trip',
        passwordHint: '',
        encryptedContainer: originalBytes,
      );
      // Use a fresh Store instance to exercise the on-disk catalog and file
      // path used after leaving and reopening the mobile module.
      final loaded = await createStore().read(created.entry);
      expect(loaded.bytes, orderedEquals(originalBytes));

      PasswordVaultV1OpenResult? reopened;
      try {
        reopened = await ToolboxPasswordVaultV1.unlockAsync(
          encryptedContainer: loaded.bytes,
          credential: credential,
        );
        expect(reopened.view, PasswordVaultV1View.primary);
        expect(
          reopened.session.lineage().vaultId,
          createdSession.session.lineage().vaultId,
        );
      } finally {
        reopened?.session.dispose();
        wipeSensitiveBytes(loaded.bytes);
        wipeSensitiveBytes(originalBytes);
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
