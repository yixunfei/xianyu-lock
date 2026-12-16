import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/secure_input_session_factory.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_catalog.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_transfer_staging.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets(
    'stages and authenticates an exported Password Vault on Android',
    (_) async {
      expect(Platform.isAndroid, isTrue);
      final container = base64Decode(_fixtureBase64);
      final kdf = ToolboxPasswordVaultV1.inspectKdfParameters(container);
      final probe = CryptoNative.probeArgon2WorkspaceDetailed(
        kdf.memoryKib * 1024,
      );
      expect(probe.protection, CryptoNativeMemoryProtection.unlockedNoDump);
      expect(probe.osErrorCode, isNot(0));

      final root = await Directory.systemTemp.createTemp(
        'cvt_android_password_vault_import_',
      );
      addTearDown(() async {
        if (await root.exists()) {
          await root.delete(recursive: true);
        }
      });
      final stager = PlatformPasswordVaultV1ImportStager(
        temporaryDirectoryProvider: () async => root,
      );
      final staged = await stager.stage(container);
      addTearDown(staged.dispose);
      final stagedPath = staged.source.path;
      container.fillRange(0, container.length, 0);

      final input = createSecureInputSession(
        kind: SensitiveValueKind.masterPassword,
        maximumUtf8Bytes: 64 * 1024,
      );
      addTearDown(input.dispose);
      for (final scalar in '123'.runes) {
        input.insertScalar(scalar);
      }
      final credential = input.submit(allowEmpty: false);
      addTearDown(credential.dispose);
      final store = PasswordVaultV1Store(
        applicationSupportDirectory: () async => root,
        catalogStore: ToolboxPasswordVaultCatalogStore(
          directoryProvider: () async => root,
        ),
        fileStore: ToolboxPasswordVaultFileStore(
          maxBytes: 16 * 1024 * 1024,
          secureFileHandleProviderForTesting:
              const ToolboxPlatformSecureFileHandleProvider(
                supportedPlatformForTesting: false,
              ),
        ),
      );
      final receipt = await store.prepareEncryptedImport(
        source: staged.source,
        authenticator: PasswordVaultV1NativeImportAuthenticator(credential),
      );
      addTearDown(receipt.dispose);

      expect(receipt.conflict, PasswordVaultV1ImportConflict.none);
      expect(receipt.containerVaultId, '-HP1KZrsuKE5ipO2GjANTA');
      expect(receipt.lineage.generation, 2);
      expect(receipt.lineage.credentialGeneration, greaterThanOrEqualTo(1));
      expect(receipt.sourceVersion.length, 1129);

      receipt.dispose();
      expect(await staged.dispose(), isTrue);
      expect(
        await FileSystemEntity.type(stagedPath, followLinks: false),
        FileSystemEntityType.notFound,
      );
    },
    timeout: const Timeout(Duration(minutes: 5)),
  );
}

const _fixtureBase64 =
    'Q1ZUVkxUNgYBAgcAAgQDBQYHAAD4c/Upmuy4oTmKk7YaMA1MyuFWruYTkg2Gq4RuIW6ndSgQyXlfyjRQS+UEFGpQGy4AAAIABAAAAAEAAAABAAAAmx2dmLaBhbWtnjRy2u+cUIvF7FzY4GyewkN62bUwhm6QAAAAXFbZtxqNfCmn8ga5XSRwEzixolm+S1x2u740+4skD8lCzKYDeWtXDkDTgSvOArr6NFTcbrhyF4CkoqU9j8CrJWSqqLPmWAWyymONq/etiqDig8eeXgKhIRDKIS7cHfrLstEe8xL+KKyA7QYYj1+BNf/Pjd327tSwG/sM8l2MlKkSCjVpMstUJgCXGzZ/+MBdAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIAAAAAAAAAbAbyxb1Gvu1+Navg8/tZhFdCYAdyxZX+/sPg8BuWM3jlAQAAOuk58hwxKlYJTsu7UlvNrXpwMGpeJBhwGatMfqPDWRso3FhDjZEFEjsExQYPK69S36Oj/6l6halpQFoEpQg+r3vQsTTGoWZg2b8g6hY4+yY5dJpIlZ+ImpxC/c/9SOJnkfaS7CF9xZoNgbL+sDwmvnFNnQYj9JA2RYLB2fU0J4kUINf8/tuG+3PEsg8Kde0rxwggO26U1fwKAG7XqwNlFXmn3XuDtVp1m7LzHk6Q+9Dc7pgNF2Qejbc/FZBph0B0tBKF8InVtZQRGPDl7I69ne9qCdBFTBJAwgBioj76yK0jaVtOqOyoygEtGNjxbVivARmAA1XmWacJtUNcHqBZ/f9iKW7qIwHnhYcgWkKoJfzJx5wLVzXNvycLjP5+KHn0EdqDzLpL8mXjWSziP381Vzv2WwKC7eFZJeOGlSl/yJGa8AOnl1HIM1TN+gIK4mAqzSmNlKtFb+dbnCu6EIotz1N5x8b/HV14vmqUMfDBtB1Ez8SC12/LP5NIHvo9YSg82c7Jqs/g7XJvD66Bo6R0b6AeAJ9pdNTZIRx89fJIoe5Eb9SuHHDL4zAFkNVUJhhS5R1SeTYSB3UfhtdiPUqPThRF/T/8JV8tIcEu5e+S+9/lDoe0NhHoCu46VzOb7tAStstSWoIBAAAAAAAAACrqwGw6WinMjxBXL8cMTWZNgcXvnbLgV7z06C0h8D91/AAAAJ11ZRFhNuS5WuKGHf97FgGcx25+FwHOhxHye8cqIvT2B+QcSUuJabNxFu19Kmh39M0jy3KPztJoaxEBeVG97F8U4H/1xsi1eNGmbce0zqiULk3V/VU6ODn1rSKjwMtIe9MZG3mAPg5iC9U+N6i+Bn7eufaoJxkMVwDXNY+PUcJFR/dlEZCgSwJKSEcvkRd/GSC1z1t+mA9RPVYtnjNik6yA3+7cT50sn1OYbUat/+o45L6Ny/xP7E8RWmFWXJ7AwyUwDWH1kFE/bmNaeJmh018Boi8XaCnAFC04J+zrxVkRwMOksPgGIJlhDUmuF6wIhFSBbqM4OWNlHfohJw==';
