import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/root_key_derivation.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerRootKeyDerivationParameterTests();
  _registerRootKeyDerivationHandleTests();
}

void _registerRootKeyDerivationParameterTests() {
  test('KDF settings enforce the supported native Argon2 envelope', () {
    final derivation = RootKeyDerivation();
    derivation.validate(
      const KdfSettings(memoryKib: 64 * 1024, iterations: 3, parallelism: 1),
    );
    derivation.validate(
      const KdfSettings(memoryKib: 256 * 1024, iterations: 4, parallelism: 4),
    );

    for (final invalid in <KdfSettings>[
      const KdfSettings(
        memoryKib: (64 * 1024) - 1,
        iterations: 3,
        parallelism: 1,
      ),
      const KdfSettings(
        memoryKib: (64 * 1024) + 1,
        iterations: 3,
        parallelism: 1,
      ),
      const KdfSettings(memoryKib: 257 * 1024, iterations: 3, parallelism: 1),
      const KdfSettings(memoryKib: 64 * 1024, iterations: 1, parallelism: 1),
      const KdfSettings(memoryKib: 64 * 1024, iterations: 3, parallelism: 5),
    ]) {
      expect(
        () => derivation.validate(invalid),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}

void _registerRootKeyDerivationHandleTests() {
  test('root derivation and expansion remain native handle-only', () {
    var argon2idCalls = 0;
    final derivation = RootKeyDerivation(
      onArgon2idInvocation: () => argon2idCalls += 1,
    );
    final credential = createAutoDisposedNativeTestCredential(
      'root-kdf-test-credential',
    );
    final keyFile = Uint8List.fromList(
      List<int>.generate(32, (index) => index + 1),
    );
    final salt = Uint8List.fromList(List<int>.generate(16, (index) => index));
    final originalKeyFile = Uint8List.fromList(keyFile);
    final originalSalt = Uint8List.fromList(salt);
    CryptoNativeKeyHandle? root;
    CryptoNativeKeyHandle? expanded;
    try {
      final result = derivation.derive(
        credential: credential,
        keyFileBytes: keyFile,
        salt: salt,
        macAlgorithm: ToolboxCryptoMacAlgorithm.sha256,
        kdfSettings: const KdfSettings(
          memoryKib: 64 * 1024,
          iterations: 3,
          parallelism: 1,
        ),
      );
      root = result.key;
      expect(root.length, 64);
      expect(argon2idCalls, 1);
      expect(keyFile, originalKeyFile);
      expect(salt, originalSalt);
      expect(
        root.protection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
        ),
      );
      expect(
        result.workspaceProtection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
        ),
      );

      expanded = derivation.expand(root, 'test-purpose', 80);
      expect(expanded.length, 80);
      expect(
        expanded.protection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
        ),
      );
    } finally {
      expanded?.dispose();
      root?.dispose();
      keyFile.fillRange(0, keyFile.length, 0);
      salt.fillRange(0, salt.length, 0);
      originalKeyFile.fillRange(0, originalKeyFile.length, 0);
      originalSalt.fillRange(0, originalSalt.length, 0);
    }
    expect(() => root!.handleForNativePlatformUse, throwsStateError);
    expect(() => expanded!.handleForNativePlatformUse, throwsStateError);
  });
}
