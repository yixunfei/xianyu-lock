import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('Rust generates a strong password as an opaque credential handle', () {
    if (!CryptoNative.isSupported) {
      return;
    }
    final credential = CryptoNative.generatePasswordCredential(length: 32);
    try {
      expect(credential.utf8Length, 32);
      expect(credential.unicodeScalarLength, 32);
      expect(
        CryptoNative.credentialStrength(credential).index,
        greaterThanOrEqualTo(CryptoNativeCredentialStrength.strong.index),
      );
    } finally {
      credential.dispose();
    }
  });
}
