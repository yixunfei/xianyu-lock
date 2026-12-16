import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUpAll(() {
    // Deliberate test-process consent; production consent is acquired by the
    // native credential coordinator and is never persisted.
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  test(
    'prepared media encryption accepts only an opaque native credential',
    () {
      final service = ToolboxSteganographyService();
      final credential = createNativeTestCredential('strong-test-credential');
      try {
        service.validateWriteCredentialPolicy(
          encryption: ToolboxCryptoAlgorithm.xchacha20Poly1305,
          strength: ToolboxCryptoStrength.standard,
          credential: credential,
          dualLayerEnabled: false,
        );

        final payload = service.prepareTextPayload(
          text: 'native-credential payload',
          encryption: ToolboxCryptoAlgorithm.xchacha20Poly1305,
          credential: credential,
        );
        final locator = service.deriveWriteLocator(
          mediaKind: ToolboxSteganographyMediaKind.image,
          credential: credential,
          locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
          locatorStrength: ToolboxSteganographyLocatorStrength.standard,
          carrierProtectionMode:
              ToolboxSteganographyCarrierProtectionMode.deniable,
        );

        expect(payload.blockBytes, isNotEmpty);
        expect(locator.locatorKey.length, greaterThan(0));
        expect(
          locator.locatorKey.protection,
          anyOf(
            CryptoNativeMemoryProtection.locked,
            CryptoNativeMemoryProtection.unlockedWithSessionConsent,
          ),
        );
        payload.wipe();
        locator.wipe();
      } finally {
        credential.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
