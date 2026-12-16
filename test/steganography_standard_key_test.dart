@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_steganography_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';
import 'toolbox_steganography_service/support.dart';

final crypto = ToolboxCryptoService();
final steganography = ToolboxSteganographyService();

void main() {
  setUpAll(() {
    // The test process explicitly accepts the same process-scoped fallback
    // that the production UI asks the user to approve after lock failure.
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
  });

  _registerSteganographyManagedKeyRoundTripTests();
  _registerSteganographyWrongRecipientTest();
}

void _registerSteganographyManagedKeyRoundTripTests() {
  for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values) {
    test(
      '${algorithm.id} managed PEM keys protect and verify a Stego payload',
      () => _expectSteganographyManagedKeyRoundTrip(algorithm),
      timeout: const Timeout(Duration(minutes: 2)),
    );
  }
}

void _expectSteganographyManagedKeyRoundTrip(
  ToolboxCryptoAsymmetricAlgorithm algorithm,
) {
  final locatorCredential = createNativeTestCredential(
    'independent-locator-passphrase',
  );
  final keyPair = NativeAsymmetricKeyTestFixture.generate(algorithm: algorithm);
  final recipient = algorithm.supportsRecipient
      ? keyPair
      : NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
  try {
    final signatureMode = switch (algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        ToolboxCryptoSignatureMode.mlDsa65,
      ToolboxCryptoAsymmetricAlgorithm.ec =>
        ToolboxCryptoSignatureMode.ecdsaSha256,
      ToolboxCryptoAsymmetricAlgorithm.sm2 => ToolboxCryptoSignatureMode.sm2Sm3,
    };
    final contentCipher = algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
        ? ToolboxCryptoAlgorithm.sm4Gcm
        : ToolboxCryptoAlgorithm.aesGcm;
    final payload = steganography.prepareTextPayload(
      text: 'real-key-stego-${algorithm.id}',
      encryption: contentCipher,
      credential: null,
      signatureMode: signatureMode,
      recipientPublicKeyText: recipient.publicKeyText,
      signingPrivateKey: keyPair.key,
    );
    final writeLocator = steganography.deriveWriteLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      credential: locatorCredential,
      locatorAlgorithm: ToolboxSteganographyLocatorAlgorithm.sha256,
      locatorStrength: ToolboxSteganographyLocatorStrength.standard,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
    );
    final embedded = steganography.embedPreparedSingle(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: steganographyTestMakePngCarrier(width: 224, height: 224),
      payload: payload,
      locator: writeLocator,
      carrierProtectionMode: ToolboxSteganographyCarrierProtectionMode.deniable,
      allowCarrierOverwrite: true,
    );
    final plan = steganography.inspectRevealLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
    );
    final readLocator = steganography.deriveRevealLocator(
      plan: plan,
      credential: locatorCredential,
      hiddenLayer: false,
    );
    final prepared = steganography.extractPreparedRevealWithLocator(
      mediaKind: ToolboxSteganographyMediaKind.image,
      carrierBytes: embedded.bytes,
      plan: plan,
      locator: readLocator,
    );
    expect(
      ascii.decode(prepared.cryptoEnvelopeBytes.sublist(0, 8)),
      'CVTRCP01',
    );
    expect(
      () => steganography.decryptPreparedText(
        prepared: prepared,
        credential: null,
        recipientPrivateKey: recipient.key,
      ),
      throwsA(isA<ToolboxSteganographyException>()),
    );
    final revealed = steganography.decryptPreparedText(
      prepared: prepared,
      credential: null,
      recipientPrivateKey: recipient.key,
      verificationPublicKeyText: keyPair.publicKeyText,
    );
    expect(revealed.text, 'real-key-stego-${algorithm.id}');

    payload.wipe();
    writeLocator.wipe();
    plan.wipe();
    readLocator.wipe();
    prepared.wipe();
    embedded.bytes.fillRange(0, embedded.bytes.length, 0);
  } finally {
    if (!identical(recipient, keyPair)) recipient.dispose();
    keyPair.dispose();
    locatorCredential.dispose();
  }
}

void _registerSteganographyWrongRecipientTest() {
  test('Stego recipient payload rejects a different private key', () {
    final intended = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    final wrong = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    final encrypted = crypto.encryptBytes(
      plainBytes: Uint8List.fromList(utf8.encode('wrong-key-check')),
      algorithm: ToolboxCryptoAlgorithm.aesGcm,
      strength: ToolboxCryptoStrength.standard,
      credential: null,
      recipientPublicKeyText: intended.publicKeyText,
    );
    expect(
      () => crypto.decryptBytes(
        envelopeBytes: encrypted.envelopeBytes,
        credential: null,
        recipientPrivateKey: wrong.key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    encrypted.envelopeBytes.fillRange(0, encrypted.envelopeBytes.length, 0);
    encrypted.cipherBytes.fillRange(0, encrypted.cipherBytes.length, 0);
    wrong.dispose();
    intended.dispose();
  }, timeout: const Timeout(Duration(minutes: 2)));
}
