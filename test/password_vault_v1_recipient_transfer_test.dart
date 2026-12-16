@Tags(<String>['slow'])
library;

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_recipient_transfer.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';

void main() {
  _registerRecipientAlgorithmRoundTrips();
  _registerGenericEnvelopeRejectionTest();
  _registerSeparateCredentialGateTest();
}

void _registerRecipientAlgorithmRoundTrips() {
  for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values.where(
    (a) => a.supportsRecipient,
  )) {
    test(
      '${algorithm.id} wraps only the transfer copy of a v1 vault',
      () async {
        final vaultCredential = createNativeTestCredential('vault password');
        PasswordVaultV1OpenResult? opened;
        Uint8List? container;
        Uint8List? envelope;
        Uint8List? restored;
        NativeAsymmetricKeyTestFixture? keyPair;
        try {
          opened = await ToolboxPasswordVaultV1.createAsync(
            primaryCredential: vaultCredential,
            kdf: const PasswordVaultV1KdfParameters(
              memoryKib: 19 * 1024,
              iterations: 2,
              parallelism: 1,
            ),
          );
          container = opened.session.serializeEncryptedContainer();
          keyPair = NativeAsymmetricKeyTestFixture.generate(
            algorithm: algorithm,
          );
          final codec = PasswordVaultV1RecipientTransferCodec();
          envelope = codec.wrap(
            encryptedContainer: container,
            recipientPublicKeyText: keyPair.publicKeyText,
            recipientAlgorithm: algorithm,
          );
          expect(codec.isRecipientEnvelope(envelope), isTrue);
          expect(codec.isRecipientEnvelope(container), isFalse);

          restored = codec.unwrap(
            recipientEnvelope: envelope,
            recipientPrivateKey: keyPair.key,
          );
          expect(restored, container);

          final unlocked = await ToolboxPasswordVaultV1.unlockAsync(
            encryptedContainer: restored,
            credential: vaultCredential,
          );
          unlocked.session.dispose();
        } finally {
          restored?.fillRange(0, restored.length, 0);
          envelope?.fillRange(0, envelope.length, 0);
          container?.fillRange(0, container.length, 0);
          opened?.session.dispose();
          keyPair?.dispose();
          vaultCredential.dispose();
        }
      },
      timeout: const Timeout(Duration(minutes: 2)),
    );
  }
}

void _registerGenericEnvelopeRejectionTest() {
  test('a generic recipient envelope is rejected as a vault transfer', () {
    final keyPair = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    Uint8List? envelope;
    try {
      final crypto = ToolboxCryptoService();
      final result = crypto.encryptBytes(
        plainBytes: Uint8List.fromList(<int>[1, 2, 3]),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: null,
        recipientPublicKeyText: keyPair.publicKeyText,
      );
      envelope = result.envelopeBytes;
      result.cipherBytes.fillRange(0, result.cipherBytes.length, 0);
      expect(
        () => PasswordVaultV1RecipientTransferCodec().unwrap(
          recipientEnvelope: envelope!,
          recipientPrivateKey: keyPair.key,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    } finally {
      envelope?.fillRange(0, envelope.length, 0);
      keyPair.dispose();
    }
  });
}

void _registerSeparateCredentialGateTest() {
  test(
    'recipient key and vault master credential remain separate gates',
    () async {
      final vaultCredential = createNativeTestCredential('vault password');
      final wrongVaultCredential = createNativeTestCredential(
        'wrong vault password',
      );
      PasswordVaultV1OpenResult? opened;
      Uint8List? container;
      Uint8List? envelope;
      Uint8List? restored;
      NativeAsymmetricKeyTestFixture? intended;
      NativeAsymmetricKeyTestFixture? different;
      try {
        opened = await ToolboxPasswordVaultV1.createAsync(
          primaryCredential: vaultCredential,
          kdf: const PasswordVaultV1KdfParameters(
            memoryKib: 19 * 1024,
            iterations: 2,
            parallelism: 1,
          ),
        );
        container = opened.session.serializeEncryptedContainer();
        intended = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        different = NativeAsymmetricKeyTestFixture.generate(
          algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );
        final codec = PasswordVaultV1RecipientTransferCodec();
        envelope = codec.wrap(
          encryptedContainer: container,
          recipientPublicKeyText: intended.publicKeyText,
          recipientAlgorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        );

        expect(
          () => codec.unwrap(
            recipientEnvelope: envelope!,
            recipientPrivateKey: different!.key,
          ),
          throwsA(isA<ToolboxCryptoException>()),
          reason: 'a wrong transfer key must not reach the vault gate',
        );

        restored = codec.unwrap(
          recipientEnvelope: envelope,
          recipientPrivateKey: intended.key,
        );
        await expectLater(
          ToolboxPasswordVaultV1.unlockAsync(
            encryptedContainer: restored,
            credential: wrongVaultCredential,
          ),
          throwsA(
            isA<CryptoNativeException>().having(
              (error) => error.isAuthenticationFailure,
              'authentication failure',
              isTrue,
            ),
          ),
          reason: 'the transfer key must not replace the vault master secret',
        );
      } finally {
        restored?.fillRange(0, restored.length, 0);
        envelope?.fillRange(0, envelope.length, 0);
        container?.fillRange(0, container.length, 0);
        opened?.session.dispose();
        different?.dispose();
        intended?.dispose();
        wrongVaultCredential.dispose();
        vaultCredential.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}
