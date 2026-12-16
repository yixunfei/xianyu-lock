@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';
import 'support/native_asymmetric_key_test_support.dart';

final service = ToolboxCryptoService();
final message = Uint8List.fromList(utf8.encode('standard-key-round-trip'));

void main() {
  _registerAsymmetricPemRoundTripTests();
  _registerProtectedPrivateKeyTest();
  _registerLegacyAsymmetricFormatRejectionTest();
  _registerRecipientEnvelopeTests();
  _registerSignedEnvelopeTests();
}

void _registerAsymmetricPemRoundTripTests() {
  for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values) {
    test('${algorithm.id} PEM signing and hybrid encryption round-trip', () {
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: algorithm,
      );
      try {
        expect(
          generated.publicKeyText,
          startsWith('-----BEGIN PUBLIC KEY-----'),
        );
        expect(generated.publicKeyFingerprint, hasLength(64));

        final signature = service.signBytesWithNativeKey(
          bytes: message,
          key: generated.key,
        );
        final verified = service.verifyBytes(
          bytes: message,
          publicKeyText: generated.publicKeyText,
          signatureText: signature.signatureText,
        );
        expect(verified.isValid, isTrue);

        if (!algorithm.supportsRecipient) {
          expect(
            () => service.encryptBytesWithPublicKey(
              plainBytes: message,
              publicKeyText: generated.publicKeyText,
            ),
            throwsA(isA<ToolboxCryptoException>()),
          );
          return;
        }
        final encrypted = service.encryptBytesWithPublicKey(
          plainBytes: message,
          publicKeyText: generated.publicKeyText,
        );
        final decrypted = service.decryptBytesWithNativeKey(
          cipherText: encrypted.cipherText,
          key: generated.key,
        );
        expect(decrypted, message);
        decrypted.fillRange(0, decrypted.length, 0);
      } finally {
        generated.dispose();
      }
    }, timeout: const Timeout(Duration(minutes: 2)));
  }
}

void _registerProtectedPrivateKeyTest() {
  test(
    'encrypted private-key file reloads only through a native handle',
    () async {
      final correct = createNativeTestCredential(
        'correct horse battery staple',
      );
      final wrong = createNativeTestCredential('wrong passphrase');
      final directory = await Directory.systemTemp.createTemp(
        'cipher-vault-private-key-',
      );
      final generated = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        curve: ToolboxCryptoEcCurve.p384,
      );
      CryptoNativeAsymmetricKey? loaded;
      try {
        final path = '${directory.path}${Platform.pathSeparator}key.pem';
        final digest = generated.exportPrivateKeyToFile(
          path: path,
          passphrase: correct,
        );
        loaded = CryptoNative.parseAsymmetricKeyFile(
          path: path,
          expectedSha256: digest,
          passphrase: correct,
        );
        expect(loaded.info.algorithm, CryptoNativeAsymmetricAlgorithm.p384);
        expect(loaded.info.isPrivate, isTrue);
        expect(loaded.info.sourceWasEncrypted, isTrue);

        expect(
          () => CryptoNative.parseAsymmetricKeyFile(
            path: path,
            expectedSha256: digest,
            passphrase: wrong,
          ),
          throwsA(
            isA<CryptoNativeException>().having(
              (error) => error.isAuthenticationFailure,
              'authentication failure',
              isTrue,
            ),
          ),
        );
        digest.fillRange(0, digest.length, 0);
      } finally {
        loaded?.dispose();
        generated.dispose();
        await directory.delete(recursive: true);
        wrong.dispose();
        correct.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerLegacyAsymmetricFormatRejectionTest() {
  test('legacy project JSON keys and cipher text are rejected', () {
    const legacy = '{"format":"cipher_vault_asymmetric_key_v1","version":1}';
    expect(
      () => service.inspectAsymmetricKey(legacy),
      throwsA(isA<ToolboxCryptoException>()),
    );
    final key = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    try {
      expect(
        () => service.decryptBytesWithNativeKey(
          cipherText:
              '{"format":"cipher_vault_asymmetric_cipher_v1","version":1}',
          key: key.key,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    } finally {
      key.dispose();
    }
  });
}

void _registerRecipientEnvelopeTests() {
  for (final recipientAlgorithm
      in ToolboxCryptoAsymmetricAlgorithm.values.where(
        (a) => a.supportsRecipient,
      )) {
    test('${recipientAlgorithm.id} wraps the shared application envelope', () {
      final keyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: recipientAlgorithm,
      );
      final aad = Uint8List.fromList(<int>[9, 8, 7]);
      final encrypted = service.encryptBytes(
        plainBytes: message,
        algorithm: recipientAlgorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
            ? ToolboxCryptoAlgorithm.sm4Gcm
            : ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: null,
        recipientPublicKeyText: keyPair.publicKeyText,
        additionalAuthenticatedData: aad,
      );
      expect(String.fromCharCodes(encrypted.envelopeBytes.take(8)), 'CVTRCP01');

      final inspected = service.inspectEnvelopeKdfResource(
        encrypted.envelopeBytes,
      );
      try {
        final decrypted = service.decryptBytes(
          envelopeBytes: encrypted.envelopeBytes,
          credential: null,
          recipientPrivateKey: keyPair.key,
          additionalAuthenticatedData: aad,
          confirmedKdfCost: inspected.requiresExplicitResourceConfirmation
              ? inspected
              : null,
        );
        expect(decrypted.plainBytes, message);
        decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
      } finally {
        encrypted.envelopeBytes.fillRange(0, encrypted.envelopeBytes.length, 0);
        encrypted.cipherBytes.fillRange(0, encrypted.cipherBytes.length, 0);
        keyPair.dispose();
      }
    }, timeout: const Timeout(Duration(minutes: 2)));
  }
}

void _registerSignedEnvelopeTests() {
  for (final signingAlgorithm in ToolboxCryptoAsymmetricAlgorithm.values) {
    test('${signingAlgorithm.id} signs the shared application envelope', () {
      final keyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: signingAlgorithm,
      );
      try {
        final signatureMode = switch (signingAlgorithm) {
          ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
            ToolboxCryptoSignatureMode.mlDsa65,
          ToolboxCryptoAsymmetricAlgorithm.ec =>
            ToolboxCryptoSignatureMode.ecdsaSha256,
          ToolboxCryptoAsymmetricAlgorithm.sm2 =>
            ToolboxCryptoSignatureMode.sm2Sm3,
        };
        final encrypted = service.encryptBytes(
          plainBytes: message,
          algorithm: signingAlgorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
              ? ToolboxCryptoAlgorithm.sm4Gcm
              : ToolboxCryptoAlgorithm.aesGcm,
          strength: ToolboxCryptoStrength.standard,
          credential: createAutoDisposedNativeTestCredential(
            'envelope passphrase',
          ),
          signatureMode: signatureMode,
          signingPrivateKey: keyPair.key,
        );
        expect(
          String.fromCharCodes(encrypted.envelopeBytes.take(8)),
          'CVTENC01',
        );
        expect(
          () => service.decryptBytes(
            envelopeBytes: encrypted.envelopeBytes,
            credential: createAutoDisposedNativeTestCredential(
              'envelope passphrase',
            ),
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );

        final decrypted = service.decryptBytes(
          envelopeBytes: encrypted.envelopeBytes,
          credential: createAutoDisposedNativeTestCredential(
            'envelope passphrase',
          ),
          verificationPublicKeyText: keyPair.publicKeyText,
        );
        expect(decrypted.plainBytes, message);
        decrypted.plainBytes.fillRange(0, decrypted.plainBytes.length, 0);
        encrypted.envelopeBytes.fillRange(0, encrypted.envelopeBytes.length, 0);
        encrypted.cipherBytes.fillRange(0, encrypted.cipherBytes.length, 0);
      } finally {
        keyPair.dispose();
      }
    }, timeout: const Timeout(Duration(minutes: 2)));
  }
}
