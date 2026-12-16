import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_crypto_engine.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_asymmetric_key_test_support.dart';

class _KeyPairResultSubclass extends ToolboxCryptoAsymmetricKeyPairResult {
  const _KeyPairResultSubclass()
    : super(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        publicKeyText: 'public',
        publicKeyFingerprint: 'fingerprint',
      );
}

class _SignatureResultSubclass extends ToolboxCryptoAsymmetricSignatureResult {
  const _SignatureResultSubclass()
    : super(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ecP256,
        signatureText: 'signature',
        publicKeyFingerprint: 'fingerprint',
      );
}

class _VerifyResultSubclass extends ToolboxCryptoAsymmetricVerifyResult {
  const _VerifyResultSubclass()
    : super(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.sm2P256v1,
        isValid: true,
        publicKeyFingerprint: 'fingerprint',
      );
}

class _CipherResultSubclass extends ToolboxCryptoAsymmetricCipherResult {
  const _CipherResultSubclass()
    : super(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
        cipherText: 'cipher',
        publicKeyFingerprint: 'fingerprint',
        cipherBytes: 6,
      );
}

void main() {
  _registerTests();
}

void _registerTests() {
  _registerTestsPart1();
  _registerTestsPart2();
}

void _registerTestsPart1() {
  test('migrated public result models remain subclass-compatible', () {
    expect(
      const _KeyPairResultSubclass().algorithm,
      ToolboxCryptoAsymmetricAlgorithm.ec,
    );
    expect(
      const _SignatureResultSubclass().algorithm,
      ToolboxCryptoAsymmetricAlgorithm.ecP256,
    );
    expect(const _VerifyResultSubclass().isValid, isTrue);
    expect(const _CipherResultSubclass().cipherBytes, 6);
  });

  test('non-none envelope signatures require a borrowed key seed', () {
    final engine = AsymmetricCryptoEngine();
    final data = Uint8List.fromList(<int>[1, 2, 3]);

    expect(
      engine.signEnvelope(
        mode: ToolboxCryptoSignatureMode.none,
        keySeed: null,
        data: data,
      ),
      isNull,
    );
    for (final mode in <ToolboxCryptoSignatureMode>[
      ToolboxCryptoSignatureMode.mlDsa65,
      ToolboxCryptoSignatureMode.ecdsaSha256,
    ]) {
      expect(
        () => engine.signEnvelope(mode: mode, keySeed: null, data: data),
        throwsA(isA<ToolboxCryptoException>()),
      );
      expect(
        () => engine.signaturePublicKey(mode: mode, keySeed: Uint8List(0)),
        throwsA(isA<ToolboxCryptoException>()),
      );
    }
  });
}

void _registerTestsPart2() {
  test('engine uses standard PEM and wipes decoded signature bytes', () {
    final wipes = <({String label, bool zeroed})>[];
    final engine = AsymmetricCryptoEngine(
      onSensitiveBytesWiped: (label, bytes) {
        wipes.add((label: label, zeroed: bytes.every((byte) => byte == 0)));
      },
    );

    final generated = NativeAsymmetricKeyTestFixture.generate(
      algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      curve: ToolboxCryptoEcCurve.p256,
    );
    final message = Uint8List.fromList(<int>[1, 2, 3, 4]);
    try {
      final signature = engine.signBytesWithNativeKey(
        bytes: message,
        key: generated.key,
      );
      final verified = engine.verifyBytes(
        bytes: message,
        publicKeyText: generated.publicKeyText,
        signatureText: signature.signatureText,
      );

      expect(generated.publicKeyText, startsWith('-----BEGIN PUBLIC KEY-----'));
      expect(verified.isValid, isTrue);
      expect(wipes.every((event) => event.zeroed), isTrue);
      expect(wipes.map((event) => event.label), contains('signature.input'));
    } finally {
      message.fillRange(0, message.length, 0);
      generated.dispose();
    }
  });

  test(
    'native private-key handle signs and decrypts without private PEM text',
    () {
      final engine = AsymmetricCryptoEngine();
      final key = CryptoNative.generateAsymmetricKey(
        algorithm: CryptoNativeAsymmetricAlgorithm.p256,
      );
      final publicBytes = key.exportPublicKeyPem();
      final message = Uint8List.fromList(utf8.encode('native handle payload'));
      Uint8List? decrypted;
      try {
        final publicKeyText = utf8.decode(publicBytes, allowMalformed: false);
        final signature = engine.signBytesWithNativeKey(
          bytes: message,
          key: key,
        );
        expect(
          engine
              .verifyBytes(
                bytes: message,
                publicKeyText: publicKeyText,
                signatureText: signature.signatureText,
              )
              .isValid,
          isTrue,
        );

        final cipher = engine.encryptBytesWithPublicKey(
          plainBytes: message,
          publicKeyText: publicKeyText,
        );
        decrypted = engine.decryptBytesWithNativeKey(
          cipherText: cipher.cipherText,
          key: key,
        );
        expect(decrypted, message);
      } finally {
        decrypted?.fillRange(0, decrypted.length, 0);
        message.fillRange(0, message.length, 0);
        publicBytes.fillRange(0, publicBytes.length, 0);
        key.dispose();
      }
    },
  );
}
