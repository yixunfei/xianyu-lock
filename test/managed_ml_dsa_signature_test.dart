import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/asymmetric_crypto_engine.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_asymmetric_key_test_support.dart';

const fixtures = 'verification/post_quantum_probe/fixtures';

Future<String> _publicPem(String fixture) async {
  final der = await File('$fixtures/$fixture').readAsBytes();
  final encoded = base64Encode(der);
  final lines = RegExp('.{1,64}').allMatches(encoded).map((m) => m[0]!);
  return '-----BEGIN PUBLIC KEY-----\n${lines.join('\n')}\n-----END PUBLIC KEY-----\n';
}

void main() {
  test('a standard retired RSA public key cannot be imported or used for recipients', () async {
    final key = await _publicPem('retired-rsa-public.der');
    final engine = AsymmetricCryptoEngine();
    expect(
      () => engine.inspectAsymmetricKey(key),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => engine.encryptBytesWithPublicKey(
        plainBytes: Uint8List.fromList([1]),
        publicKeyText: key,
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });

  test(
    'Go and the managed signer agree on key identity and message purpose',
    () async {
      final exchange = Platform.environment['CVT_PQ_MANAGED_APP'];
      final message = await File('$fixtures/message.txt').readAsBytes();
      final publicPem = await _publicPem('signer.der');
      final signature = await File(
        exchange == null
            ? '$fixtures/go-managed-signature.json'
            : '$exchange/go.json',
      ).readAsString();
      final engine = AsymmetricCryptoEngine();
      expect(
        engine
            .verifyBytes(
              bytes: message,
              publicKeyText: publicPem,
              signatureText: signature,
            )
            .isValid,
        isTrue,
      );
      final altered = Uint8List.fromList(message)..[0] ^= 1;
      expect(
        engine
            .verifyBytes(
              bytes: altered,
              publicKeyText: publicPem,
              signatureText: signature,
            )
            .isValid,
        isFalse,
      );
      final relabeled = jsonDecode(signature) as Map<String, dynamic>;
      final duplicate = signature.replaceFirst('{', '{"purpose":"envelope",');
      expect(
        () => engine.verifyBytes(
          bytes: message,
          publicKeyText: publicPem,
          signatureText: duplicate,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
      relabeled['purpose'] = 'envelope';
      expect(
        engine
            .verifyBytes(
              bytes: message,
              publicKeyText: publicPem,
              signatureText: jsonEncode(relabeled),
              purpose: ManagedSignaturePurpose.envelope,
            )
            .isValid,
        isFalse,
      );
      final local = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      );
      addTearDown(local.dispose);
      final signed = engine.signBytesWithNativeKey(
        bytes: message,
        key: local.key,
      );
      expect(
        engine
            .verifyBytes(
              bytes: message,
              publicKeyText: publicPem,
              signatureText: signed.signatureText,
            )
            .isValid,
        isFalse,
      );
      expect(
        engine
            .verifyBytes(
              bytes: message,
              publicKeyText: local.publicKeyText,
              signatureText: signed.signatureText,
            )
            .isValid,
        isTrue,
      );
      if (exchange != null) {
        await File('$exchange/app.json').writeAsString(signed.signatureText);
        await File('$exchange/app.pem').writeAsString(local.publicKeyText);
      }
    },
  );
}
