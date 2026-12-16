import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_recipient_transfer.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

const fixtureRoot = 'verification/post_quantum_probe/fixtures';
final fixturePlaintext = Uint8List.fromList(
  utf8.encode('CVT public migration fixture\n'),
);

// Public synthetic P-256 scalar 1 in a minimal RFC 5208 / SEC1 container.
CryptoNativeAsymmetricKey fixtureKey() {
  final der = Uint8List.fromList([
    0x30,
    0x41,
    2,
    1,
    0,
    0x30,
    0x13,
    6,
    7,
    0x2a,
    0x86,
    0x48,
    0xce,
    0x3d,
    2,
    1,
    6,
    8,
    0x2a,
    0x86,
    0x48,
    0xce,
    0x3d,
    3,
    1,
    7,
    4,
    0x27,
    0x30,
    0x25,
    2,
    1,
    1,
    4,
    32,
    ...List<int>.filled(31, 0),
    1,
  ]);
  final body = base64.encode(der);
  final pem =
      '-----BEGIN PRIVATE KEY-----\n${body.substring(0, 64)}\n${body.substring(64)}\n-----END PRIVATE KEY-----\n';
  return CryptoNative.parseAsymmetricKey(
    pem: Uint8List.fromList(ascii.encode(pem)),
  );
}

void main() {
  test(
    'pre-release recipient transfers cannot be opened as v1 vaults',
    () async {
      final key = fixtureKey();
      addTearDown(key.dispose);
      final transfer = await File('$fixtureRoot/legacy-vault.transfer')
          .readAsBytes();
      expect(
        () => PasswordVaultV1RecipientTransferCodec().unwrap(
          recipientEnvelope: transfer,
          recipientPrivateKey: key,
        ),
        throwsA(isA<ToolboxCryptoException>()),
      );
    },
  );

  test(
    'pre-release files, messages and signatures are rejected by v1',
    () async {
      final service = ToolboxCryptoService();
      final key = fixtureKey();
      addTearDown(key.dispose);
      final publicKey = ascii.decode(key.exportPublicKeyPem());
      final file = await File('$fixtureRoot/legacy.cvfile').readAsBytes();
      final text = await File('$fixtureRoot/legacy.cvtrcp').readAsBytes();
      final cipher = await File('$fixtureRoot/legacy-tool.json').readAsString();
      final signature = await File('$fixtureRoot/legacy-signature.json')
          .readAsString();
      final rejected = throwsA(isA<ToolboxCryptoException>());
      await expectLater(
        ToolboxCryptoFileStreamService().decryptBytesForTesting(
          envelopeBytes: file,
          credential: null,
          recipientPrivateKey: key,
        ),
        rejected,
      );
      expect(
        () => service.decryptBytes(
          envelopeBytes: text,
          credential: null,
          recipientPrivateKey: key,
        ),
        rejected,
      );
      expect(
        () => service.decryptBytesWithNativeKey(cipherText: cipher, key: key),
        rejected,
      );
      expect(
        () => service.verifyBytes(
          bytes: fixturePlaintext,
          publicKeyText: publicKey,
          signatureText: signature,
        ),
        rejected,
      );
    },
  );
}
