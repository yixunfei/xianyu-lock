@Tags(<String>['slow'])
library;

import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_asymmetric_key_test_support.dart';

final crypto = ToolboxCryptoService();
final fileCrypto = ToolboxCryptoFileStreamService();
final plain = Uint8List.fromList(
  List<int>.generate(300000, (index) => (index * 31) & 0xff),
);

void main() {
  _registerFileCryptoRecipientRoundTripTests();
  _registerFileCryptoWrongRecipientTest();
  _registerObsoleteFileCryptoFormatTest();
}

void _registerFileCryptoRecipientRoundTripTests() {
  for (final algorithm in ToolboxCryptoAsymmetricAlgorithm.values.where(
    (a) => a.supportsRecipient,
  )) {
    test('${algorithm.id} recipient key protects a CVFILE01 stream', () async {
      final keyPair = NativeAsymmetricKeyTestFixture.generate(
        algorithm: algorithm,
      );
      try {
        final contentCipher = algorithm == ToolboxCryptoAsymmetricAlgorithm.sm2
            ? ToolboxCryptoAlgorithm.sm4Gcm
            : ToolboxCryptoAlgorithm.aesGcm;
        final envelope = await fileCrypto.encryptBytesForTesting(
          plainBytes: plain,
          algorithm: contentCipher,
          strength: ToolboxCryptoStrength.standard,
          credential: null,
          recipientPublicKeyText: keyPair.publicKeyText,
        );
        try {
          expect(ascii.decode(envelope.sublist(0, 8)), 'CVFILE01');
          expect(envelope[8], 1);
          final capsuleLength = ByteData.sublistView(
            envelope,
            10,
            14,
          ).getUint32(0, Endian.big);
          expect(capsuleLength, greaterThan(8));
          expect(ascii.decode(envelope.sublist(14, 22)), 'CVTRCP01');

          final restored = await fileCrypto.decryptBytesForTesting(
            envelopeBytes: envelope,
            credential: null,
            recipientPrivateKey: keyPair.key,
          );
          try {
            expect(restored, plain);
          } finally {
            restored.fillRange(0, restored.length, 0);
          }
        } finally {
          envelope.fillRange(0, envelope.length, 0);
        }
      } finally {
        keyPair.dispose();
      }
    }, timeout: const Timeout(Duration(minutes: 2)));
  }
}

void _registerFileCryptoWrongRecipientTest() {
  test(
    'CVFILE01 rejects a different recipient private key before output',
    () async {
      final intended = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      final wrong = NativeAsymmetricKeyTestFixture.generate(
        algorithm: ToolboxCryptoAsymmetricAlgorithm.ec,
      );
      final envelope = await fileCrypto.encryptBytesForTesting(
        plainBytes: Uint8List.fromList(<int>[1, 2, 3, 4]),
        algorithm: ToolboxCryptoAlgorithm.aesGcm,
        strength: ToolboxCryptoStrength.standard,
        credential: null,
        recipientPublicKeyText: intended.publicKeyText,
      );
      try {
        expect(
          () => fileCrypto.decryptBytesForTesting(
            envelopeBytes: envelope,
            credential: null,
            recipientPrivateKey: wrong.key,
          ),
          throwsA(isA<ToolboxCryptoException>()),
        );
      } finally {
        envelope.fillRange(0, envelope.length, 0);
        wrong.dispose();
        intended.dispose();
      }
    },
    timeout: const Timeout(Duration(minutes: 2)),
  );
}

void _registerObsoleteFileCryptoFormatTest() {
  test('CVFILE03 is rejected without compatibility fallback', () {
    final obsoletePrefix = Uint8List.fromList(<int>[
      ...ascii.encode('CVFILE03'),
      3,
      1,
    ]);
    expect(
      () => fileCrypto.inspectHeaderPrefix(obsoletePrefix),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}
