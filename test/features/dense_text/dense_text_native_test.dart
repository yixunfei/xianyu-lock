import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/dense_text/domain/dense_text_models.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/domain/dense_text_crypto_options.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/infrastructure/dense_text_codec.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/infrastructure/dense_text_envelope.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/infrastructure/native_dense_text_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

const service = NativeDenseTextService();
void main() {
  _registerWorkerRoundTrips();
  _registerAlgorithmInterop();
  _registerAuthenticationChecks();
  _registerResourceChecks();
}

void _registerWorkerRoundTrips() {
  test(
    'native round trip preserves every leading U+FEFF and byte count',
    () async {
      final credential = CryptoNative.createDisplayCredential('test-only');
      addTearDown(credential.dispose);
      for (final input in ['A', '\ufeffA', '\ufeff\ufeffA']) {
        final encoded = await service.transform(
          operation: DenseTextOperation.encryptAndHide,
          input: input,
          cover: 'cover',
          encoding: DenseTextEncoding.visible,
          credential: credential,
        );
        final decoded = await service.transform(
          operation: DenseTextOperation.extractAndDecrypt,
          input: encoded.text,
          cover: '',
          encoding: DenseTextEncoding.visible,
          credential: credential,
        );
        expect(decoded.text, input);
        expect(decoded.outputBytes, utf8.encode(decoded.text).length);
      }
    },
  );
  for (final encoding in DenseTextEncoding.values) {
    test(
      '${encoding.name}: native worker restores 1 MiB and shared cipher bytes',
      () async {
        final credential = CryptoNative.createDisplayCredential(
          'Dense text test passphrase 2026',
        );
        addTearDown(credential.dispose);
        final input = '${'中' * (DenseTextLimits.payloadBytes ~/ 3)}x';
        expect(utf8.encode(input).length, DenseTextLimits.payloadBytes);
        final encoded = await service.transform(
          operation: DenseTextOperation.encryptAndHide,
          input: input,
          cover: 'Today is a good day.',
          encoding: encoding,
          credential: credential,
        );
        expect(encoded.payloadBytes, DenseTextLimits.payloadBytes);
        expect(encoded.outputBytes, utf8.encode(encoded.text).length);
        final decoded = await service.transform(
          operation: DenseTextOperation.extractAndDecrypt,
          input: encoded.text,
          cover: '',
          encoding: DenseTextEncoding.visible,
          credential: credential,
        );
        expect(decoded.text, input);
        expect(decoded.encoding, encoding);
        final extracted = await service.transform(
          operation: DenseTextOperation.extractCiphertext,
          input: encoded.text,
          cover: '',
          encoding: encoding,
        );
        final envelope = base64Decode(extracted.text);
        expect(ascii.decode(envelope.sublist(0, 8)), 'CVTENC01');
        final general = ToolboxCryptoService().decryptBytes(
          envelopeBytes: envelope,
          credential: credential,
        );
        expect(utf8.decode(general.plainBytes), input);
        final hidden = await service.transform(
          operation: DenseTextOperation.hideCiphertext,
          input: extracted.text,
          cover: 'New cover',
          encoding: encoding,
        );
        expect(DenseTextCodec.decode(hidden.text).$1, envelope);
      },
      timeout: const Timeout(Duration(seconds: 60)),
    );
  }
}

void _registerAlgorithmInterop() {
  for (final algorithm in ToolboxCryptoAlgorithm.values) {
    test(
      'shared ${algorithm.name} encrypt/hide/extract/decrypt interoperability',
      () async {
        final credential = CryptoNative.createDisplayCredential(
          'Shared algorithm passphrase',
        );
        addTearDown(credential.dispose);
        const input = '共同加密测试 🧪';
        final options = DenseTextCryptoOptions(
          algorithm: algorithm,
          cascade: const [
            ToolboxCryptoCascadeCipher.sm4,
            ToolboxCryptoCascadeCipher.aes,
          ],
        );
        final encoded = await service.transform(
          operation: DenseTextOperation.encryptAndHide,
          input: input,
          cover: '',
          encoding: DenseTextEncoding.visible,
          credential: credential,
          options: options,
        );
        final envelope = DenseTextCodec.decode(encoded.text).$1;
        final general = ToolboxCryptoService().decryptBytes(
          envelopeBytes: envelope,
          credential: credential,
        );
        expect(general.algorithm, algorithm);
        expect(utf8.decode(general.plainBytes), input);
      },
      timeout: const Timeout(Duration(seconds: 30)),
    );
  }
  test('general strong-profile encryption can be hidden and automatically decrypted', () async {
    final credential = CryptoNative.createDisplayCredential(
      'Strong profile interop passphrase',
    );
    addTearDown(credential.dispose);
    final general = ToolboxCryptoService().encryptBytes(
      plainBytes: utf8.encode('Existing ciphertext'),
      algorithm: ToolboxCryptoAlgorithm.xchacha20Poly1305,
      strength: ToolboxCryptoStrength.strong,
      credential: credential,
      macAlgorithm: ToolboxCryptoMacAlgorithm.sm3,
    );
    final hidden = await service.transform(
      operation: DenseTextOperation.hideCiphertext,
      input: base64Encode(general.envelopeBytes),
      cover: 'Cover',
      encoding: DenseTextEncoding.invisible,
    );
    expect(DenseTextCodec.decode(hidden.text).$1, general.envelopeBytes);
    final decoded = await service.transform(
      operation: DenseTextOperation.extractAndDecrypt,
      input: hidden.text,
      cover: '',
      encoding: DenseTextEncoding.visible,
      credential: credential,
    );
    expect(decoded.text, 'Existing ciphertext');
  });
}

void _registerAuthenticationChecks() {
  test(
    'wrong passphrase and damaged ciphertext never release plaintext',
    () async {
      final credential = CryptoNative.createDisplayCredential(
        'Correct passphrase',
      );
      final wrong = CryptoNative.createDisplayCredential('Wrong passphrase');
      addTearDown(credential.dispose);
      addTearDown(wrong.dispose);
      final payload = Uint8List.fromList(utf8.encode('秘密\nUnicode 🧪'));
      final first = DenseTextEnvelope.seal(payload, credential);
      final second = DenseTextEnvelope.seal(payload, credential);
      expect(first, isNot(second));
      for (final data in [
        first,
        Uint8List.fromList(first)..[first.length - 1] ^= 1,
      ]) {
        final text = DenseTextCodec.encode(data, DenseTextEncoding.visible);
        await expectLater(
          service.transform(
            operation: DenseTextOperation.extractAndDecrypt,
            input: text,
            cover: '',
            encoding: DenseTextEncoding.visible,
            credential: identical(data, first) ? wrong : credential,
          ),
          throwsA(
            isA<DenseTextException>().having(
              (error) => error.failure,
              'failure',
              DenseTextFailure.authentication,
            ),
          ),
        );
      }
    },
  );
}

void _registerResourceChecks() {
  test('oversized payload rejected before a worker; raw text is not accepted as ciphertext', () async {
    final credential = CryptoNative.createDisplayCredential(
      'Limit test passphrase',
    );
    addTearDown(credential.dispose);
    await expectLater(
      service.transform(
        operation: DenseTextOperation.encryptAndHide,
        input: 'x' * (DenseTextLimits.payloadBytes + 1),
        cover: '',
        encoding: DenseTextEncoding.visible,
        credential: credential,
      ),
      throwsA(isA<DenseTextException>()),
    );
    for (final input in [
      'raw text',
      base64Encode(utf8.encode('not an envelope')),
    ]) {
      await expectLater(
        service.transform(
          operation: DenseTextOperation.hideCiphertext,
          input: input,
          cover: '',
          encoding: DenseTextEncoding.visible,
        ),
        throwsA(isA<DenseTextException>()),
      );
    }
  });
  test(
    'untrusted KDF costs and old private format are rejected before deriving',
    () {
      final credential = CryptoNative.createDisplayCredential(
        'Resource passphrase',
      );
      addTearDown(credential.dispose);
      final envelope = DenseTextEnvelope.seal(utf8.encode('test'), credential);
      ByteData.sublistView(envelope).setUint32(9, 512 * 1024);
      expect(
        () => DenseTextEnvelope.inspect(envelope),
        throwsA(isA<DenseTextException>()),
      );
      expect(
        () => DenseTextEnvelope.inspect(
          Uint8List.fromList([...ascii.encode('CVHD'), ...List.filled(66, 0)]),
        ),
        throwsA(isA<DenseTextException>()),
      );
    },
  );
}
