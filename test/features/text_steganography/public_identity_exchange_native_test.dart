import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/secure_communication/communication_artifacts.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_native_payload.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

final identity = SecureCommunicationPublicIdentity(
  rootPublicKey: Uint8List.fromList(List.generate(32, (i) => i + 1)),
  mlsLeafSignaturePublicKey: Uint8List.fromList(
    List.generate(32, (i) => i + 33),
  ),
);
final token = SecureCommunicationExchangeCodec.encodePublicIdentityToken(
  identity,
);
final keys = [...identity.rootPublicKey, ...identity.mlsLeafSignaturePublicKey];

void main() {
  test('native public schema releases only exact public keys', () {
    for (final text in [
      token,
      'ordinary private payload',
      '$token=',
      '$token\n',
      'CVK2.${token.substring(5)}',
      '${token.substring(0, 90)}B',
      'CVK1.${'A' * 86}',
    ]) {
      final payload = NativeTextSteganographyPayloadHandle.adopt(
        CryptoNative.createDisplayCredential(text),
      );
      try {
        expect(
          CryptoNativeTextSteganography.readPublicIdentityKeys(payload),
          text == token ? orderedEquals(keys) : isNull,
        );
      } finally {
        payload.dispose();
      }
    }
  }, timeout: const Timeout(Duration(seconds: 15)));

  test('public identity survives real large-bucket text steganography', () {
    final passphrase = CryptoNative.createDisplayCredential(
      'exchange roundtrip',
    );
    final payload = NativeTextSteganographyPayloadHandle.adopt(
      CryptoNative.createDisplayCredential(token),
    );
    CryptoNativeKeyHandle? key;
    TextSteganographySession? encoder;
    TextSteganographySession? decoder;
    TextSteganographyPayloadHandle? restored;
    try {
      key = CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: passphrase,
        keyFileBytes: null,
        salt: Uint8List.fromList('text-stego-salt!'.codeUnits),
        context: Uint8List.fromList('public-exchange-v1'.codeUnits),
        memoryKib: 32,
        iterations: 1,
        parallelism: 1,
        outputLength: 32,
      ).key;
      encoder = CryptoNativeTextSteganography.createSession(key);
      decoder = CryptoNativeTextSteganography.createSession(key);
      final carriers = List.generate(
        TextSteganographyBucket.large.requiredCarriers,
        (index) => 'API、SDK：第$index批接口已经完成验证',
        growable: false,
      );
      final encoded = encoder.encode(
        carriers: carriers,
        payload: payload,
        bucket: TextSteganographyBucket.large,
      );
      expect(encoded.bucket, TextSteganographyBucket.large);
      restored = decoder.decode(encoded.carriers).payload;
      expect(
        CryptoNativeTextSteganography.readPublicIdentityKeys(restored),
        orderedEquals(keys),
      );
      expect(
        requireNativeTextSteganographyPayload(restored)
            .equals(requireNativeTextSteganographyPayload(payload)),
        isTrue,
      );
    } finally {
      restored?.dispose();
      decoder?.dispose();
      encoder?.dispose();
      key?.dispose();
      payload.dispose();
      passphrase.dispose();
    }
  }, timeout: const Timeout(Duration(seconds: 45)));
}
