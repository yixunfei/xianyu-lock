import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/crypto_tools/infrastructure/symmetric_crypto_stage_engine.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerFixedProfileTest();
  _registerCustomCascadeTest();
  _registerStageTransformTest();
  _registerStageLookupTest();
}

void _registerFixedProfileTest() {
  test('fixed algorithms retain their exact ordered stage profiles', () {
    const expected =
        <ToolboxCryptoAlgorithm, List<({String id, int keyBytes})>>{
          ToolboxCryptoAlgorithm.aesGcm: [(id: 'aes_gcm', keyBytes: 32)],
          ToolboxCryptoAlgorithm.xchacha20Poly1305: [
            (id: 'xchacha20_poly1305', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.camelliaGcm: [
            (id: 'camellia_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.twofishGcm: [
            (id: 'twofish_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.serpentGcm: [
            (id: 'serpent_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.kuznyechikGcm: [
            (id: 'kuznyechik_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesXchacha20Poly1305: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'xchacha20_poly1305', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesTwofishGcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'twofish_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesCamelliaGcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'camellia_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'twofish_gcm', keyBytes: 32),
            (id: 'camellia_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'serpent_gcm', keyBytes: 32),
            (id: 'kuznyechik_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'twofish_gcm', keyBytes: 32),
            (id: 'camellia_gcm', keyBytes: 32),
            (id: 'serpent_gcm', keyBytes: 32),
            (id: 'kuznyechik_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.sm4Gcm: [(id: 'sm4_gcm', keyBytes: 16)],
          ToolboxCryptoAlgorithm.aesSm4Gcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'sm4_gcm', keyBytes: 16),
          ],
          ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm: [
            (id: 'sm4_gcm', keyBytes: 16),
            (id: 'serpent_gcm', keyBytes: 32),
            (id: 'kuznyechik_gcm', keyBytes: 32),
          ],
          ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'twofish_gcm', keyBytes: 32),
            (id: 'camellia_gcm', keyBytes: 32),
            (id: 'serpent_gcm', keyBytes: 32),
            (id: 'kuznyechik_gcm', keyBytes: 32),
            (id: 'sm4_gcm', keyBytes: 16),
          ],
          ToolboxCryptoAlgorithm
              .aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm: [
            (id: 'aes_gcm', keyBytes: 32),
            (id: 'xchacha20_poly1305', keyBytes: 32),
            (id: 'twofish_gcm', keyBytes: 32),
            (id: 'camellia_gcm', keyBytes: 32),
            (id: 'serpent_gcm', keyBytes: 32),
            (id: 'kuznyechik_gcm', keyBytes: 32),
            (id: 'sm4_gcm', keyBytes: 16),
          ],
        };

    expect(
      expected.keys,
      containsAll(
        ToolboxCryptoAlgorithm.values.where(
          (algorithm) => algorithm != ToolboxCryptoAlgorithm.customCascade,
        ),
      ),
    );

    for (final entry in expected.entries) {
      expect(
        stagesFor(entry.key)
            .map((stage) => (id: stage.id, keyBytes: stage.keyBytes)),
        entry.value,
        reason: entry.key.id,
      );
    }
  });
}

void _registerCustomCascadeTest() {
  test('custom cascades retain default, uniqueness, and key-bit bounds', () {
    expect(
      stagesFor(ToolboxCryptoAlgorithm.customCascade).map((stage) => stage.id),
      const <String>['aes_gcm'],
    );
    expect(
      stagesFor(
        ToolboxCryptoAlgorithm.customCascade,
        cascade: ToolboxCryptoCascadeCipher.values,
      ),
      hasLength(ToolboxCryptoCascadeCipher.values.length),
    );
    expect(
      () => stagesFor(
        ToolboxCryptoAlgorithm.customCascade,
        cascade: const <ToolboxCryptoCascadeCipher>[
          ToolboxCryptoCascadeCipher.aes,
          ToolboxCryptoCascadeCipher.aes,
        ],
      ),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => validateSymmetricKeyBits(ToolboxCryptoKeyBits.bits512),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}

void _registerStageTransformTest() {
  test('stage transforms bind AAD and map tag failure to authentication', () {
    final stage = stagesFor(ToolboxCryptoAlgorithm.aesGcm).single;
    final credential = createAutoDisposedNativeTestCredential(
      'stage-transform-test-credential',
    );
    final derived = CryptoNativeProtectedKey.deriveCryptoRootKey(
      credential: credential,
      keyFileBytes: null,
      salt: Uint8List.fromList('stage-test-salt'.codeUnits),
      context: Uint8List.fromList('stage-test-context'.codeUnits),
      memoryKib: 32,
      iterations: 1,
      parallelism: 1,
      outputLength: 32,
    );
    final key = derived.key;
    final nonce = Uint8List.fromList(
      List<int>.generate(12, (index) => index + 32),
    );
    final plain = Uint8List.fromList(<int>[1, 3, 5, 7, 9]);
    final aad = Uint8List.fromList(<int>[2, 4, 6, 8]);
    final cipher = stage.transform(
      encrypt: true,
      input: plain,
      key: key,
      keyOffset: 0,
      nonce: nonce,
      strength: ToolboxCryptoStrength.standard,
      associatedData: aad,
    );
    try {
      expect(
        stage.transform(
          encrypt: false,
          input: cipher,
          key: key,
          keyOffset: 0,
          nonce: nonce,
          strength: ToolboxCryptoStrength.standard,
          associatedData: aad,
        ),
        plain,
      );
      final changedAad = Uint8List.fromList(aad)..[0] ^= 1;
      expect(
        () => stage.transform(
          encrypt: false,
          input: cipher,
          key: key,
          keyOffset: 0,
          nonce: nonce,
          strength: ToolboxCryptoStrength.standard,
          associatedData: changedAad,
        ),
        throwsA(isA<ToolboxCryptoAuthenticationException>()),
      );
    } finally {
      key.dispose();
      nonce.fillRange(0, nonce.length, 0);
      plain.fillRange(0, plain.length, 0);
      aad.fillRange(0, aad.length, 0);
      cipher.fillRange(0, cipher.length, 0);
    }
  });
}

void _registerStageLookupTest() {
  test('stage lookup rejects retired or invalid profiles', () {
    expect(
      () => stageFromId('none', keyBytes: 32),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => stageFromId('sha256_stream', keyBytes: 32),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => stageFromId('rc4_legacy', keyBytes: 32),
      throwsA(isA<ToolboxCryptoException>()),
    );
    expect(
      () => stageFromId('sm4_gcm', keyBytes: 32),
      throwsA(isA<ToolboxCryptoException>()),
    );
  });
}
