// Exercises the native ABI with production costs, including in a debug runner.
import 'dart:typed_data';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';
import '../test/support/native_credential_test_support.dart';

void main() {
  test('production ABI rejects cost overrides and preserves raw Unicode', () {
    final raw = createAutoDisposedNativeTestCredential('Cafe\u0301 production');
    final normalized = createAutoDisposedNativeTestCredential(
      'Caf\u00e9 production',
    );
    CryptoNativeVeraCryptCreateResult create({int? iterations, int? memory}) =>
        CryptoNative.createVeraCryptSession(
          credential: raw,
          keyFilePool: null,
          pim: 0,
          kdfId: 0,
          cipherChainId: 0,
          hiddenVolumeSize: 0,
          volumeSize: 4096,
          encryptedAreaStart: 131072,
          encryptedAreaLength: 4096,
          sectorSize: 512,
          iterationOverride: iterations,
          argon2MemoryKibOverride: memory,
        );
    final invalid = throwsA(
      isA<CryptoNativeException>().having((e) => e.code, 'code', 4),
    );
    expect(() => create(iterations: 1), invalid);
    expect(() => create(memory: 32), invalid);
    final created = create();
    addTearDown(created.session.dispose);
    expect(created.metadata.iterations, 500000);
    CryptoNativeVeraCryptOpenResult open(
      CryptoNativeCredentialHandle credential, {
      int? iterations,
      int? memory,
    }) => CryptoNative.openVeraCryptSession(
      credential: credential,
      keyFilePool: null,
      header: created.primaryHeader,
      pim: 0,
      kdfMask: 1,
      cipherChainMask: 1,
      iterationOverride: iterations,
      argon2MemoryKibOverride: memory,
    );
    expect(() => open(raw, iterations: 1), invalid);
    // Even a memory override irrelevant to the selected PBKDF2 must be rejected.
    expect(() => open(raw, memory: 32), invalid);
    expect(
      () => open(normalized),
      throwsA(isA<CryptoNativeException>().having((e) => e.code, 'code', 7)),
    );
    final opened = open(raw);
    addTearDown(opened.session.dispose);
    final block = Uint8List.fromList(List.filled(512, 42));
    created.session.cryptInPlace(block, dataUnitStart: 256, encrypt: true);
    opened.session.cryptInPlace(block, dataUnitStart: 256, encrypt: false);
    expect(block, everyElement(42));
  });
}
