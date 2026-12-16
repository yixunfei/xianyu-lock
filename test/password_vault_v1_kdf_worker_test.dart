import 'dart:typed_data';
import 'dart:async';

import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_container_header.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  _registerKdfWorkerRoundTripTests();
  _registerKdfWorkerValidationTests();
}

void _registerKdfWorkerRoundTripTests() {
  test('create and unlock keep native handles on the caller isolate', () async {
    final credential = createAutoDisposedNativeTestCredential(
      'password-vault-v1-worker-test',
    );
    const testKdf = PasswordVaultV1KdfParameters(
      memoryKib: 19 * 1024,
      iterations: 2,
      parallelism: 1,
    );
    final testSuite = PasswordVaultV1CryptoSuite(
      const <CryptoNativeAeadAlgorithm>[
        CryptoNativeAeadAlgorithm.aes256Gcm,
        CryptoNativeAeadAlgorithm.sm4Gcm,
        CryptoNativeAeadAlgorithm.xchacha20Poly1305,
      ],
    );

    var ticks = 0;
    final timer = Timer.periodic(
      const Duration(milliseconds: 1),
      (_) => ticks++,
    );
    addTearDown(timer.cancel);
    final created = await ToolboxPasswordVaultV1.createAsync(
      primaryCredential: credential,
      kdf: testKdf,
      cryptoSuite: testSuite,
    );
    expect(ticks, greaterThan(0));
    timer.cancel();
    addTearDown(created.session.dispose);
    final container = created.session.serializeEncryptedContainer();
    final createdLineage = created.session.lineage();

    final unlocked = await ToolboxPasswordVaultV1.unlockAsync(
      encryptedContainer: container,
      credential: credential,
    );
    addTearDown(unlocked.session.dispose);

    expect(unlocked.view, PasswordVaultV1View.primary);
    expect(created.cryptoSuite, testSuite);
    expect(unlocked.cryptoSuite, testSuite);
    expect(ToolboxPasswordVaultV1.inspectCryptoSuite(container), testSuite);
    expect(unlocked.session.lineage().vaultId, createdLineage.vaultId);
    expect(unlocked.session.lineage().viewId, createdLineage.viewId);
    expect(credential.utf8Length, greaterThan(0));
  });

  test('executor preserves the native authentication failure code', () async {
    final credential = createAutoDisposedNativeTestCredential('correct');
    final wrong = createAutoDisposedNativeTestCredential('wrong');
    const testKdf = PasswordVaultV1KdfParameters(
      memoryKib: 19 * 1024,
      iterations: 2,
      parallelism: 1,
    );
    final created = await ToolboxPasswordVaultV1.createAsync(
      primaryCredential: credential,
      kdf: testKdf,
    );
    addTearDown(created.session.dispose);
    final container = created.session.serializeEncryptedContainer();

    await expectLater(
      ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: container,
        credential: wrong,
      ),
      throwsA(
        isA<CryptoNativeException>().having(
          (error) => error.isAuthenticationFailure,
          'isAuthenticationFailure',
          isTrue,
        ),
      ),
    );
  });
}

void _registerKdfWorkerValidationTests() {
  test('current header persists suite order and rejects old shapes', () {
    final credential = createAutoDisposedNativeTestCredential(
      'revisioned-header-test',
    );
    const testKdf = PasswordVaultV1KdfParameters(
      memoryKib: 19 * 1024,
      iterations: 2,
      parallelism: 1,
    );
    final testSuite = PasswordVaultV1CryptoSuite(
      const <CryptoNativeAeadAlgorithm>[
        CryptoNativeAeadAlgorithm.aes256Gcm,
        CryptoNativeAeadAlgorithm.twofish256Gcm,
        CryptoNativeAeadAlgorithm.xchacha20Poly1305,
      ],
    );
    final created = ToolboxPasswordVaultV1.create(
      primaryCredential: credential,
      kdf: testKdf,
      cryptoSuite: testSuite,
    );
    addTearDown(created.session.dispose);
    final container = created.session.serializeEncryptedContainer();

    expect(
      container[ToolboxPasswordVaultV1.formatRevisionOffset],
      ToolboxPasswordVaultV1.currentFormatRevision,
    );
    expect(container[ToolboxPasswordVaultV1.normalizationOffset], 1);
    expect(
      PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(container),
      created.session.lineage().vaultId,
    );
    expect(ToolboxPasswordVaultV1.inspectCryptoSuite(container), testSuite);

    final oldRevision = Uint8List.fromList(container);
    oldRevision[ToolboxPasswordVaultV1.formatRevisionOffset] = 0;
    expect(
      () => ToolboxPasswordVaultV1.inspectCryptoSuite(oldRevision),
      throwsFormatException,
    );

    final nonCanonicalSuite = Uint8List.fromList(container);
    nonCanonicalSuite[ToolboxPasswordVaultV1.stageIdsOffset +
            testSuite.stages.length] =
        CryptoNativeAeadAlgorithm.sm4Gcm.id;
    expect(
      () => ToolboxPasswordVaultV1.inspectCryptoSuite(nonCanonicalSuite),
      throwsFormatException,
    );

    final unknownFlags = Uint8List.fromList(container);
    unknownFlags[ToolboxPasswordVaultV1.flagsOffset] |= 0x80;
    expect(
      () => PasswordVaultV1ContainerHeader.inspectUnauthenticatedVaultId(
        unknownFlags,
      ),
      throwsFormatException,
    );
  });
}
