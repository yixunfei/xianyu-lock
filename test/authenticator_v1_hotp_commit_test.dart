import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_repository.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUp(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  test('HOTP handle is returned only after the increment is committed', () {
    final master = createNativeTestCredential('authenticator-master');
    final accountName = createNativeTestCredential('hardware token');
    final seed = createNativeTestCredential('JBSWY3DPEHPK3PXP');
    final opened = AuthenticatorV1Repository.create(credential: master);
    try {
      final createdAt = DateTime.utc(2026, 7, 31, 10);
      final account = opened.session.upsert(
        draft: AuthenticatorV1AccountDraft(
          type: AuthenticatorV1Type.hotp,
          accountName: accountName,
          algorithm: CryptoNativeHmacAlgorithm.sha256,
          digits: 8,
          counter: 7,
          base32Secret: seed,
        ),
        now: createdAt,
      );
      final before = opened.session.lineage();
      final code = opened.session.consumeHotp(
        account,
        now: createdAt.add(const Duration(minutes: 1)),
      );
      final expected = CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: CryptoNativeHmacAlgorithm.sha256,
        counter: 7,
        digits: 8,
      );
      try {
        expect(code.equals(expected), isTrue);
      } finally {
        expected.dispose();
        code.dispose();
      }

      final updated = opened.session.accounts().single;
      expect(updated.counter, 8);
      expect(updated.revision, account.revision + 1);
      final after = opened.session.lineage();
      expect(after.generation, greaterThan(before.generation));

      final encrypted = opened.session.serializeEncryptedContainer();
      opened.session.dispose();
      final reopened = AuthenticatorV1Repository.unlock(
        encryptedContainer: encrypted,
        credential: master,
      );
      try {
        expect(reopened.session.accounts().single.counter, 8);
      } finally {
        reopened.session.dispose();
      }
    } finally {
      opened.session.dispose();
      seed.dispose();
      accountName.dispose();
      master.dispose();
    }
  });
}
