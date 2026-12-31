@Tags(<String>['slow'])
library;

import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/authenticator/infrastructure/authenticator_v1_repository.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUp(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));
  _registerMainPart1();
  _registerMainPart2();
}

void _registerMainPart1() {
  test('native account codec persists scalars without Dart detail text', () {
    final master = createNativeTestCredential('authenticator-master');
    final issuer = createNativeTestCredential('Example');
    final accountName = createNativeTestCredential('alice@example.test');
    final seed = createNativeTestCredential('JBSWY3DPEHPK3PXP');
    final opened = AuthenticatorV1Repository.create(credential: master);
    Uint8List? encrypted;
    try {
      final timestamp = DateTime.utc(2026, 7, 31, 12);
      final account = opened.session.upsert(
        draft: AuthenticatorV1AccountDraft(
          type: AuthenticatorV1Type.totp,
          issuer: issuer,
          accountName: accountName,
          algorithm: CryptoNativeHmacAlgorithm.sha1,
          digits: 6,
          periodSeconds: 30,
          base32Secret: seed,
        ),
        now: timestamp,
      );
      expect(account.hasIssuer, isTrue);
      expect(account.hasAccountName, isTrue);
      expect(account.displayLabel, startsWith('Secure account '));
      expect(account.periodSeconds, 30);
      expect(account.createdAt, timestamp);

      final identity = opened.session.retainAccountNameForUpdate(account);
      try {
        expect(identity.equals(accountName), isTrue);
      } finally {
        identity.dispose();
      }

      for (final micros in [-1, -1000, -1000000]) {
        expect(
          () => opened.session.generateTotp(
            account,
            timestamp: DateTime.fromMicrosecondsSinceEpoch(micros),
          ),
          throwsArgumentError,
        );
      }
      final actual = opened.session.generateTotp(account, timestamp: timestamp);
      final expected = CryptoNative.hotpCredential(
        base32Secret: seed,
        algorithm: CryptoNativeHmacAlgorithm.sha1,
        counter: timestamp.millisecondsSinceEpoch ~/ 1000 ~/ 30,
        digits: 6,
      );
      try {
        expect(actual.equals(expected), isTrue);
      } finally {
        expected.dispose();
        actual.dispose();
      }

      encrypted = opened.session.serializeEncryptedContainer();
      opened.session.dispose();
      final reopened = AuthenticatorV1Repository.unlock(
        encryptedContainer: encrypted,
        credential: master,
      );
      try {
        final restored = reopened.session.accounts().single;
        expect(restored.displayLabel, account.displayLabel);
        expect(restored.algorithm, CryptoNativeHmacAlgorithm.sha1);
        expect(restored.periodSeconds, 30);
      } finally {
        reopened.session.dispose();
      }
    } finally {
      opened.session.dispose();
      encrypted?.fillRange(0, encrypted.length, 0);
      seed.dispose();
      accountName.dispose();
      issuer.dispose();
      master.dispose();
    }
  });
}

void _registerMainPart2() {
  test('unlock rejects non-authenticator records through native codec', () {
    final master = createNativeTestCredential('authenticator-master');
    final title = createNativeTestCredential('plain vault record');
    final secret = createNativeTestCredential('record-secret');
    Uint8List? encrypted;
    try {
      final vault = ToolboxPasswordVaultV1.create(primaryCredential: master);
      try {
        vault.session.upsertRecord(title: title, secret: secret);
        encrypted = vault.session.serializeEncryptedContainer();
      } finally {
        vault.session.dispose();
      }
      expect(
        () => AuthenticatorV1Repository.unlock(
          encryptedContainer: encrypted!,
          credential: master,
        ),
        throwsA(isA<CryptoNativeException>()),
      );
    } finally {
      encrypted?.fillRange(0, encrypted.length, 0);
      secret.dispose();
      title.dispose();
      master.dispose();
    }
  });

  test('credential rewrap invalidates the previous credential', () {
    final previous = createNativeTestCredential('authenticator-master');
    final replacement = createNativeTestCredential('replacement-master');
    final opened = AuthenticatorV1Repository.create(credential: previous);
    Uint8List? encrypted;
    try {
      opened.session.rewrapCredential(replacement);
      encrypted = opened.session.serializeEncryptedContainer();

      expect(
        () => AuthenticatorV1Repository.unlock(
          encryptedContainer: encrypted!,
          credential: previous,
        ),
        throwsA(
          isA<CryptoNativeException>().having(
            (error) => error.isAuthenticationFailure,
            'isAuthenticationFailure',
            isTrue,
          ),
        ),
      );

      final reopened = AuthenticatorV1Repository.unlock(
        encryptedContainer: encrypted,
        credential: replacement,
      );
      try {
        expect(reopened.session.accounts(), isEmpty);
      } finally {
        reopened.session.dispose();
      }
    } finally {
      opened.session.dispose();
      encrypted?.fillRange(0, encrypted.length, 0);
      replacement.dispose();
      previous.dispose();
    }
  });
}
