import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUp(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  _registerDisplayFieldRoundTripTest();
  _registerDisposedHandleTest();
}

void _registerDisplayFieldRoundTripTest() {
  test(
    'display fields round-trip while passwords remain protected handles',
    () {
      final master = createNativeTestCredential('vault-master');
      final title = createNativeTestCredential('title');
      final username = createNativeTestCredential('username');
      final url = createNativeTestCredential('https://example.test');
      final hint = createNativeTestCredential('hint');
      final notes = createNativeTestCredential('notes');
      final secret = createNativeTestCredential('record-secret');
      final opened = ToolboxPasswordVaultV1.create(primaryCredential: master);
      try {
        final id = opened.session.upsertRecord(
          title: title,
          username: username,
          url: url,
          hint: hint,
          notes: notes,
          secret: secret,
        );
        final metadata = opened.session.records().single;
        expect(metadata.id, id);
        expect(metadata.title, 'title');
        expect(metadata.username, 'username');
        expect(metadata.url, 'https://example.test');
        expect(metadata.hint, 'hint');
        expect(metadata.notes, 'notes');

        final expectedLengths = <PasswordVaultV1RecordField, int>{
          PasswordVaultV1RecordField.title: title.utf8Length,
          PasswordVaultV1RecordField.username: username.utf8Length,
          PasswordVaultV1RecordField.url: url.utf8Length,
          PasswordVaultV1RecordField.hint: hint.utf8Length,
          PasswordVaultV1RecordField.notes: notes.utf8Length,
          PasswordVaultV1RecordField.secret: secret.utf8Length,
        };
        for (final entry in expectedLengths.entries) {
          final revealed = opened.session.revealField(id, entry.key);
          expect(revealed.utf8Length, entry.value);
          revealed.dispose();
          expect(
            () => revealed.utf8Length,
            throwsStateError,
            reason: '${entry.key} handles must fail after disposal',
          );
        }

        final encrypted = opened.session.serializeEncryptedContainer();
        opened.session.dispose();
        final reopened = ToolboxPasswordVaultV1.unlock(
          encryptedContainer: encrypted,
          credential: master,
        );
        try {
          final reopenedTitle = reopened.session.revealField(
            id,
            PasswordVaultV1RecordField.title,
          );
          expect(reopenedTitle.utf8Length, title.utf8Length);
          reopenedTitle.dispose();
        } finally {
          reopened.session.dispose();
        }
      } finally {
        try {
          opened.session.dispose();
        } on StateError {
          // The round-trip branch already transferred lifecycle ownership.
        }
        secret.dispose();
        notes.dispose();
        hint.dispose();
        url.dispose();
        username.dispose();
        title.dispose();
        master.dispose();
      }
    },
  );
}

void _registerDisposedHandleTest() {
  test('disposed detail handles are rejected before lineage mutation', () {
    final master = createNativeTestCredential('vault-master');
    final title = createNativeTestCredential('title')..dispose();
    final secret = createNativeTestCredential('record-secret');
    final opened = ToolboxPasswordVaultV1.create(primaryCredential: master);
    try {
      final before = opened.session.lineage();
      expect(
        () => opened.session.upsertRecord(title: title, secret: secret),
        throwsStateError,
      );
      final after = opened.session.lineage();
      expect(after.generation, before.generation);
      expect(after.commitIdHex, before.commitIdHex);
      expect(opened.session.records(), isEmpty);
    } finally {
      opened.session.dispose();
      secret.dispose();
      master.dispose();
    }
  });
}
