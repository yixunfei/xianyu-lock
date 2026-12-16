import 'dart:io';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUp(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  test(
    'native CSV import previews metadata and atomically imports secrets',
    () async {
      final directory = Directory.systemTemp.createTempSync('cvt-import-test-');
      final file = File('${directory.path}${Platform.pathSeparator}chrome.csv')
        ..writeAsStringSync(
          'name,url,username,password,note\n'
          'Example,https://example.test,alice,record-secret,hello\n',
          flush: true,
        );
      final master = createNativeTestCredential('vault-master');
      final opened = await ToolboxPasswordVaultV1.createAsync(
        primaryCredential: master,
      );
      final plan = await PasswordVaultV1ImportPlan.fromPathAsync(file.path);
      try {
        final preview = await plan.previewAsync();
        expect(preview.source, PasswordVaultV1ImportSource.chromium);
        expect(preview.mapping.passwordColumn, 3);
        expect(preview.usableRows, 1);
        expect(preview.rows.single.title, 'Example');
        expect(preview.rows.single.username, 'alice');
        expect(preview.rows.single.notes, 'hello');
        expect(preview.rows.toString(), isNot(contains('record-secret')));

        final result = await opened.session.applyImportPlanAsync(
          plan,
          preview.mapping,
        );
        expect(result.imported, 1);
        expect(result.duplicates, 0);
        expect(result.invalid, 0);
        final metadata = opened.session.records().single;
        expect(metadata.title, 'Example');
        expect(metadata.username, 'alice');

        final secret = opened.session.revealField(
          metadata.id,
          PasswordVaultV1RecordField.secret,
        );
        expect(secret.utf8Length, 'record-secret'.length);
        secret.dispose();

        final duplicatePlan = PasswordVaultV1ImportPlan.fromPath(file.path);
        try {
          final duplicate = opened.session.applyImportPlan(
            duplicatePlan,
            duplicatePlan.preview().mapping,
          );
          expect(duplicate.imported, 0);
          expect(duplicate.duplicates, 1);
          expect(opened.session.records(), hasLength(1));
        } finally {
          duplicatePlan.dispose();
        }
      } finally {
        plan.dispose();
        opened.session.dispose();
        master.dispose();
        directory.deleteSync(recursive: true);
      }
    },
  );

  test('disposed native import plans fail before session mutation', () {
    final directory = Directory.systemTemp.createTempSync('cvt-import-test-');
    final file = File('${directory.path}${Platform.pathSeparator}generic.csv')
      ..writeAsStringSync('user,password\nalice,pw\n', flush: true);
    final master = createNativeTestCredential('vault-master');
    final opened = ToolboxPasswordVaultV1.create(primaryCredential: master);
    final plan = PasswordVaultV1ImportPlan.fromPath(file.path)..dispose();
    try {
      expect(
        () => opened.session.applyImportPlan(
          plan,
          const PasswordVaultV1ImportMapping(
            usernameColumn: 0,
            passwordColumn: 1,
          ),
        ),
        throwsStateError,
      );
      expect(opened.session.records(), isEmpty);
    } finally {
      opened.session.dispose();
      master.dispose();
      directory.deleteSync(recursive: true);
    }
  });
}
