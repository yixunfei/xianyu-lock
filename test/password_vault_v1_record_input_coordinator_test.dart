import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_dialog_models.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_record_input_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_record_input_limits.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test(
    'materializes only replaced metadata and disposes owned handles',
    () async {
      final created = <String, _FakeCredentialHandle>{};
      final limits = <String, int>{};
      final session = _RecordingSession();
      final secret = _FakeCredentialHandle('secret');
      final coordinator =
          PasswordVaultV1RecordInputCoordinator.withDisplayCredentialFactory((
            value, {
            required maximumUtf8Bytes,
          }) {
            final handle = _FakeCredentialHandle(value);
            created[value] = handle;
            limits[value] = maximumUtf8Bytes;
            return handle;
          });

      final handles = await coordinator.collect(
        session: session,
        record: _record(),
        draft: _draft(),
        resolveSecret: () async => secret,
      );

      expect(created.keys, <String>['更新后的标题', 'Français 日本語 中文']);
      expect(limits, <String, int>{
        '更新后的标题': PasswordVaultV1RecordInputLimits.titleUtf8Bytes,
        'Français 日本語 中文': PasswordVaultV1RecordInputLimits.notesUtf8Bytes,
      });
      expect(session.revealedFields, <PasswordVaultV1RecordField>[
        PasswordVaultV1RecordField.username,
        PasswordVaultV1RecordField.hint,
      ]);
      expect(handles?.url, isNull);
      expect(handles?.title, same(created['更新后的标题']));
      expect(handles?.secret, same(secret));

      handles?.dispose();
      expect(created.values.every((handle) => handle.disposed), isTrue);
      expect(
        session.revealedHandles.every((handle) => handle.disposed),
        isTrue,
      );
      expect(secret.disposed, isTrue);
    },
  );

  test(
    'releases metadata handles when secret collection is cancelled',
    () async {
      final created = <_FakeCredentialHandle>[];
      final coordinator =
          PasswordVaultV1RecordInputCoordinator.withDisplayCredentialFactory((
            value, {
            required maximumUtf8Bytes,
          }) {
            final handle = _FakeCredentialHandle(value);
            created.add(handle);
            return handle;
          });

      final handles = await coordinator.collect(
        session: _RecordingSession(),
        record: null,
        draft: _newRecordDraft(),
        resolveSecret: () async => null,
      );

      expect(handles, isNull);
      expect(created, isNotEmpty);
      expect(created.every((handle) => handle.disposed), isTrue);
    },
  );
}

PasswordVaultV1RecordDraft _draft() => const PasswordVaultV1RecordDraft(
  title: PasswordVaultV1RecordFieldDraft(replace: true, value: '更新后的标题'),
  username: PasswordVaultV1RecordFieldDraft.unchanged(),
  url: PasswordVaultV1RecordFieldDraft(replace: true, value: ''),
  hint: PasswordVaultV1RecordFieldDraft.unchanged(),
  notes: PasswordVaultV1RecordFieldDraft(
    replace: true,
    value: 'Français 日本語 中文',
  ),
  replaceSecret: false,
  generateSecret: false,
  generatedSecretLength: 24,
);

PasswordVaultV1RecordDraft _newRecordDraft() =>
    const PasswordVaultV1RecordDraft(
      title: PasswordVaultV1RecordFieldDraft(replace: true, value: 'Title'),
      username: PasswordVaultV1RecordFieldDraft(replace: true, value: ''),
      url: PasswordVaultV1RecordFieldDraft(replace: true, value: ''),
      hint: PasswordVaultV1RecordFieldDraft(replace: true, value: ''),
      notes: PasswordVaultV1RecordFieldDraft(replace: true, value: ''),
      replaceSecret: true,
      generateSecret: false,
      generatedSecretLength: 24,
    );

PasswordVaultV1RecordMetadata _record() =>
    PasswordVaultV1RecordMetadata.fromNative(
      id: Uint8List.fromList(List<int>.generate(16, (index) => index + 1)),
      revision: 1,
      createdAt: DateTime.utc(2026, 7, 31),
      updatedAt: DateTime.utc(2026, 7, 31),
      title: 'Title',
      username: 'Username',
      url: 'https://example.test',
      hint: 'Hint',
      notes: 'Notes',
    );

final class _RecordingSession implements PasswordVaultV1Session {
  final List<PasswordVaultV1RecordField> revealedFields =
      <PasswordVaultV1RecordField>[];
  final List<_FakeCredentialHandle> revealedHandles = <_FakeCredentialHandle>[];

  @override
  CryptoNativeCredentialHandle revealField(
    Uint8List recordId,
    PasswordVaultV1RecordField field,
  ) {
    revealedFields.add(field);
    final handle = _FakeCredentialHandle(field.name);
    revealedHandles.add(handle);
    return handle;
  }

  @override
  dynamic noSuchMethod(Invocation invocation) => super.noSuchMethod(invocation);
}

final class _FakeCredentialHandle implements CryptoNativeCredentialHandle {
  _FakeCredentialHandle(this.value);

  final String value;
  bool disposed = false;

  @override
  int get handleForNativePlatformUse => value.hashCode;

  @override
  int get unicodeScalarLength => value.runes.length;

  @override
  int get utf16Length => value.length;

  @override
  int get utf8Length => value.codeUnits.length;

  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;

  @override
  CryptoNativeCredentialHandle duplicate() => _FakeCredentialHandle(value);

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);

  @override
  void dispose() => disposed = true;
}
