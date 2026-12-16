import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/password_vault_v1/password_vault_v1_models.dart';
import 'password_vault_v1_dialog_models.dart';
import 'password_vault_v1_record_input_limits.dart';

typedef PasswordVaultV1DisplayCredentialFactory =
    CryptoNativeCredentialHandle Function(
      String value, {
      required int maximumUtf8Bytes,
    });

typedef PasswordVaultV1SecretHandleResolver =
    Future<CryptoNativeCredentialHandle?> Function();

final class PasswordVaultV1RecordInputCoordinator {
  const PasswordVaultV1RecordInputCoordinator()
    : _createDisplayCredential = CryptoNative.createDisplayCredential;

  const PasswordVaultV1RecordInputCoordinator.withDisplayCredentialFactory(
    this._createDisplayCredential,
  );

  final PasswordVaultV1DisplayCredentialFactory _createDisplayCredential;

  Future<PasswordVaultV1RecordHandles?> collect({
    required PasswordVaultV1Session session,
    required PasswordVaultV1RecordMetadata? record,
    required PasswordVaultV1RecordDraft draft,
    required PasswordVaultV1SecretHandleResolver resolveSecret,
  }) async {
    final handles = PasswordVaultV1RecordHandles._();
    var completed = false;
    try {
      handles._title = _resolveField(
        session: session,
        record: record,
        field: PasswordVaultV1RecordField.title,
        draft: draft.title,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.titleUtf8Bytes,
      );
      if (handles.title == null) {
        return null;
      }
      handles._username = _resolveField(
        session: session,
        record: record,
        field: PasswordVaultV1RecordField.username,
        draft: draft.username,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.usernameUtf8Bytes,
      );
      handles._url = _resolveField(
        session: session,
        record: record,
        field: PasswordVaultV1RecordField.url,
        draft: draft.url,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.urlUtf8Bytes,
      );
      handles._hint = _resolveField(
        session: session,
        record: record,
        field: PasswordVaultV1RecordField.hint,
        draft: draft.hint,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.hintUtf8Bytes,
      );
      handles._notes = _resolveField(
        session: session,
        record: record,
        field: PasswordVaultV1RecordField.notes,
        draft: draft.notes,
        maximumUtf8Bytes: PasswordVaultV1RecordInputLimits.notesUtf8Bytes,
      );
      handles._secret = await resolveSecret();
      if (handles.secret == null) {
        return null;
      }
      completed = true;
      return handles;
    } finally {
      if (!completed) {
        handles.dispose();
      }
    }
  }

  CryptoNativeCredentialHandle? _resolveField({
    required PasswordVaultV1Session session,
    required PasswordVaultV1RecordMetadata? record,
    required PasswordVaultV1RecordField field,
    required PasswordVaultV1RecordFieldDraft draft,
    required int maximumUtf8Bytes,
  }) {
    if (draft.replace) {
      if (draft.value.isEmpty) {
        return null;
      }
      return _createDisplayCredential(
        draft.value,
        maximumUtf8Bytes: maximumUtf8Bytes,
      );
    }
    if (record == null || !_recordHasField(record, field)) {
      return null;
    }
    return session.revealField(record.id, field);
  }

  bool _recordHasField(
    PasswordVaultV1RecordMetadata record,
    PasswordVaultV1RecordField field,
  ) => switch (field) {
    PasswordVaultV1RecordField.title => record.hasTitle,
    PasswordVaultV1RecordField.username => record.hasUsername,
    PasswordVaultV1RecordField.url => record.hasUrl,
    PasswordVaultV1RecordField.hint => record.hasHint,
    PasswordVaultV1RecordField.notes => record.hasNotes,
    PasswordVaultV1RecordField.secret => true,
  };
}

final class PasswordVaultV1RecordHandles {
  PasswordVaultV1RecordHandles._();

  CryptoNativeCredentialHandle? _title;
  CryptoNativeCredentialHandle? _username;
  CryptoNativeCredentialHandle? _url;
  CryptoNativeCredentialHandle? _hint;
  CryptoNativeCredentialHandle? _notes;
  CryptoNativeCredentialHandle? _secret;

  CryptoNativeCredentialHandle? get title => _title;
  CryptoNativeCredentialHandle? get username => _username;
  CryptoNativeCredentialHandle? get url => _url;
  CryptoNativeCredentialHandle? get hint => _hint;
  CryptoNativeCredentialHandle? get notes => _notes;
  CryptoNativeCredentialHandle? get secret => _secret;

  void dispose() {
    _secret?.dispose();
    _notes?.dispose();
    _hint?.dispose();
    _url?.dispose();
    _username?.dispose();
    _title?.dispose();
    _secret = null;
    _notes = null;
    _hint = null;
    _url = null;
    _username = null;
    _title = null;
  }
}
