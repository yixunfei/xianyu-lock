import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageRecordEditor<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1EditRecord([
    PasswordVaultV1RecordMetadata? record,
  ]) async {
    final session = passwordVaultV1Session;
    if (session == null ||
        passwordVaultV1Busy ||
        (record != null && passwordVaultV1GuardRestrictedDuringDataEntry())) {
      return;
    }
    if (record == null &&
        passwordVaultV1Records.length >= PasswordVaultV1Limits.maximumRecords) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_record_capacity',
        kind: PasswordVaultV1StatusKind.failure,
      );
      return;
    }
    while (identical(passwordVaultV1Session, session)) {
      if (!mounted) {
        return;
      }
      final usingDataEntrySession =
          record == null && passwordVaultV1CanUseDataEntrySession(session);
      final plan = await showPasswordVaultV1RecordDialog(
        context,
        record: record,
        sessionActive: passwordVaultV1SessionActiveNotifier,
        allowSaveAndContinue: usingDataEntrySession,
        onActivity: passwordVaultV1RegisterVaultActivity,
        onSave: (draft) async {
          if (!await _authorizeRecordWrite(
            session: session,
            skipReauthentication: usingDataEntrySession,
          )) {
            return false;
          }
          return _commitRecordDraft(
            session: session,
            record: record,
            plan: draft,
          );
        },
      );
      if (plan == null || !identical(passwordVaultV1Session, session)) {
        return;
      }
      if (record != null ||
          passwordVaultV1Records.length >=
              PasswordVaultV1Limits.maximumRecords ||
          !plan.saveAndContinue ||
          !passwordVaultV1CanUseDataEntrySession(session)) {
        return;
      }
    }
  }

  Future<bool> _authorizeRecordWrite({
    required PasswordVaultV1Session session,
    required bool skipReauthentication,
  }) async {
    if (!await passwordVaultV1AuthorizeRollbackAction(write: true) ||
        !await passwordVaultV1EnsureCredentialProtection() ||
        (!skipReauthentication &&
            !await passwordVaultV1ReauthenticateActiveVault())) {
      return false;
    }
    return identical(passwordVaultV1Session, session) &&
        (!skipReauthentication ||
            passwordVaultV1CanUseDataEntrySession(session));
  }

  Future<bool> _commitRecordDraft({
    required PasswordVaultV1Session session,
    required PasswordVaultV1RecordMetadata? record,
    required PasswordVaultV1RecordDraft plan,
  }) async {
    PasswordVaultV1RecordHandles? handles;
    try {
      handles = await const PasswordVaultV1RecordInputCoordinator().collect(
        session: session,
        record: record,
        draft: plan,
        resolveSecret: () =>
            _resolveSecret(session: session, record: record, plan: plan),
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    }
    if (handles == null || !identical(passwordVaultV1Session, session)) {
      handles?.dispose();
      return false;
    }
    try {
      final result = await passwordVaultV1RunSerializedCommit(
        expectedSession: session,
        successKey: 'toolbox.crypto.password_vault.save_success',
        mutate: (lease) => lease.session.upsertRecord(
          recordId: record?.id,
          title: handles!.title,
          username: handles.username,
          url: handles.url,
          hint: handles.hint,
          notes: handles.notes,
          secret: handles.secret!,
        ),
      );
      return result.fileWasCommitted;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    } finally {
      handles.dispose();
    }
  }

  Future<CryptoNativeCredentialHandle?> _resolveSecret({
    required PasswordVaultV1Session session,
    required PasswordVaultV1RecordMetadata? record,
    required PasswordVaultV1RecordDraft plan,
  }) async {
    if (!plan.replaceSecret && record != null) {
      return session.revealField(record.id, PasswordVaultV1RecordField.secret);
    }
    if (plan.generateSecret) {
      return CryptoNative.generatePasswordCredential(
        length: plan.generatedSecretLength,
      );
    }
    return passwordVaultV1PromptCredential(
      titleKey: 'toolbox.crypto.password_vault.password_label',
      messageKey: 'toolbox.crypto.password_vault.v1_detail_security_note',
      confirmLabelKey: 'toolbox.crypto.password_vault.save',
    );
  }
}
