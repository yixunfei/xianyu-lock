import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageRecords<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1OpenRecordDetails(
    PasswordVaultV1RecordMetadata record,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry() ||
        passwordVaultV1Busy ||
        passwordVaultV1Session == null ||
        !passwordVaultV1SessionActiveNotifier.value) {
      return;
    }
    final originalSession = passwordVaultV1Session;
    final action = await Navigator.of(context)
        .push<PasswordVaultV1RecordDetailAction>(
          MaterialPageRoute<PasswordVaultV1RecordDetailAction>(
            builder: (_) => PasswordVaultV1RecordDetailPage(
              record: record,
              viewLabel: passwordVaultV1ViewLabel(context),
              sessionActive: passwordVaultV1SessionActiveNotifier,
              onReveal: () => passwordVaultV1RevealRecord(record),
              onCopy: () => passwordVaultV1CopyRecord(record),
              // Edit via the route result so the old revision cannot be reused.
              onDelete: () => passwordVaultV1DeleteRecord(record),
              onActivity: passwordVaultV1RegisterVaultActivity,
            ),
          ),
        );
    if (!mounted ||
        !identical(originalSession, passwordVaultV1Session) ||
        !passwordVaultV1SessionActiveNotifier.value ||
        !_hasCurrentRevision(record)) {
      return;
    }
    switch (action) {
      case PasswordVaultV1RecordDetailAction.edit:
        await passwordVaultV1EditRecord(record);
      case PasswordVaultV1RecordDetailAction.delete:
        await passwordVaultV1DeleteRecord(record);
      case null:
        return;
    }
  }

  @override
  Future<bool> passwordVaultV1DeleteRecord(
    PasswordVaultV1RecordMetadata record,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return false;
    }
    final session = passwordVaultV1Session;
    if (session == null) {
      return false;
    }
    final navigator = Navigator.of(context, rootNavigator: true);
    final dialog = DialogRoute<bool>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(context, 'toolbox.crypto.password_vault.delete_title'),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.delete_message',
            params: <String, Object?>{'name': record.displayLabel},
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
          FilledButton(
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.delete_confirm',
              ),
            ),
          ),
        ],
      ),
    );
    void dismissOnLock() {
      if (passwordVaultV1SessionActiveNotifier.value) return;
      WidgetsBinding.instance.addPostFrameCallback((_) {
        if (dialog.isActive) dialog.navigator?.removeRoute(dialog);
      });
      WidgetsBinding.instance.scheduleFrame();
    }

    passwordVaultV1SessionActiveNotifier.addListener(dismissOnLock);
    final bool? confirmed;
    try {
      confirmed = await navigator.push(dialog);
    } finally {
      passwordVaultV1SessionActiveNotifier.removeListener(dismissOnLock);
    }
    if (!mounted ||
        confirmed != true ||
        !passwordVaultV1SessionActiveNotifier.value ||
        !identical(passwordVaultV1Session, session)) {
      return false;
    }
    if (!await passwordVaultV1AuthorizeRollbackAction(write: true)) {
      return false;
    }
    if (!await passwordVaultV1ReauthenticateActiveVault()) {
      return false;
    }
    try {
      final result = await passwordVaultV1RunSerializedCommit(
        expectedSession: session,
        successKey: 'toolbox.crypto.password_vault.deleted',
        mutate: (lease) => lease.session.removeRecord(record.id),
      );
      return result.fileWasCommitted;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    }
  }

  bool _hasCurrentRevision(PasswordVaultV1RecordMetadata record) {
    // Metadata returns a defensive copy of the 16-byte identifier.
    final id = record.id;
    return passwordVaultV1Records.any(
      (item) => item.revision == record.revision && listEquals(item.id, id),
    );
  }

  bool Function() _recordGuard(PasswordVaultV1RecordMetadata record) {
    final session = passwordVaultV1Session;
    final lineage = session?.lineage();
    final settings = passwordVaultV1SecuritySettings;
    return () =>
        mounted &&
        session != null &&
        lineage != null &&
        identical(passwordVaultV1Session, session) &&
        passwordVaultV1OperationEpoch.isActive &&
        passwordVaultV1SecuritySettings == settings &&
        passwordVaultV1SessionActiveNotifier.value &&
        !passwordVaultV1DataEntrySessionActive &&
        _hasCurrentRevision(record) &&
        passwordVaultV1BiometricIdentityPolicy.isSameAuthenticatedSnapshot(
          expected: lineage,
          actual: session.lineage(),
        );
  }

  @override
  Future<void> passwordVaultV1RevealRecord(
    PasswordVaultV1RecordMetadata record,
  ) => passwordVaultV1RevealRecordField(
    record,
    PasswordVaultV1RecordField.secret,
  );

  @override
  Future<void> passwordVaultV1RevealRecordField(
    PasswordVaultV1RecordMetadata record,
    PasswordVaultV1RecordField field,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final current = _recordGuard(record);
    if (!current() ||
        !await passwordVaultV1EnsureCredentialProtection() ||
        !current()) {
      return;
    }
    if (field == PasswordVaultV1RecordField.secret &&
        !await passwordVaultV1AuthorizeSecretAccess()) {
      return;
    }
    final epoch = passwordVaultV1OperationEpoch.capture();
    bool authorized() =>
        current() && passwordVaultV1OperationEpoch.accepts(epoch);
    if (!authorized() ||
        !await passwordVaultV1AuthorizeRollbackAction(write: false)) {
      return;
    }
    if (!mounted || !authorized()) {
      return;
    }
    CryptoNativeCredentialHandle? secret;
    try {
      secret = passwordVaultV1Session?.revealField(record.id, field);
      if (secret == null) {
        return;
      }
      final result = await passwordVaultV1SecureSecret.revealCredential(
        secret,
        ToolboxSecureSecretReveal(
          title: record.displayLabel,
          dismissLabel: cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_dismiss',
          ),
          maximumDuration: passwordVaultV1RevealTtl,
        ),
      );
      passwordVaultV1ReportActionResult(result);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      secret?.dispose();
    }
  }

  @override
  Future<void> passwordVaultV1CopyRecord(
    PasswordVaultV1RecordMetadata record,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final current = _recordGuard(record);
    if (!current() ||
        !await passwordVaultV1EnsureCredentialProtection() ||
        !current()) {
      return;
    }
    if (!await passwordVaultV1AuthorizeSecretAccess()) {
      return;
    }
    final epoch = passwordVaultV1OperationEpoch.capture();
    bool authorized() =>
        current() && passwordVaultV1OperationEpoch.accepts(epoch);
    if (!authorized() ||
        !await passwordVaultV1AuthorizeRollbackAction(write: false)) {
      return;
    }
    if (!mounted || !authorized()) {
      return;
    }
    final authorization = await passwordVaultV1Clipboard
        .authorizeHandleOnlyCopy(
          context: context,
          contentClass: ToolboxClipboardContentClass.credential,
          ttl: Duration(
            seconds: passwordVaultV1SecuritySettings.clipboardTtlSeconds,
          ),
          isCurrent: authorized,
        );
    if (authorization == null || !mounted || !authorized()) {
      return;
    }
    CryptoNativeCredentialHandle? secret;
    try {
      secret = passwordVaultV1Session?.revealField(
        record.id,
        PasswordVaultV1RecordField.secret,
      );
      if (secret == null) {
        return;
      }
      final result = await passwordVaultV1SecureSecret
          .copyCredentialToClipboardWithExitAuthorization(
            secret,
            authorization: authorization,
          );
      if (result.completed) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_copied_native',
          params: <String, Object?>{'seconds': authorization.ttl.inSeconds},
          kind: PasswordVaultV1StatusKind.success,
        );
      } else {
        passwordVaultV1ReportActionResult(result);
      }
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      secret?.dispose();
    }
  }

  @override
  Future<void> passwordVaultV1ChangeCredential() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final session = passwordVaultV1Session;
    final entry = passwordVaultV1ActiveEntry;
    if (session == null ||
        entry == null ||
        passwordVaultV1ActiveView != PasswordVaultV1View.primary) {
      return;
    }
    final credentialLineage = session.lineage();
    if (!await passwordVaultV1AuthorizeRollbackAction(write: true)) {
      return;
    }
    if (!await passwordVaultV1ReauthenticateActiveVault()) {
      return;
    }
    final credential = await passwordVaultV1PromptConfirmedCredential(
      decoy: false,
    );
    if (credential == null) return;
    try {
      if (!identical(passwordVaultV1Session, session)) return;
      await Future<void>.delayed(Duration.zero);
      final result = await passwordVaultV1RunSerializedCommit(
        expectedSession: session,
        successKey: 'toolbox.crypto.password_vault.v1_credential_changed',
        busyKey: 'toolbox.crypto.password_vault.unlock_deriving_key',
        mutate: (lease) => lease.session.rewrapCredentialAsync(credential),
      );
      if (result.fileWasCommitted) {
        await passwordVaultV1RemoveBiometricAfterCredentialCommit(
          entry,
          credentialLineage,
        );
      }
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      credential.dispose();
    }
  }

  @override
  Future<void> passwordVaultV1DeleteActiveVault() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    final session = passwordVaultV1Session;
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    if (session == null ||
        entry == null ||
        version == null ||
        passwordVaultV1ActiveView != PasswordVaultV1View.primary) {
      return;
    }
    if (!await passwordVaultV1AuthorizeRollbackAction(write: true)) {
      return;
    }
    if (!passwordVaultV1IsActiveDestructiveSnapshot(
      operationEpoch,
      session,
      entry,
      version,
    )) {
      return;
    }
    try {
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      final scope = await passwordVaultV1Store.inspectDeleteScope(
        entry: entry,
        expectedVersion: version,
      );
      passwordVaultV1EndBusy();
      if (!mounted ||
          !await passwordVaultV1ConfirmVaultDeletion(entry, scope)) {
        return;
      }
      if (!passwordVaultV1IsActiveDestructiveSnapshot(
        operationEpoch,
        session,
        entry,
        version,
      )) {
        return;
      }
      if (!await passwordVaultV1ReauthenticateActiveVault()) {
        return;
      }
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      final result = await passwordVaultV1Store.delete(
        entry: entry,
        expectedScope: scope,
      );
      await passwordVaultV1RemoveDeletedVaultBiometricBinding(entry);
      passwordVaultV1LockVault(silent: true);
      await passwordVaultV1LoadVaults();
      passwordVaultV1ShowMessage(
        result.catalogMetadataRemoved
            ? 'toolbox.crypto.password_vault.v1_vault_deleted'
            : 'toolbox.crypto.password_vault.v1_vault_deleted_metadata_pending',
        kind: result.catalogMetadataRemoved
            ? PasswordVaultV1StatusKind.success
            : PasswordVaultV1StatusKind.warning,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  Future<bool> passwordVaultV1ConfirmVaultDeletion(
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultDeleteScope scope,
  ) async {
    if (!mounted) {
      return false;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        key: const ValueKey<String>('password_vault_v1_delete_dialog'),
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_delete_vault_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_delete_vault_body',
            params: <String, Object?>{
              'name': entry.displayName,
              'copies': scope.canonicalSidecarCount,
              'bytes': scope.totalCiphertextBytes,
            },
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
          FilledButton(
            key: const ValueKey<String>('password_vault_v1_delete_confirm'),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            child: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.delete_confirm',
              ),
            ),
          ),
        ],
      ),
    );
    return confirmed == true;
  }

  @override
  bool passwordVaultV1IsActiveDestructiveSnapshot(
    int operationEpoch,
    PasswordVaultV1Session session,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
  ) =>
      mounted &&
      passwordVaultV1OperationEpoch.accepts(operationEpoch) &&
      identical(passwordVaultV1Session, session) &&
      identical(passwordVaultV1ActiveEntry, entry) &&
      passwordVaultV1ActiveVersion?.matches(version) == true &&
      passwordVaultV1SessionActiveNotifier.value;
}
