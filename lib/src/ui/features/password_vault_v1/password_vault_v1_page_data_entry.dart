import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageDataEntry<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1StartDataEntrySession() async {
    final session = passwordVaultV1Session;
    if (session == null ||
        passwordVaultV1Busy ||
        passwordVaultV1DataEntrySessionActive ||
        passwordVaultV1RollbackTrust != PasswordVaultV1RollbackTrust.trusted) {
      if (session != null &&
          passwordVaultV1RollbackTrust !=
              PasswordVaultV1RollbackTrust.trusted) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.rollback_untrusted_read_only',
          kind: PasswordVaultV1StatusKind.warning,
        );
      }
      return;
    }
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_data_entry_start_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_data_entry_start_body',
          ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(false),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
          FilledButton.icon(
            key: const ValueKey<String>('password_vault_v1_data_entry_confirm'),
            onPressed: () => Navigator.of(dialogContext).pop(true),
            icon: const Icon(Icons.timer_outlined),
            label: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_data_entry_start',
              ),
            ),
          ),
        ],
      ),
    );
    if (confirmed != true || !identical(passwordVaultV1Session, session)) {
      return;
    }
    if (!await passwordVaultV1AuthorizeRollbackAction(write: true) ||
        !await passwordVaultV1EnsureCredentialProtection() ||
        !await passwordVaultV1ReauthenticateActiveVault() ||
        !identical(passwordVaultV1Session, session)) {
      return;
    }
    final lineage = session.lineage();
    passwordVaultV1InvalidateSecretAuthorization();
    passwordVaultV1IdleLockController.cancel();
    unawaited(passwordVaultV1SecureSecret.clearOwnedClipboard());
    passwordVaultV1DataEntrySessionController.start(
      sessionIdentity: session,
      lineage: lineage,
      onExpired: () {
        if (!mounted) {
          return;
        }
        passwordVaultV1LockVault(silent: true);
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_data_entry_expired',
          kind: PasswordVaultV1StatusKind.warning,
        );
      },
    );
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.v1_data_entry_started',
      kind: PasswordVaultV1StatusKind.success,
    );
  }

  @override
  void passwordVaultV1EndDataEntrySession({bool announce = false}) {
    if (!passwordVaultV1DataEntrySessionActive) {
      return;
    }
    passwordVaultV1DataEntrySessionController.end(
      PasswordVaultV1DataEntrySessionEndReason.user,
    );
    passwordVaultV1OperationEpoch.invalidate();
    passwordVaultV1InvalidateSecretAuthorization();
    unawaited(passwordVaultV1SecureSecret.clearOwnedClipboard());
    passwordVaultV1ScheduleIdleLock();
    if (announce) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_data_entry_ended',
        kind: PasswordVaultV1StatusKind.success,
      );
    }
  }

  @override
  bool passwordVaultV1CanUseDataEntrySession(
    PasswordVaultV1Session expectedSession,
  ) {
    if (!identical(passwordVaultV1Session, expectedSession)) {
      return false;
    }
    if (!passwordVaultV1SessionActiveNotifier.value ||
        passwordVaultV1RollbackTrust != PasswordVaultV1RollbackTrust.trusted) {
      passwordVaultV1DataEntrySessionController.end(
        PasswordVaultV1DataEntrySessionEndReason.identityChanged,
      );
      passwordVaultV1ScheduleIdleLock();
      return false;
    }
    try {
      return passwordVaultV1DataEntrySessionController.allowsNewRecord(
        sessionIdentity: expectedSession,
        lineage: expectedSession.lineage(),
      );
    } on Object {
      passwordVaultV1DataEntrySessionController.end(
        PasswordVaultV1DataEntrySessionEndReason.identityChanged,
      );
      return false;
    }
  }

  @override
  bool passwordVaultV1GuardRestrictedDuringDataEntry() {
    if (!passwordVaultV1DataEntrySessionActive) {
      return false;
    }
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.v1_data_entry_action_blocked',
      kind: PasswordVaultV1StatusKind.failure,
    );
    return true;
  }
}
