import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageFeedback<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  void passwordVaultV1ReportUnlocked(PasswordVaultV1RollbackTrust trust) {
    if (trust != PasswordVaultV1RollbackTrust.trusted) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.rollback_untrusted_read_only',
        kind: PasswordVaultV1StatusKind.warning,
      );
      return;
    }
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.unlock_success',
      params: <String, Object?>{'count': passwordVaultV1Records.length},
      kind: PasswordVaultV1StatusKind.success,
    );
  }

  @override
  void passwordVaultV1ReportActionResult(
    ToolboxSecureSecretActionResult result,
  ) {
    if (result.status == ToolboxSecureSecretActionStatus.cancelled) {
      return;
    }
    if (!result.completed) {
      passwordVaultV1ShowUserStatus(
        passwordVaultV1ErrorMapper.fromNativeActionFailure(result),
      );
    }
  }

  @override
  void passwordVaultV1LockVault({bool silent = false}) {
    passwordVaultV1DataEntrySessionController.end(
      PasswordVaultV1DataEntrySessionEndReason.locked,
    );
    passwordVaultV1Consent.clearWorkspace();
    passwordVaultV1OperationEpoch.invalidate();
    passwordVaultV1MutationCoordinator.invalidate();
    passwordVaultV1InvalidateSecretAuthorization();
    passwordVaultV1IdleLockController.cancel();
    // An authorized copy must survive switching to its destination app.
    // The native clipboard owner enforces the copy's bounded TTL.
    passwordVaultV1SessionActiveNotifier.value = false;
    final session = passwordVaultV1Session;
    passwordVaultV1Session = null;
    passwordVaultV1LastStatus = null;
    session?.dispose();
    if (!mounted) {
      return;
    }
    passwordVaultV1UpdateState(() {
      passwordVaultV1ActiveEntry = null;
      passwordVaultV1ActiveVersion = null;
      passwordVaultV1ActiveView = null;
      passwordVaultV1ActiveKdf = PasswordVaultV1KdfParameters.standard;
      passwordVaultV1ActiveCryptoSuite =
          PasswordVaultV1CryptoSuite.xchacha20Poly1305;
      passwordVaultV1RollbackTrust = PasswordVaultV1RollbackTrust.denied;
      passwordVaultV1Records = const [];
      passwordVaultV1RecordQuery = '';
    });
    if (!silent) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.locked',
        kind: PasswordVaultV1StatusKind.success,
      );
    }
  }

  void passwordVaultV1RevokeConsentAndLock() {
    passwordVaultV1LockVault(silent: true);
    if (!passwordVaultV1Consent.revoke()) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_consent_revoke_failed',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
  }

  @override
  String passwordVaultV1ViewLabel(BuildContext context) => cryptoToolText(
    context,
    passwordVaultV1ActiveView == PasswordVaultV1View.decoy
        ? 'toolbox.crypto.password_vault.v1_decoy_view'
        : 'toolbox.crypto.password_vault.v1_primary_view',
  );

  @override
  void passwordVaultV1BeginBusy(String messageKey) {
    if (!mounted) {
      return;
    }
    passwordVaultV1BusyDepth++;
    passwordVaultV1UpdateState(() {
      passwordVaultV1Busy = true;
      passwordVaultV1BusyMessage = cryptoToolText(context, messageKey);
    });
  }

  @override
  void passwordVaultV1EndBusy() {
    if (passwordVaultV1BusyDepth > 0) {
      passwordVaultV1BusyDepth--;
    }
    if (!mounted || passwordVaultV1BusyDepth > 0 || !passwordVaultV1Busy) {
      return;
    }
    passwordVaultV1UpdateState(() {
      passwordVaultV1Busy = false;
      passwordVaultV1BusyMessage = null;
    });
  }

  @override
  void passwordVaultV1ShowLockout(Duration remaining) {
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.v1_attempt_locked',
      params: <String, Object?>{'seconds': remaining.inSeconds},
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  @override
  void passwordVaultV1ShowError(Object error) {
    passwordVaultV1ShowUserStatus(passwordVaultV1ErrorMapper.fromError(error));
  }

  @override
  void passwordVaultV1ShowCommitStatuses<TAnchor>(
    PasswordVaultV1CommitResult<TAnchor> result, {
    required String successKey,
    bool includeSuccess = true,
  }) {
    final statuses = passwordVaultV1ErrorMapper.fromCommit(
      result,
      successKey: successKey,
    );
    for (final status in statuses) {
      if (!includeSuccess && status.kind == PasswordVaultV1StatusKind.success) {
        continue;
      }
      passwordVaultV1ShowUserStatus(status);
    }
  }

  @override
  void passwordVaultV1ShowUserStatus(PasswordVaultV1UserStatus status) {
    if (!mounted || status.kind == PasswordVaultV1StatusKind.cancelled) {
      return;
    }
    final message = _statusText(context, status);
    passwordVaultV1UpdateState(() => passwordVaultV1LastStatus = status);
    ScaffoldMessenger.of(context)
        .showSnackBar(SnackBar(content: Text(message)));
  }

  @override
  void passwordVaultV1ShowMessage(
    String key, {
    required PasswordVaultV1StatusKind kind,
    Map<String, Object?>? params,
  }) {
    if (!mounted) {
      return;
    }
    passwordVaultV1ShowUserStatus(
      PasswordVaultV1UserStatus(messageKey: key, params: params, kind: kind),
    );
  }

  Widget passwordVaultV1BuildPersistentStatus(
    BuildContext context,
    PasswordVaultV1UserStatus status,
  ) => PasswordVaultV1StatusCard(
    status: status,
    onDismiss: () =>
        passwordVaultV1UpdateState(() => passwordVaultV1LastStatus = null),
  );
}

class PasswordVaultV1StatusCard extends StatelessWidget {
  const PasswordVaultV1StatusCard({
    required this.status,
    required this.onDismiss,
    super.key,
  });

  final PasswordVaultV1UserStatus status;
  final VoidCallback onDismiss;

  @override
  Widget build(BuildContext context) {
    final scheme = Theme.of(context).colorScheme;
    final color = switch (status.kind) {
      PasswordVaultV1StatusKind.success => scheme.primary,
      PasswordVaultV1StatusKind.warning => scheme.tertiary,
      PasswordVaultV1StatusKind.failure => scheme.error,
      PasswordVaultV1StatusKind.cancelled => scheme.outline,
    };
    return ToolboxSurfaceCard(
      key: const ValueKey<String>('password_vault_v1_persistent_status'),
      borderColor: color.withValues(alpha: 0.55),
      child: Row(
        children: <Widget>[
          Icon(switch (status.kind) {
            PasswordVaultV1StatusKind.failure => Icons.error_outline_rounded,
            PasswordVaultV1StatusKind.warning => Icons.warning_amber_rounded,
            _ => Icons.info_outline_rounded,
          }, color: color),
          const SizedBox(width: 10),
          Expanded(
            child: Semantics(
              liveRegion: true,
              child: Text(_statusText(context, status)),
            ),
          ),
          IconButton(
            tooltip: MaterialLocalizations.of(context).closeButtonTooltip,
            onPressed: onDismiss,
            icon: const Icon(Icons.close_rounded),
          ),
        ],
      ),
    );
  }
}

String _statusText(BuildContext context, PasswordVaultV1UserStatus status) => [
  cryptoToolText(context, status.messageKey, params: status.params),
  for (final key in status.warningKeys) cryptoToolText(context, key),
].join('\n');
