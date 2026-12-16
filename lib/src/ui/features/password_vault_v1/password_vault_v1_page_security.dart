import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';
import 'password_vault_v1_security_settings_dialog.dart';

mixin PasswordVaultV1PageSecurity<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  bool passwordVaultV1IsActiveDestructiveSnapshot(
    int operationEpoch,
    PasswordVaultV1Session session,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
  );

  @override
  Future<bool> passwordVaultV1ApproveNewCredentialStrength(
    CryptoNativeCredentialHandle credential,
  ) async {
    final strength = CryptoNative.credentialStrength(credential);
    if (strength.index >= CryptoNativeCredentialStrength.reasonable.index) {
      return true;
    }
    if (!mounted) {
      return false;
    }
    return await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            title: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_weak_credential_title',
              ),
            ),
            content: Text(
              cryptoToolText(
                context,
                'toolbox.crypto.password_vault.v1_weak_credential_body',
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_weak_credential_edit',
                  ),
                ),
              ),
              FilledButton.tonal(
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_weak_credential_continue',
                  ),
                ),
              ),
            ],
          ),
        ) ??
        false;
  }

  @override
  Future<bool> passwordVaultV1ReauthenticateActiveVault() async {
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    final session = passwordVaultV1Session;
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    final view = passwordVaultV1ActiveView;
    if (session == null || entry == null || version == null || view == null) {
      return false;
    }
    bool current() => passwordVaultV1IsActiveDestructiveSnapshot(
      operationEpoch,
      session,
      entry,
      version,
    );
    final remaining = await passwordVaultV1AttemptLimiter.remainingForKey(
      entry.vaultId,
    );
    if (!current()) return false;
    if (remaining != null) {
      passwordVaultV1ShowLockout(remaining);
      return false;
    }
    final expectedLineage = session.lineage();
    if (!await passwordVaultV1EnsureKdfProtection(passwordVaultV1ActiveKdf) ||
        !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      return false;
    }
    final credential = await passwordVaultV1PromptCredential(
      titleKey: 'toolbox.crypto.password_vault.v1_reauth_title',
      messageKey: 'toolbox.crypto.password_vault.v1_reauth_body',
      confirmLabelKey: 'toolbox.crypto.password_vault.v1_native_verify',
    );
    if (credential == null || !current()) {
      credential?.dispose();
      return false;
    }
    PasswordVaultV1OpenResult? verified;
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_deriving_key',
    );
    try {
      final loaded = await passwordVaultV1Store.read(entry);
      if (!loaded.version.matches(version) ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        if (passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.error_file_conflict',
            kind: PasswordVaultV1StatusKind.failure,
          );
        }
        return false;
      }
      verified = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: loaded.bytes,
        credential: credential,
      );
      final authenticated =
          verified.view == view &&
          passwordVaultV1BiometricIdentityPolicy.isSameAuthenticatedSnapshot(
            expected: expectedLineage,
            actual: verified.session.lineage(),
          ) &&
          current();
      if (!authenticated) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_reauth_failed',
          kind: PasswordVaultV1StatusKind.failure,
        );
        return false;
      }
      await passwordVaultV1AttemptLimiter.registerSuccess(entry.vaultId);
      if (!current()) {
        return false;
      }
      passwordVaultV1Consent.reportWorkspace(verified.workspaceProtection);
      return true;
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        await _recordReauthenticationFailure(entry.vaultId);
        return false;
      }
      passwordVaultV1ShowError(error);
      return false;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return false;
    } finally {
      verified?.session.dispose();
      credential.dispose();
      passwordVaultV1EndBusy();
    }
  }

  Future<void> _recordReauthenticationFailure(String vaultId) async {
    final status = await passwordVaultV1AttemptLimiter.registerFailure(vaultId);
    if (status.remaining != null) {
      passwordVaultV1ShowLockout(status.remaining!);
    } else {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_reauth_failed',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
  }

  @override
  Future<bool> passwordVaultV1AuthorizeSecretAccess() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return false;
    }
    final session = passwordVaultV1Session;
    final entry = passwordVaultV1ActiveEntry;
    final view = passwordVaultV1ActiveView;
    if (session == null || entry == null || view == null) {
      return false;
    }
    final lineage = session.lineage();
    final settings = passwordVaultV1SecuritySettings;
    if (!settings.isValid || !passwordVaultV1OperationEpoch.isActive) {
      return false;
    }
    if (settings.verifyEveryTime) {
      passwordVaultV1InvalidateSecretAuthorization();
    } else if (passwordVaultV1AccessAuthorizationController.isAuthorized(
      lineage,
    )) {
      return true;
    }
    final mode = passwordVaultV1SecuritySettings.secretAccessMode;
    if (mode == PasswordVaultV1SecretAccessMode.noVerification) {
      return true;
    }
    var authorized = false;
    if (mode == PasswordVaultV1SecretAccessMode.biometricPreferred ||
        mode == PasswordVaultV1SecretAccessMode.biometricOnly) {
      final biometric =
          await passwordVaultV1AuthorizeSecretAccessWithBiometrics(
            session: session,
            entry: entry,
            view: view,
            expectedLineage: lineage,
          );
      if (biometric == null ||
          !mounted ||
          !identical(passwordVaultV1Session, session)) {
        return false;
      }
      authorized = biometric;
      if (!authorized &&
          mode == PasswordVaultV1SecretAccessMode.biometricOnly) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_secret_access_biometric_only_failed',
          kind: PasswordVaultV1StatusKind.failure,
        );
        return false;
      }
      if (!authorized && !await _confirmPasswordFallback()) return false;
    }
    if (!authorized && identical(passwordVaultV1Session, session)) {
      authorized = await passwordVaultV1ReauthenticateActiveVault();
    }
    if (!authorized ||
        settings != passwordVaultV1SecuritySettings ||
        !identical(passwordVaultV1Session, session)) {
      return false;
    }
    final currentLineage = session.lineage();
    if (!passwordVaultV1BiometricIdentityPolicy.isSameAuthenticatedSnapshot(
      expected: lineage,
      actual: currentLineage,
    )) {
      return false;
    }
    if (!settings.verifyEveryTime) {
      passwordVaultV1AccessAuthorizationController.authorize(currentLineage);
    }
    return true;
  }

  Future<bool> _confirmPasswordFallback() async =>
      await showDialog<bool>(
        context: context,
        builder: (dialog) => AlertDialog(
          content: Text(
            cryptoToolText(
              dialog,
              'toolbox.crypto.password_vault.confirm_password_fallback',
            ),
          ),
          actions: [
            TextButton(
              onPressed: () => Navigator.pop(dialog, false),
              child: Text(MaterialLocalizations.of(dialog).cancelButtonLabel),
            ),
            FilledButton(
              onPressed: () => Navigator.pop(dialog, true),
              child: Text(
                cryptoToolText(
                  dialog,
                  'toolbox.crypto.password_vault.v1_native_verify',
                ),
              ),
            ),
          ],
        ),
      ) ??
      false;

  @override
  void passwordVaultV1InvalidateSecretAuthorization() {
    passwordVaultV1AccessAuthorizationController.invalidate();
  }

  @override
  void passwordVaultV1RegisterVaultActivity() {
    if (passwordVaultV1Unlocked && !passwordVaultV1DataEntrySessionActive) {
      passwordVaultV1ScheduleIdleLock();
    }
  }

  @override
  void passwordVaultV1ScheduleIdleLock() {
    if (passwordVaultV1DataEntrySessionActive) {
      passwordVaultV1IdleLockController.cancel();
      return;
    }
    passwordVaultV1IdleLockController.reset(
      unlocked: passwordVaultV1Unlocked,
      timeout: Duration(
        seconds: passwordVaultV1SecuritySettings.idleLockSeconds,
      ),
      onTimeout: passwordVaultV1LockVault,
    );
  }

  @override
  Future<void> passwordVaultV1ShowSecuritySettings() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final session = passwordVaultV1Session;
    final initial = passwordVaultV1SecuritySettings;
    if (session == null) return;
    final selected = await showPasswordVaultV1SecuritySettingsDialog(
      context,
      initialSettings: passwordVaultV1SecuritySettings,
      biometricOnlyAvailable:
          passwordVaultV1BiometricStrongBindingAvailable &&
          passwordVaultV1ActiveBiometricBindingEnrolled,
    );
    bool current() =>
        mounted &&
        identical(passwordVaultV1Session, session) &&
        passwordVaultV1SecuritySettings == initial &&
        !passwordVaultV1DataEntrySessionActive;
    if (selected == null || !current()) return;
    passwordVaultV1InvalidateSecretAuthorization();
    if (selected.requiresFreshPasswordFrom(initial) &&
        !await passwordVaultV1ReauthenticateActiveVault()) {
      return;
    }
    if (!current()) return;
    try {
      await passwordVaultV1SecuritySettingsStore.save(selected);
      if (!current()) {
        return;
      }
      passwordVaultV1UpdateState(
        () => passwordVaultV1SecuritySettings = selected,
      );
      passwordVaultV1InvalidateSecretAuthorization();
      passwordVaultV1ScheduleIdleLock();
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_security_settings_saved',
        kind: PasswordVaultV1StatusKind.success,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    }
  }
}
