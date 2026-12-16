import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageBiometrics<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  bool get passwordVaultV1BiometricStrongBindingAvailable =>
      passwordVaultV1BiometricCapability.supportsBinding(
        requireStrongDeviceBinding:
            defaultTargetPlatform == TargetPlatform.android ||
            HighRiskSessionPolicy.enabled,
      );

  @override
  bool get passwordVaultV1ActiveBiometricBindingEnrolled {
    final entry = passwordVaultV1ActiveEntry;
    return passwordVaultV1ActiveView == PasswordVaultV1View.primary &&
        entry != null &&
        passwordVaultV1HasBiometricBinding(entry);
  }

  @override
  bool passwordVaultV1HasBiometricBinding(PasswordVaultV1LocalEntry entry) =>
      passwordVaultV1BiometricStrongBindingAvailable &&
      passwordVaultV1BiometricBindings[entry.vaultId] ==
          PasswordVaultBiometricBindingStatus.enrolled;

  @override
  Future<Map<String, PasswordVaultBiometricBindingStatus>>
  passwordVaultV1InspectBiometricBindings(
    List<PasswordVaultV1LocalEntry> entries,
  ) async {
    if (!passwordVaultV1BiometricStrongBindingAvailable || entries.isEmpty) {
      return const <String, PasswordVaultBiometricBindingStatus>{};
    }
    final states = await Future.wait(
      entries.map(
        (entry) async => MapEntry<String, PasswordVaultBiometricBindingStatus>(
          entry.vaultId,
          (await passwordVaultV1BiometricBinding.inspect(
            localVaultId: entry.vaultId,
          )).status,
        ),
      ),
    );
    return Map<String, PasswordVaultBiometricBindingStatus>.unmodifiable(
      Map<String, PasswordVaultBiometricBindingStatus>.fromEntries(states),
    );
  }

  @override
  Future<void> passwordVaultV1ManageActiveBiometricBinding() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    if (!passwordVaultV1BiometricStrongBindingAvailable ||
        passwordVaultV1ActiveView != PasswordVaultV1View.primary ||
        passwordVaultV1RollbackTrust != PasswordVaultV1RollbackTrust.trusted) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.biometric_unavailable',
        kind: PasswordVaultV1StatusKind.failure,
      );
      return;
    }
    if (passwordVaultV1ActiveBiometricBindingEnrolled) {
      await passwordVaultV1DisableActiveBiometricBinding();
    } else {
      await passwordVaultV1EnrollActiveBiometricBinding();
    }
  }

  @override
  Future<bool?> passwordVaultV1AuthorizeSecretAccessWithBiometrics({
    required PasswordVaultV1Session session,
    required PasswordVaultV1LocalEntry entry,
    required PasswordVaultV1View view,
    required PasswordVaultV1Lineage expectedLineage,
  }) async {
    final version = passwordVaultV1ActiveVersion;
    if (!passwordVaultV1BiometricStrongBindingAvailable ||
        !passwordVaultV1HasBiometricBinding(entry) ||
        version == null ||
        !passwordVaultV1IsActiveBiometricSnapshot(
          session,
          entry,
          version,
          view,
        )) {
      return false;
    }
    final epoch = passwordVaultV1OperationEpoch.begin();
    bool current() =>
        passwordVaultV1OperationEpoch.accepts(epoch) &&
        passwordVaultV1IsActiveBiometricSnapshot(session, entry, version, view);
    if (!await passwordVaultV1EnsureKdfProtection(passwordVaultV1ActiveKdf) ||
        !mounted ||
        !current()) {
      return null;
    }
    PasswordVaultBiometricUnlockResult? biometric;
    PasswordVaultV1OpenResult? verified;
    try {
      biometric = await passwordVaultV1BiometricBinding.unlock(
        localVaultId: entry.vaultId,
        localizedReason: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_secret_access_biometric_reason',
        ),
      );
      if (!current() ||
          biometric.status == PasswordVaultBiometricUnlockStatus.cancelled) {
        return null;
      }
      if (biometric.status != PasswordVaultBiometricUnlockStatus.accepted) {
        if (biometric.status == PasswordVaultBiometricUnlockStatus.stale ||
            biometric.status ==
                PasswordVaultBiometricUnlockStatus.notEnrolled) {
          passwordVaultV1SetBiometricStatus(
            entry.vaultId,
            PasswordVaultBiometricBindingStatus.stale,
          );
        }
        return false;
      }
      final identity = passwordVaultV1BiometricIdentityPolicy.validateUnlock(
        authenticatedVaultId: biometric.authenticatedVaultId ?? '',
        viewId: biometric.viewId ?? '',
        credentialGeneration: biometric.credentialGeneration ?? 0,
        openedLineage: expectedLineage,
      );
      if (identity != PasswordVaultV1BiometricIdentityDecision.accepted) {
        return false;
      }
      final credential = biometric.credential;
      if (credential == null) {
        return false;
      }
      final loaded = await passwordVaultV1Store.read(entry);
      if (!current()) return null;
      if (!loaded.version.matches(version)) {
        if (identical(passwordVaultV1Session, session)) {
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
      if (!current()) return null;
      passwordVaultV1Consent.reportWorkspace(verified.workspaceProtection);
      return verified.view == view &&
          passwordVaultV1BiometricIdentityPolicy.isSameAuthenticatedSnapshot(
            expected: expectedLineage,
            actual: verified.session.lineage(),
          ) &&
          identical(passwordVaultV1Session, session);
    } on Object catch (error) {
      if (identical(passwordVaultV1Session, session)) {
        passwordVaultV1ShowError(error);
      }
      return null;
    } finally {
      verified?.session.dispose();
      biometric?.dispose();
    }
  }

  Future<void> passwordVaultV1EnrollActiveBiometricBinding() async {
    if (passwordVaultV1ActiveView != PasswordVaultV1View.primary) {
      return;
    }
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    final session = passwordVaultV1Session;
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    final view = passwordVaultV1ActiveView;
    if (session == null || entry == null || version == null || view == null) {
      return;
    }
    final remaining = await passwordVaultV1AttemptLimiter.remainingForKey(
      entry.vaultId,
    );
    if (!passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
        !passwordVaultV1IsActiveBiometricSnapshot(
          session,
          entry,
          version,
          view,
        )) {
      return;
    }
    if (remaining != null) {
      passwordVaultV1ShowLockout(remaining);
      return;
    }
    final expectedLineage = session.lineage();
    if (!await passwordVaultV1EnsureKdfProtection(passwordVaultV1ActiveKdf) ||
        !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
      return;
    }
    final credential = await passwordVaultV1PromptCredential(
      titleKey: 'toolbox.crypto.password_vault.v1_unlock_prompt_title',
      messageKey: 'toolbox.crypto.password_vault.v1_unlock_prompt_body',
    );
    if (credential == null ||
        !passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
        !passwordVaultV1IsActiveBiometricSnapshot(
          session,
          entry,
          version,
          view,
        )) {
      credential?.dispose();
      return;
    }
    await passwordVaultV1EnrollVerifiedCredential(
      session: session,
      entry: entry,
      version: version,
      view: view,
      expectedLineage: expectedLineage,
      credential: credential,
      operationEpoch: operationEpoch,
    );
  }

  Future<void> passwordVaultV1EnrollVerifiedCredential({
    required PasswordVaultV1Session session,
    required PasswordVaultV1LocalEntry entry,
    required ToolboxPasswordVaultFileVersion version,
    required PasswordVaultV1View view,
    required PasswordVaultV1Lineage expectedLineage,
    required CryptoNativeCredentialHandle credential,
    required int operationEpoch,
  }) async {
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
        return;
      }
      verified = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: loaded.bytes,
        credential: credential,
      );
      final actualLineage = verified.session.lineage();
      if (verified.view != view ||
          !passwordVaultV1BiometricIdentityPolicy.isSameAuthenticatedSnapshot(
            expected: expectedLineage,
            actual: actualLineage,
          ) ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
          !passwordVaultV1IsActiveBiometricSnapshot(
            session,
            entry,
            version,
            view,
          )) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_failed',
          kind: PasswordVaultV1StatusKind.failure,
        );
        return;
      }
      await passwordVaultV1AttemptLimiter.registerSuccess(entry.vaultId);
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
          !passwordVaultV1IsActiveBiometricSnapshot(
            session,
            entry,
            version,
            view,
          )) {
        return;
      }
      passwordVaultV1Consent.reportWorkspace(verified.workspaceProtection);
      await passwordVaultV1PerformBiometricEnrollment(
        entry,
        actualLineage,
        credential,
      );
    } on CryptoNativeException catch (error) {
      await passwordVaultV1ReportBiometricCredentialFailure(entry, error);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      verified?.session.dispose();
      credential.dispose();
      passwordVaultV1EndBusy();
    }
  }

  @override
  Future<void> passwordVaultV1PerformBiometricEnrollment(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1Lineage lineage,
    CryptoNativeCredentialHandle credential,
  ) async {
    final result = await passwordVaultV1BiometricBinding.enroll(
      localVaultId: entry.vaultId,
      authenticatedVaultId: lineage.vaultId,
      viewId: lineage.viewId,
      credentialGeneration: lineage.credentialGeneration,
      credential: credential,
      localizedReason: cryptoToolText(
        context,
        'toolbox.crypto.password_vault.biometric_setup_reason',
      ),
    );
    if (!mounted) {
      return;
    }
    switch (result.status) {
      case PasswordVaultBiometricEnrollmentStatus.enrolled:
        passwordVaultV1InvalidateSecretAuthorization();
        passwordVaultV1SetBiometricStatus(
          entry.vaultId,
          PasswordVaultBiometricBindingStatus.enrolled,
        );
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_enabled',
          kind: PasswordVaultV1StatusKind.success,
        );
      case PasswordVaultBiometricEnrollmentStatus.cancelled:
        return;
      case PasswordVaultBiometricEnrollmentStatus.unavailable:
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_unavailable',
          kind: PasswordVaultV1StatusKind.failure,
        );
      case PasswordVaultBiometricEnrollmentStatus.failed:
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_failed',
          kind: PasswordVaultV1StatusKind.failure,
        );
      case PasswordVaultBiometricEnrollmentStatus.indeterminate:
        passwordVaultV1SetBiometricStatus(
          entry.vaultId,
          PasswordVaultBiometricBindingStatus.stale,
        );
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_enrollment_indeterminate',
          kind: PasswordVaultV1StatusKind.warning,
        );
    }
  }

  Future<void> passwordVaultV1DisableActiveBiometricBinding() async {
    if (passwordVaultV1ActiveView != PasswordVaultV1View.primary) {
      return;
    }
    final entry = passwordVaultV1ActiveEntry;
    final session = passwordVaultV1Session;
    if (entry == null || session == null) {
      return;
    }
    if (!await passwordVaultV1ReauthenticateActiveVault() ||
        !identical(passwordVaultV1Session, session)) {
      return;
    }
    final lineage = session.lineage();
    final result = await passwordVaultV1BiometricBinding.remove(
      localVaultId: entry.vaultId,
      expectedAuthenticatedVaultId: lineage.vaultId,
      expectedViewId: lineage.viewId,
      expectedCredentialGeneration: lineage.credentialGeneration,
    );
    if (!mounted) {
      return;
    }
    if (result.status == PasswordVaultBiometricRemovalStatus.removed ||
        result.status == PasswordVaultBiometricRemovalStatus.absent) {
      passwordVaultV1InvalidateSecretAuthorization();
      passwordVaultV1SetBiometricStatus(
        entry.vaultId,
        PasswordVaultBiometricBindingStatus.absent,
      );
      return;
    }
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.biometric_failed',
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  @override
  Future<void> passwordVaultV1RemoveBiometricAfterCredentialCommit(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1Lineage expectedLineage,
  ) async {
    final removal = await passwordVaultV1BiometricBinding.remove(
      localVaultId: entry.vaultId,
      expectedAuthenticatedVaultId: expectedLineage.vaultId,
      expectedViewId: expectedLineage.viewId,
      expectedCredentialGeneration: expectedLineage.credentialGeneration,
    );
    if (removal.status == PasswordVaultBiometricRemovalStatus.removed ||
        removal.status == PasswordVaultBiometricRemovalStatus.absent) {
      passwordVaultV1SetBiometricStatus(
        entry.vaultId,
        PasswordVaultBiometricBindingStatus.absent,
      );
      return;
    }
    passwordVaultV1SetBiometricStatus(
      entry.vaultId,
      PasswordVaultBiometricBindingStatus.stale,
    );
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.biometric_failed',
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  @override
  Future<void> passwordVaultV1RemoveDeletedVaultBiometricBinding(
    PasswordVaultV1LocalEntry entry,
  ) async {
    final removal = await passwordVaultV1BiometricBinding.remove(
      localVaultId: entry.vaultId,
    );
    if (removal.status != PasswordVaultBiometricRemovalStatus.removed &&
        removal.status != PasswordVaultBiometricRemovalStatus.absent &&
        removal.status != PasswordVaultBiometricRemovalStatus.unavailable) {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.biometric_failed',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
    passwordVaultV1SetBiometricStatus(
      entry.vaultId,
      PasswordVaultBiometricBindingStatus.absent,
    );
  }
}

mixin PasswordVaultV1PageBiometricUnlock<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1UnlockVaultWithBiometrics(
    PasswordVaultV1LocalEntry entry,
  ) async {
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    passwordVaultV1Consent.clearWorkspace();
    if (!passwordVaultV1HasBiometricBinding(entry) ||
        !passwordVaultV1IsLockedEntryCurrent(entry)) {
      return;
    }
    PasswordVaultBiometricUnlockResult? biometric;
    PasswordVaultV1OpenResult? opened;
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_loading_entries',
    );
    try {
      final loaded = await passwordVaultV1Store.read(entry);
      final kdf = ToolboxPasswordVaultV1.inspectKdfParameters(loaded.bytes);
      passwordVaultV1EndBusy();
      if (!await passwordVaultV1EnsureKdfProtection(kdf) ||
          !mounted ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
          !passwordVaultV1IsLockedEntryCurrent(entry)) {
        return;
      }
      biometric = await passwordVaultV1BiometricBinding.unlock(
        localVaultId: entry.vaultId,
        localizedReason: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.biometric_reason',
        ),
      );
      if (biometric.status != PasswordVaultBiometricUnlockStatus.accepted) {
        await passwordVaultV1HandleBiometricUnlockOutcome(
          entry,
          biometric.status,
        );
        return;
      }
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      passwordVaultV1BeginBusy(
        'toolbox.crypto.password_vault.unlock_deriving_key',
      );
      opened = await passwordVaultV1OpenBiometricCredential(
        entry,
        loaded,
        biometric,
        operationEpoch,
      );
      if (opened == null) {
        return;
      }
      await passwordVaultV1AttemptLimiter.registerSuccess(entry.vaultId);
      passwordVaultV1EndBusy();
      if (!mounted ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
          !passwordVaultV1IsLockedEntryCurrent(entry)) {
        return;
      }
      final rollback = await passwordVaultV1RollbackCoordinator.admitUnlock(
        context: context,
        session: opened.session,
        version: loaded.version,
      );
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      if (rollback.trust == PasswordVaultV1RollbackTrust.denied) {
        passwordVaultV1UpdateState(
          () => passwordVaultV1RollbackTrust = rollback.trust,
        );
        return;
      }
      passwordVaultV1AdoptOpenedSession(
        opened: opened,
        entry: entry,
        version: loaded.version,
        kdf: kdf,
        rollbackTrust: rollback.trust,
      );
      opened = null;
      passwordVaultV1ReportUnlocked(rollback.trust);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      biometric?.dispose();
      opened?.session.dispose();
      passwordVaultV1EndBusy();
    }
  }

  Future<PasswordVaultV1OpenResult?> passwordVaultV1OpenBiometricCredential(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1LoadedContainer loaded,
    PasswordVaultBiometricUnlockResult biometric,
    int operationEpoch,
  ) async {
    final credential = biometric.credential;
    if (credential == null) {
      await passwordVaultV1DiscardInvalidBiometricBinding(entry);
      return null;
    }
    try {
      final fresh = await passwordVaultV1Store.read(entry);
      if (!fresh.version.matches(loaded.version) ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        if (passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.error_file_conflict',
            kind: PasswordVaultV1StatusKind.failure,
          );
        }
        return null;
      }
      final opened = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: fresh.bytes,
        credential: credential,
      );
      final decision = passwordVaultV1BiometricIdentityPolicy.validateUnlock(
        authenticatedVaultId: biometric.authenticatedVaultId ?? '',
        viewId: biometric.viewId ?? '',
        credentialGeneration: biometric.credentialGeneration ?? 0,
        openedLineage: opened.session.lineage(),
      );
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        opened.session.dispose();
        return null;
      }
      if (decision == PasswordVaultV1BiometricIdentityDecision.accepted) {
        return opened;
      }
      opened.session.dispose();
      await passwordVaultV1DiscardInvalidBiometricBinding(entry);
      return null;
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        await passwordVaultV1DiscardInvalidBiometricBinding(entry);
      } else {
        passwordVaultV1ShowError(error);
      }
      return null;
    }
  }

  Future<void> passwordVaultV1HandleBiometricUnlockOutcome(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultBiometricUnlockStatus status,
  ) async {
    switch (status) {
      case PasswordVaultBiometricUnlockStatus.accepted:
      case PasswordVaultBiometricUnlockStatus.cancelled:
        return;
      case PasswordVaultBiometricUnlockStatus.notEnrolled:
        passwordVaultV1SetBiometricStatus(
          entry.vaultId,
          PasswordVaultBiometricBindingStatus.absent,
        );
      case PasswordVaultBiometricUnlockStatus.stale:
        await passwordVaultV1DiscardInvalidBiometricBinding(entry);
      case PasswordVaultBiometricUnlockStatus.unavailable:
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_unavailable',
          kind: PasswordVaultV1StatusKind.failure,
        );
      case PasswordVaultBiometricUnlockStatus.failed:
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.biometric_failed',
          kind: PasswordVaultV1StatusKind.failure,
        );
    }
  }

  Future<void> passwordVaultV1DiscardInvalidBiometricBinding(
    PasswordVaultV1LocalEntry entry,
  ) async {
    // A restored vault, a late response or changed enrollment cannot identify
    // which local key should be deleted. Keep it until an explicit rebind.
    passwordVaultV1InvalidateSecretAuthorization();
    passwordVaultV1SetBiometricStatus(
      entry.vaultId,
      PasswordVaultBiometricBindingStatus.stale,
    );
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.biometric_rebind',
      kind: PasswordVaultV1StatusKind.failure,
    );
  }

  @override
  Future<void> passwordVaultV1ReportBiometricCredentialFailure(
    PasswordVaultV1LocalEntry entry,
    CryptoNativeException error,
  ) async {
    if (!error.isAuthenticationFailure) {
      passwordVaultV1ShowError(error);
      return;
    }
    final status = await passwordVaultV1AttemptLimiter.registerFailure(
      entry.vaultId,
    );
    if (status.remaining != null) {
      passwordVaultV1ShowLockout(status.remaining!);
    } else {
      passwordVaultV1ShowMessage(
        'toolbox.crypto.password_vault.v1_authentication_failed',
        kind: PasswordVaultV1StatusKind.failure,
      );
    }
  }

  @override
  bool passwordVaultV1IsActiveBiometricSnapshot(
    PasswordVaultV1Session session,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
    PasswordVaultV1View view,
  ) =>
      mounted &&
      passwordVaultV1RollbackTrust == PasswordVaultV1RollbackTrust.trusted &&
      identical(passwordVaultV1Session, session) &&
      identical(passwordVaultV1ActiveEntry, entry) &&
      passwordVaultV1ActiveVersion?.matches(version) == true &&
      passwordVaultV1ActiveView == view;

  bool passwordVaultV1IsLockedEntryCurrent(PasswordVaultV1LocalEntry entry) =>
      mounted &&
      passwordVaultV1Session == null &&
      passwordVaultV1Vaults.any(
        (candidate) =>
            candidate.vaultId == entry.vaultId &&
            candidate.containerVaultId == entry.containerVaultId,
      );

  @override
  void passwordVaultV1SetBiometricStatus(
    String localVaultId,
    PasswordVaultBiometricBindingStatus status,
  ) {
    if (!mounted) {
      return;
    }
    passwordVaultV1UpdateState(() {
      passwordVaultV1BiometricBindings =
          Map<String, PasswordVaultBiometricBindingStatus>.of(
            passwordVaultV1BiometricBindings,
          )..[localVaultId] = status;
    });
  }
}
