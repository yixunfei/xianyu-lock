import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

@internal
final class PasswordVaultV1RecoveryChoice {
  const PasswordVaultV1RecoveryChoice({
    required this.candidate,
    required this.promote,
  });

  final PasswordVaultV1RecoveryCandidateReceipt candidate;
  final bool promote;
}

mixin PasswordVaultV1PageManagement<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  String passwordVaultV1StorageStatusLabel(
    BuildContext context,
    PasswordVaultV1LocalStorageStatus status,
  ) => cryptoToolText(context, switch (status) {
    PasswordVaultV1LocalStorageStatus.available =>
      'toolbox.crypto.password_vault.v1_storage_available',
    PasswordVaultV1LocalStorageStatus.recoveryRequired =>
      'toolbox.crypto.password_vault.v1_storage_recovery_required',
    PasswordVaultV1LocalStorageStatus.missing =>
      'toolbox.crypto.password_vault.v1_storage_missing',
    PasswordVaultV1LocalStorageStatus.inventoryIncomplete =>
      'toolbox.crypto.password_vault.v1_storage_inventory_incomplete',
    PasswordVaultV1LocalStorageStatus.invalidTarget =>
      'toolbox.crypto.password_vault.v1_storage_invalid',
  });

  @override
  Future<void> passwordVaultV1EditVaultMetadata(
    PasswordVaultV1LocalEntry entry,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final name = TextEditingController(text: entry.displayName);
    final hint = TextEditingController(text: entry.passwordHint);
    final formKey = GlobalKey<FormState>();
    try {
      final draft = await showDialog<(String, String)>(
        context: context,
        builder: (dialogContext) => AlertDialog(
          title: Text(
            cryptoToolText(
              context,
              'toolbox.crypto.password_vault.v1_edit_metadata',
            ),
          ),
          content: SingleChildScrollView(
            child: Form(
              key: formKey,
              autovalidateMode: AutovalidateMode.onUserInteraction,
              child: Column(
                mainAxisSize: MainAxisSize.min,
                children: <Widget>[
                  TextFormField(
                    key: const ValueKey<String>('password_vault_v1_edit_name'),
                    controller: name,
                    maxLength: passwordVaultV1DisplayNameMaxLength,
                    decoration: InputDecoration(
                      labelText: cryptoToolText(
                        context,
                        'toolbox.crypto.password_vault.vault_name_label',
                      ),
                    ),
                    validator: (value) =>
                        validatePasswordVaultV1DisplayName(context, value),
                  ),
                  TextFormField(
                    key: const ValueKey<String>('password_vault_v1_edit_hint'),
                    controller: hint,
                    maxLength: 512,
                    decoration: InputDecoration(
                      labelText: cryptoToolText(
                        context,
                        'toolbox.crypto.password_vault.password_hint_label',
                      ),
                    ),
                  ),
                ],
              ),
            ),
          ),
          actions: <Widget>[
            TextButton(
              onPressed: () => Navigator.of(dialogContext).pop(),
              child: Text(
                cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
              ),
            ),
            FilledButton(
              onPressed: () {
                if (formKey.currentState?.validate() != true) {
                  return;
                }
                Navigator.of(dialogContext)
                    .pop((name.text.trim(), hint.text.trim()));
              },
              child: Text(
                cryptoToolText(context, 'toolbox.crypto.password_vault.save'),
              ),
            ),
          ],
        ),
      );
      if (draft == null || !mounted) {
        return;
      }
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      await _persistMetadataDraft(entry, draft);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      name.dispose();
      hint.dispose();
      passwordVaultV1EndBusy();
    }
  }

  Future<void> _persistMetadataDraft(
    PasswordVaultV1LocalEntry entry,
    (String, String) draft,
  ) async {
    final updated = await passwordVaultV1Store.updateMetadata(
      entry: entry,
      displayName: draft.$1,
      passwordHint: draft.$2,
    );
    if (!mounted) {
      return;
    }
    if (passwordVaultV1ActiveEntry?.vaultId == updated.vaultId) {
      passwordVaultV1UpdateState(() => passwordVaultV1ActiveEntry = updated);
    }
    await passwordVaultV1LoadVaults();
    passwordVaultV1ShowMessage(
      'toolbox.crypto.password_vault.v1_metadata_saved',
      kind: PasswordVaultV1StatusKind.success,
    );
  }

  @override
  Future<void> passwordVaultV1DiscardManagedLockedVault(
    PasswordVaultV1CatalogStorageItem item,
  ) async {
    if (item.status != PasswordVaultV1LocalStorageStatus.available) {
      return;
    }
    PasswordVaultV1ManagedDiscardAdmission admission;
    try {
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      admission = await passwordVaultV1Store.inspectManagedLocalVaultDiscard(
        entry: item.entry,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return;
    } finally {
      passwordVaultV1EndBusy();
    }
    if (!mounted ||
        !await passwordVaultV1ConfirmManagedLockedVaultDiscard(
          item.entry,
          admission,
        )) {
      return;
    }
    final stillCurrent = passwordVaultV1StorageItems.any(
      (candidate) =>
          candidate.entry.vaultId == item.entry.vaultId &&
          candidate.status == PasswordVaultV1LocalStorageStatus.available,
    );
    if (!stillCurrent) {
      return;
    }
    try {
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      final result = await passwordVaultV1Store.discardManagedLocalVault(
        entry: item.entry,
        admission: admission,
        userAuthorized: true,
      );
      if (result.ciphertextWasConfirmedRemoved) {
        await passwordVaultV1RemoveDeletedVaultBiometricBinding(item.entry);
        await passwordVaultV1LoadVaults();
        passwordVaultV1ShowMessage(
          result.catalogMetadata ==
                  PasswordVaultV1ManagedDiscardFact.confirmedRemoved
              ? 'toolbox.crypto.password_vault.v1_vault_deleted'
              : 'toolbox.crypto.password_vault.v1_vault_deleted_metadata_pending',
          kind:
              result.catalogMetadata ==
                  PasswordVaultV1ManagedDiscardFact.confirmedRemoved
              ? PasswordVaultV1StatusKind.success
              : PasswordVaultV1StatusKind.warning,
        );
        return;
      }
      passwordVaultV1ShowMessage(switch (result.failure) {
        PasswordVaultV1ManagedDiscardFailure.conflict =>
          'toolbox.crypto.password_vault.v1_discard_conflict',
        PasswordVaultV1ManagedDiscardFailure.unavailable =>
          'toolbox.crypto.password_vault.v1_discard_unavailable',
        _ => 'toolbox.crypto.password_vault.v1_discard_indeterminate',
      }, kind: PasswordVaultV1StatusKind.failure);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  Future<bool> passwordVaultV1ConfirmManagedLockedVaultDiscard(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1ManagedDiscardAdmission admission,
  ) async {
    final confirmed = await showDialog<bool>(
      context: context,
      barrierDismissible: false,
      builder: (dialogContext) => AlertDialog(
        key: const ValueKey<String>('password_vault_v1_discard_managed_dialog'),
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_discard_managed_title',
          ),
        ),
        content: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_discard_managed_body',
            params: <String, Object?>{
              'name': entry.displayName,
              'copies': admission.scope.canonicalSidecarCount,
              'bytes': admission.scope.totalCiphertextBytes,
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
            key: const ValueKey<String>(
              'password_vault_v1_discard_managed_confirm',
            ),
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
}

mixin PasswordVaultV1PageRecoveryManagement<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1ManageRecovery(
    PasswordVaultV1LocalEntry entry,
  ) async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    PasswordVaultV1RecoveryInventory inventory;
    try {
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      inventory = await passwordVaultV1Store.inspectRecovery(entry: entry);
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
      return;
    } finally {
      passwordVaultV1EndBusy();
    }
    if (!mounted) {
      return;
    }
    final choice = await passwordVaultV1ShowRecoveryInventory(inventory);
    if (choice == null || !mounted) {
      return;
    }
    if (!await passwordVaultV1ConfirmRecoveryChoice(choice)) {
      return;
    }
    await passwordVaultV1ExecuteRecoveryChoice(entry, choice);
  }

  Future<PasswordVaultV1RecoveryChoice?> passwordVaultV1ShowRecoveryInventory(
    PasswordVaultV1RecoveryInventory inventory,
  ) {
    return showDialog<PasswordVaultV1RecoveryChoice>(
      context: context,
      builder: (dialogContext) => AlertDialog(
        title: Text(
          cryptoToolText(
            context,
            'toolbox.crypto.password_vault.v1_manage_recovery',
          ),
        ),
        content: SizedBox(
          width: 560,
          child: inventory.candidates.isEmpty
              ? Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.v1_no_recovery_candidates',
                  ),
                )
              : ListView.separated(
                  shrinkWrap: true,
                  itemCount: inventory.candidates.length,
                  separatorBuilder: (_, _) => const Divider(),
                  itemBuilder: (context, index) {
                    final candidate = inventory.candidates[index];
                    return ListTile(
                      contentPadding: EdgeInsets.zero,
                      title: Text(
                        passwordVaultV1RecoveryKindLabel(
                          context,
                          candidate.kind,
                        ),
                      ),
                      subtitle: Column(
                        crossAxisAlignment: CrossAxisAlignment.stretch,
                        children: <Widget>[
                          Text(
                            cryptoToolText(
                              context,
                              'toolbox.crypto.password_vault.v1_recovery_size',
                              params: <String, Object?>{
                                'bytes': candidate.version?.length ?? 0,
                              },
                            ),
                          ),
                          const SizedBox(height: 8),
                          OutlinedButton(
                            onPressed: candidate.version == null
                                ? null
                                : () => Navigator.of(dialogContext).pop(
                                    PasswordVaultV1RecoveryChoice(
                                      candidate: candidate,
                                      promote: true,
                                    ),
                                  ),
                            child: Text(
                              cryptoToolText(
                                context,
                                'toolbox.crypto.password_vault.v1_recovery_promote',
                              ),
                            ),
                          ),
                          const SizedBox(height: 6),
                          OutlinedButton(
                            onPressed: candidate.version == null
                                ? null
                                : () => Navigator.of(dialogContext).pop(
                                    PasswordVaultV1RecoveryChoice(
                                      candidate: candidate,
                                      promote: false,
                                    ),
                                  ),
                            child: Text(
                              cryptoToolText(
                                context,
                                'toolbox.crypto.password_vault.v1_recovery_purge',
                              ),
                            ),
                          ),
                        ],
                      ),
                    );
                  },
                ),
        ),
        actions: <Widget>[
          TextButton(
            onPressed: () => Navigator.of(dialogContext).pop(),
            child: Text(
              cryptoToolText(context, 'toolbox.crypto.password_vault.cancel'),
            ),
          ),
        ],
      ),
    );
  }

  Future<bool> passwordVaultV1ConfirmRecoveryChoice(
    PasswordVaultV1RecoveryChoice choice,
  ) async {
    return await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            title: Text(
              cryptoToolText(
                context,
                choice.promote
                    ? 'toolbox.crypto.password_vault.v1_recovery_promote'
                    : 'toolbox.crypto.password_vault.v1_recovery_purge',
              ),
            ),
            content: Text(
              cryptoToolText(
                context,
                choice.promote
                    ? 'toolbox.crypto.password_vault.v1_recovery_promote_confirm'
                    : 'toolbox.crypto.password_vault.v1_recovery_purge_confirm',
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: Text(
                  cryptoToolText(
                    context,
                    'toolbox.crypto.password_vault.cancel',
                  ),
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
        ) ??
        false;
  }

  Future<void> passwordVaultV1ExecuteRecoveryChoice(
    PasswordVaultV1LocalEntry entry,
    PasswordVaultV1RecoveryChoice choice,
  ) async {
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    CryptoNativeCredentialHandle? credential;
    try {
      final remaining = await passwordVaultV1AttemptLimiter.remainingForKey(
        entry.vaultId,
      );
      if (remaining != null) {
        passwordVaultV1ShowLockout(remaining);
        return;
      }
      final kdf = await passwordVaultV1Store.inspectRecoveryCandidateKdf(
        entry: entry,
        candidate: choice.candidate,
      );
      if (!await passwordVaultV1EnsureKdfProtection(kdf)) {
        return;
      }
      if (!passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      credential = await passwordVaultV1PromptCredential(
        titleKey: 'toolbox.crypto.password_vault.v1_reauth_title',
        messageKey: 'toolbox.crypto.password_vault.v1_recovery_auth_body',
        confirmLabelKey: 'toolbox.crypto.password_vault.v1_native_verify',
      );
      if (credential == null ||
          !passwordVaultV1OperationEpoch.accepts(operationEpoch)) {
        return;
      }
      passwordVaultV1BeginBusy(
        'toolbox.crypto.password_vault.unlock_deriving_key',
      );
      final authenticator = passwordVaultV1RecoveryAuthenticator(
        entry,
        credential,
        operationEpoch,
      );
      if (choice.promote) {
        await passwordVaultV1Store.promoteRecoveryCandidate(
          entry: entry,
          candidate: choice.candidate,
          authenticator: authenticator,
          userAuthorized: true,
        );
      } else {
        await passwordVaultV1Store.purgeRecoveryCandidate(
          entry: entry,
          candidate: choice.candidate,
          authenticator: authenticator,
          userAuthorized: true,
        );
      }
      await passwordVaultV1LoadVaults();
      passwordVaultV1ShowMessage(
        choice.promote
            ? 'toolbox.crypto.password_vault.v1_recovery_promoted'
            : 'toolbox.crypto.password_vault.v1_recovery_purged',
        kind: PasswordVaultV1StatusKind.success,
      );
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      credential?.dispose();
      passwordVaultV1EndBusy();
    }
  }

  ToolboxPasswordVaultBytesValidator passwordVaultV1RecoveryAuthenticator(
    PasswordVaultV1LocalEntry entry,
    CryptoNativeCredentialHandle credential,
    int operationEpoch,
  ) {
    return (bytes) async {
      final opened = await ToolboxPasswordVaultV1.unlockAsync(
        encryptedContainer: bytes,
        credential: credential,
      );
      try {
        if (!passwordVaultV1OperationEpoch.accepts(operationEpoch) ||
            opened.session.lineage().vaultId != entry.containerVaultId) {
          throw const FormatException(
            'Recovery candidate belongs to a different vault.',
          );
        }
      } finally {
        opened.session.dispose();
      }
    };
  }

  String passwordVaultV1RecoveryKindLabel(
    BuildContext context,
    ToolboxPasswordVaultRecoveryCandidateKind kind,
  ) => cryptoToolText(context, switch (kind) {
    ToolboxPasswordVaultRecoveryCandidateKind.recovery =>
      'toolbox.crypto.password_vault.v1_recovery_kind_recovery',
    ToolboxPasswordVaultRecoveryCandidateKind.pending =>
      'toolbox.crypto.password_vault.v1_recovery_kind_pending',
    ToolboxPasswordVaultRecoveryCandidateKind.failedCommit =>
      'toolbox.crypto.password_vault.v1_recovery_kind_failed',
  });
}
