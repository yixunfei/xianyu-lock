import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PageTransfer<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1ImportEncryptedVault() async {
    if (passwordVaultV1Unlocked || passwordVaultV1Busy) {
      return;
    }
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    passwordVaultV1Consent.clearWorkspace();
    CryptoPickedFile? picked;
    Uint8List? unwrappedContainer;
    CryptoNativeCredentialHandle? vaultCredential;
    try {
      picked = await pickCryptoFilePurposeBound(
        interactionCoordinator: passwordVaultV1TransferPickerCoordinator,
        purpose: 'password-vault-v1-import',
        maxBytes: passwordVaultV1MaximumRecipientTransferBytes,
        allowedExtensions: const <String>['vspvault', 'vspvaultx'],
      );
      if (picked == null ||
          !mounted ||
          !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
        return;
      }
      final resolved = await passwordVaultV1ResolveRecipientProtectedImport(
        picked.bytes,
        operationEpoch,
      );
      if (resolved == null) {
        return;
      }
      final sourceBytes = resolved.sourceBytes;
      unwrappedContainer = resolved.ownedUnwrappedBytes;
      if (!passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
        return;
      }
      final kdf = ToolboxPasswordVaultV1.inspectKdfParameters(sourceBytes);
      if (!await passwordVaultV1EnsureKdfProtection(kdf) ||
          !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
        return;
      }
      vaultCredential = await passwordVaultV1PromptCredential(
        titleKey: 'toolbox.crypto.password_vault.v1_import_prompt_title',
        messageKey: 'toolbox.crypto.password_vault.v1_import_prompt_body',
      );
      if (vaultCredential == null ||
          !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
        return;
      }
      final importCredential = vaultCredential;
      vaultCredential = null;
      await passwordVaultV1PrepareAndResolveEncryptedImport(
        sourceBytes: sourceBytes,
        credential: importCredential,
        operationEpoch: operationEpoch,
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      vaultCredential?.dispose();
      wipeCryptoBytes(unwrappedContainer);
      wipeCryptoBytes(picked?.bytes);
    }
  }
}

mixin PasswordVaultV1PageTransferLifecycle<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<({Uint8List sourceBytes, Uint8List? ownedUnwrappedBytes})?>
  passwordVaultV1ResolveRecipientProtectedImport(
    Uint8List sourceBytes,
    int operationEpoch,
  ) async {
    if (!passwordVaultV1RecipientTransferCodec.isRecipientEnvelope(
      sourceBytes,
    )) {
      return (sourceBytes: sourceBytes, ownedUnwrappedBytes: null);
    }
    final recipient = await showPasswordVaultV1RecipientKeyDialog(
      context,
      purpose: ToolboxManagedKeyPurpose.recipientPrivate,
      titleKey: 'toolbox.crypto.password_vault.v1_recipient_import_title',
      bodyKey: 'toolbox.crypto.password_vault.v1_recipient_import_body',
      actionKey: 'toolbox.crypto.password_vault.v1_recipient_import_action',
      repository: passwordVaultV1ManagedKeyRepositoryForTesting,
      onManageKeys: passwordVaultV1OnManageKeys,
    );
    if (recipient == null ||
        !mounted ||
        !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
      return null;
    }
    final transferKdf = passwordVaultV1RecipientTransferCodec
        .inspectKdfResource(sourceBytes);
    final admitted = await passwordVaultV1Consent
        .ensureCredentialAndOptionalKdfProtection(
          context: context,
          credentialBytes:
              NativePrivateKeyCredentialCoordinator.maximumUtf8Bytes,
          argon2MemoryKib: transferKdf.memoryKib,
        );
    if (!admitted ||
        !mounted ||
        !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
      return null;
    }
    final privateKeyPassphrase = await passwordVaultV1PrivateKeyCredential
        .prompt(context: context, confirmation: false);
    if (privateKeyPassphrase == null ||
        !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
      privateKeyPassphrase?.dispose();
      return null;
    }
    CryptoNativeAsymmetricKey? privateKey;
    try {
      privateKey =
          await (passwordVaultV1ManagedKeyRepositoryForTesting ??
                  ToolboxAsymmetricKeyRepository())
              .loadEncryptedPrivateKeyHandle(
                fingerprint: recipient.record.fingerprint,
                passphrase: privateKeyPassphrase,
              );
      final unwrapped = passwordVaultV1RecipientTransferCodec.unwrap(
        recipientEnvelope: sourceBytes,
        recipientPrivateKey: privateKey,
      );
      return (sourceBytes: unwrapped, ownedUnwrappedBytes: unwrapped);
    } finally {
      privateKey?.dispose();
      privateKeyPassphrase.dispose();
    }
  }

  @override
  Future<void> passwordVaultV1PrepareAndResolveEncryptedImport({
    required Uint8List sourceBytes,
    required CryptoNativeCredentialHandle credential,
    required int operationEpoch,
  }) async {
    PasswordVaultV1StagedImport? staged;
    PasswordVaultV1ImportReceipt? receipt;
    var preparationBusy = true;
    passwordVaultV1BeginBusy(
      'toolbox.crypto.password_vault.unlock_deriving_key',
    );
    try {
      try {
        staged = await passwordVaultV1ImportStager.stage(sourceBytes);
        wipeCryptoBytes(sourceBytes);
        if (!passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
          return;
        }
        receipt = await passwordVaultV1Store.prepareEncryptedImport(
          source: staged.source,
          authenticator: PasswordVaultV1NativeImportAuthenticator(
            credential,
            reportWorkspace: (protection) {
              if (passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
                passwordVaultV1Consent.reportWorkspace(protection);
              }
            },
          ),
        );
      } finally {
        credential.dispose();
      }
      passwordVaultV1EndBusy();
      preparationBusy = false;
      if (!passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
        return;
      }
      final action = passwordVaultV1TransferPolicy.importAction(
        receipt.conflict,
      );
      if (action == PasswordVaultV1ImportAction.reportIdentical) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_import_identical',
          params: <String, Object?>{
            'name': receipt.existingEntry?.displayName ?? '',
          },
          kind: PasswordVaultV1StatusKind.success,
        );
        return;
      }
      if (!mounted) {
        return;
      }
      final admission = await passwordVaultV1RollbackCoordinator
          .admitAuthenticatedImport(
            context: context,
            lineage: receipt.lineage,
            version: receipt.sourceVersion,
          );
      if (!passwordVaultV1IsLockedTransferCurrent(operationEpoch) ||
          !passwordVaultV1TransferPolicy.permitsAuthenticatedImport(
            admission.decision.trust,
          )) {
        return;
      }
      await passwordVaultV1ResolveEncryptedImport(
        receipt: receipt,
        admission: admission,
        action: action,
        operationEpoch: operationEpoch,
      );
    } finally {
      receipt?.dispose();
      final removed = await staged?.dispose() ?? true;
      if (preparationBusy) {
        passwordVaultV1EndBusy();
      }
      if (!removed && mounted) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_import_staging_cleanup_warning',
          kind: PasswordVaultV1StatusKind.warning,
        );
      }
    }
  }

  Future<void> passwordVaultV1ResolveEncryptedImport({
    required PasswordVaultV1ImportReceipt receipt,
    required PasswordVaultV1ImportRollbackAdmission admission,
    required PasswordVaultV1ImportAction action,
    required int operationEpoch,
  }) async {
    switch (action) {
      case PasswordVaultV1ImportAction.reportIdentical:
        return;
      case PasswordVaultV1ImportAction.commitNew:
        final draft = await showPasswordVaultV1ImportMetadataDialog(context);
        if (draft == null ||
            !passwordVaultV1IsLockedTransferCurrent(operationEpoch)) {
          return;
        }
        await passwordVaultV1CommitEncryptedImport(
          receipt: receipt,
          admission: admission,
          draft: draft,
          replacementAuthorized: false,
          operationEpoch: operationEpoch,
        );
        return;
      case PasswordVaultV1ImportAction.requestReplacement:
        final confirmed =
            await passwordVaultV1ConfirmEncryptedImportReplacement(receipt);
        if (!passwordVaultV1IsLockedTransferCurrent(operationEpoch) ||
            !passwordVaultV1TransferPolicy.permitsReplacement(
              trust: admission.decision.trust,
              explicitlyConfirmed: confirmed,
            )) {
          return;
        }
        await passwordVaultV1CommitEncryptedImport(
          receipt: receipt,
          admission: admission,
          replacementAuthorized: true,
          operationEpoch: operationEpoch,
        );
        return;
    }
  }

  Future<void> passwordVaultV1CommitEncryptedImport({
    required PasswordVaultV1ImportReceipt receipt,
    required PasswordVaultV1ImportRollbackAdmission admission,
    required bool replacementAuthorized,
    required int operationEpoch,
    PasswordVaultV1ImportMetadataDraft? draft,
  }) async {
    PasswordVaultV1ImportCommitResult? committed;
    passwordVaultV1BeginBusy('toolbox.crypto.common.working');
    try {
      final transaction = await passwordVaultV1CommitCoordinator
          .commit<PasswordVaultV1RollbackDecision>(
            commitFile: () async {
              if (!passwordVaultV1TransferPolicy.permitsCommit(
                trust: admission.decision.trust,
                operationCurrent: passwordVaultV1IsLockedTransferCurrent(
                  operationEpoch,
                ),
              )) {
                throw const PasswordVaultV1MutationStale();
              }
              committed = replacementAuthorized
                  ? await passwordVaultV1Store.replaceWithEncryptedImport(
                      receipt: receipt,
                      userAuthorized: true,
                    )
                  : await passwordVaultV1Store.commitNewEncryptedImport(
                      receipt: receipt,
                      displayName: draft!.displayName,
                      passwordHint: draft.passwordHint,
                    );
              return committed!.commit;
            },
            synchronizeAnchor: (commit) =>
                passwordVaultV1RollbackCoordinator.synchronizeImported(
                  admission: admission,
                  version: commit.version,
                  destructiveReplacementAuthorized: replacementAuthorized,
                ),
            isAnchorSynchronized: (decision) =>
                decision.trust == PasswordVaultV1RollbackTrust.trusted,
          );
      if (transaction.fileWasCommitted) {
        await passwordVaultV1LoadVaults();
      }
      passwordVaultV1ShowCommitStatuses(
        transaction,
        successKey: replacementAuthorized
            ? 'toolbox.crypto.password_vault.v1_import_replaced'
            : 'toolbox.crypto.password_vault.v1_import_success',
      );
    } finally {
      passwordVaultV1EndBusy();
    }
  }

  Future<bool> passwordVaultV1ConfirmEncryptedImportReplacement(
    PasswordVaultV1ImportReceipt receipt,
  ) async {
    final existing = receipt.existingEntry;
    if (!mounted || existing == null) {
      return false;
    }
    return await showDialog<bool>(
          context: context,
          barrierDismissible: false,
          builder: (dialogContext) => AlertDialog(
            key: const ValueKey<String>(
              'password_vault_v1_import_replace_dialog',
            ),
            title: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.password_vault.v1_import_replace_title',
              ),
            ),
            content: Text(
              cryptoToolText(
                dialogContext,
                'toolbox.crypto.password_vault.v1_import_replace_body',
                params: <String, Object?>{'name': existing.displayName},
              ),
            ),
            actions: <Widget>[
              TextButton(
                onPressed: () => Navigator.of(dialogContext).pop(false),
                child: Text(
                  MaterialLocalizations.of(dialogContext).cancelButtonLabel,
                ),
              ),
              FilledButton(
                key: const ValueKey<String>(
                  'password_vault_v1_import_replace_confirm',
                ),
                onPressed: () => Navigator.of(dialogContext).pop(true),
                child: Text(
                  cryptoToolText(
                    dialogContext,
                    'toolbox.crypto.password_vault.v1_import_replace_action',
                  ),
                ),
              ),
            ],
          ),
        ) ??
        false;
  }
}

mixin PasswordVaultV1PageTransferExport<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1ExportActiveEncryptedVault() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    if (passwordVaultV1Busy ||
        entry == null ||
        version == null ||
        !passwordVaultV1Unlocked) {
      return;
    }
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    PasswordVaultV1ExportReceipt? receipt;
    Uint8List? bytes;
    passwordVaultV1BeginBusy('toolbox.crypto.common.working');
    try {
      receipt = await passwordVaultV1Store.prepareEncryptedExport(
        entry: entry,
        expectedVersion: version,
      );
      if (!mounted ||
          !passwordVaultV1IsExportSnapshotCurrent(
            operationEpoch,
            entry,
            version,
          )) {
        return;
      }
      bytes = receipt.takeEncryptedContainer();
      final result = await saveCryptoBytesPurposeBound(
        interactionCoordinator: passwordVaultV1TransferPickerCoordinator,
        useAndroidDocumentSave: true,
        requireProviderReadback: true,
        purpose: 'password-vault-v1-export',
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.export_dialog',
        ),
        fileName: receipt.suggestedFileName,
        extension: 'vspvault',
        bytes: bytes,
        fallbackSegments: const <String>[
          'cipher_vault',
          'password_vault_exports',
        ],
        fallbackFileName: receipt.suggestedFileName,
        isCurrent: () => passwordVaultV1IsExportSnapshotCurrent(
          operationEpoch,
          entry,
          version,
        ),
      );
      switch (passwordVaultV1TransferPolicy.exportPresentation(
        result.outcome,
      )) {
        case PasswordVaultV1ExportPresentation.cancelled:
          return;
        case PasswordVaultV1ExportPresentation.committed:
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.export_success',
            params: <String, Object?>{
              'path': result.displayedName ?? receipt.suggestedFileName,
            },
            kind: PasswordVaultV1StatusKind.success,
          );
          return;
        case PasswordVaultV1ExportPresentation.indeterminate:
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.export_indeterminate',
            kind: PasswordVaultV1StatusKind.warning,
          );
          return;
      }
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      wipeCryptoBytes(bytes);
      receipt?.dispose();
      passwordVaultV1EndBusy();
    }
  }

  @override
  Future<void> passwordVaultV1ShareActiveEncryptedVault() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final entry = passwordVaultV1ActiveEntry;
    final version = passwordVaultV1ActiveVersion;
    if (passwordVaultV1Busy ||
        entry == null ||
        version == null ||
        !passwordVaultV1Unlocked) {
      return;
    }
    final operationEpoch = passwordVaultV1OperationEpoch.begin();
    final recipient = await showPasswordVaultV1RecipientKeyDialog(
      context,
      purpose: ToolboxManagedKeyPurpose.recipientPublic,
      titleKey: 'toolbox.crypto.password_vault.v1_recipient_share_title',
      bodyKey: 'toolbox.crypto.password_vault.v1_recipient_share_body',
      actionKey: 'toolbox.crypto.password_vault.v1_recipient_share_action',
      repository: passwordVaultV1ManagedKeyRepositoryForTesting,
      onManageKeys: passwordVaultV1OnManageKeys,
    );
    if (recipient == null ||
        !passwordVaultV1IsExportSnapshotCurrent(
          operationEpoch,
          entry,
          version,
        )) {
      return;
    }
    PasswordVaultV1ExportReceipt? receipt;
    Uint8List? bytes;
    passwordVaultV1BeginBusy('toolbox.crypto.common.working');
    try {
      receipt = await passwordVaultV1Store.prepareEncryptedExport(
        entry: entry,
        expectedVersion: version,
      );
      if (!passwordVaultV1IsExportSnapshotCurrent(
        operationEpoch,
        entry,
        version,
      )) {
        return;
      }
      bytes = receipt.takeEncryptedContainer();
      await passwordVaultV1SaveRecipientProtectedCopy(
        encryptedContainer: bytes,
        recipient: recipient,
        suggestedFileName: receipt.suggestedFileName,
        purpose: 'password-vault-v1-share',
        isCurrent: () => passwordVaultV1IsExportSnapshotCurrent(
          operationEpoch,
          entry,
          version,
        ),
      );
    } on ToolboxSecurityWorkCancelledException {
      return;
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      wipeCryptoBytes(bytes);
      receipt?.dispose();
      passwordVaultV1EndBusy();
    }
  }

  @override
  Future<void> passwordVaultV1SaveRecipientProtectedCopy({
    required Uint8List encryptedContainer,
    required ToolboxManagedAsymmetricKeySelection recipient,
    required String suggestedFileName,
    required String purpose,
    required bool Function() isCurrent,
  }) async {
    Uint8List? wrapped;
    try {
      wrapped = passwordVaultV1RecipientTransferCodec.wrap(
        encryptedContainer: encryptedContainer,
        recipientPublicKeyText: recipient.publicKeyPem!,
        recipientAlgorithm: recipient.record.algorithm,
      );
      if (!isCurrent()) {
        return;
      }
      final fileName = passwordVaultV1RecipientTransferFileName(
        suggestedFileName,
      );
      final result = await saveCryptoBytesPurposeBound(
        interactionCoordinator: passwordVaultV1TransferPickerCoordinator,
        useAndroidDocumentSave: true,
        requireProviderReadback: true,
        purpose: purpose,
        dialogTitle: cryptoToolText(
          context,
          'toolbox.crypto.password_vault.v1_recipient_share_dialog',
        ),
        fileName: fileName,
        extension: 'vspvaultx',
        bytes: wrapped,
        fallbackSegments: const <String>[
          'cipher_vault',
          'password_vault_exports',
        ],
        fallbackFileName: fileName,
        isCurrent: isCurrent,
      );
      switch (passwordVaultV1TransferPolicy.exportPresentation(
        result.outcome,
      )) {
        case PasswordVaultV1ExportPresentation.cancelled:
          return;
        case PasswordVaultV1ExportPresentation.committed:
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.v1_recipient_share_success',
            params: <String, Object?>{'path': result.displayedName ?? fileName},
            kind: PasswordVaultV1StatusKind.success,
          );
          return;
        case PasswordVaultV1ExportPresentation.indeterminate:
          passwordVaultV1ShowMessage(
            'toolbox.crypto.password_vault.export_indeterminate',
            kind: PasswordVaultV1StatusKind.warning,
          );
          return;
      }
    } finally {
      wipeCryptoBytes(wrapped);
    }
  }

  String passwordVaultV1RecipientTransferFileName(String suggestedFileName) {
    const rawExtension = '.vspvault';
    final stem = suggestedFileName.toLowerCase().endsWith(rawExtension)
        ? suggestedFileName.substring(
            0,
            suggestedFileName.length - rawExtension.length,
          )
        : suggestedFileName;
    return '$stem.vspvaultx';
  }

  @override
  bool passwordVaultV1IsLockedTransferCurrent(int operationEpoch) =>
      mounted &&
      !passwordVaultV1Unlocked &&
      passwordVaultV1OperationEpoch.accepts(operationEpoch);

  bool passwordVaultV1IsExportSnapshotCurrent(
    int operationEpoch,
    PasswordVaultV1LocalEntry entry,
    ToolboxPasswordVaultFileVersion version,
  ) =>
      mounted &&
      passwordVaultV1Unlocked &&
      passwordVaultV1OperationEpoch.accepts(operationEpoch) &&
      passwordVaultV1ActiveEntry?.vaultId == entry.vaultId &&
      passwordVaultV1ActiveVersion?.matches(version) == true;
}
