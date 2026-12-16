import 'password_vault_v1_page_dependencies.dart';
import 'password_vault_v1_import_dialog.dart';
import 'password_vault_v1_page_state.dart';

mixin PasswordVaultV1PagePlainImport<TWidget extends StatefulWidget>
    on PasswordVaultV1PageState<TWidget> {
  @override
  Future<void> passwordVaultV1ImportPlainRecords() async {
    if (passwordVaultV1GuardRestrictedDuringDataEntry()) {
      return;
    }
    final session = passwordVaultV1Session;
    if (session == null || passwordVaultV1Busy) {
      return;
    }
    CryptoPickedPathFile? picked;
    PasswordVaultV1ImportPlan? plan;
    try {
      picked = await pickCryptoFilePathPurposeBound(
        interactionCoordinator: passwordVaultV1TransferPickerCoordinator,
        purpose: 'password-vault-v1-plain-record-import',
        maxBytes: 8 * 1024 * 1024,
        allowedExtensions: const <String>['csv', 'tsv'],
        allowProviderMaterialization: false,
      );
      if (picked == null || !identical(passwordVaultV1Session, session)) {
        return;
      }
      passwordVaultV1BeginBusy('toolbox.crypto.common.working');
      late final PasswordVaultV1ImportPreview preview;
      try {
        plan = await PasswordVaultV1ImportPlan.fromPathAsync(picked.path);
        preview = await plan.previewAsync();
      } finally {
        passwordVaultV1EndBusy();
      }
      if (!mounted || !identical(passwordVaultV1Session, session)) {
        return;
      }
      final mapping = await showPasswordVaultV1ImportDialog(
        context,
        fileName: picked.name,
        plan: plan,
        initialPreview: preview,
        sessionActive: passwordVaultV1SessionActiveNotifier,
      );
      if (mapping == null || !identical(passwordVaultV1Session, session)) {
        return;
      }
      if (!await passwordVaultV1AuthorizeRollbackAction(write: true) ||
          !await passwordVaultV1ReauthenticateActiveVault() ||
          !identical(passwordVaultV1Session, session)) {
        return;
      }
      PasswordVaultV1ImportResult? importResult;
      final commit = await passwordVaultV1RunSerializedCommit(
        expectedSession: session,
        successKey: 'toolbox.crypto.password_vault.v1_plain_import_success',
        mutate: (lease) async {
          importResult = await lease.session.applyImportPlanAsync(
            plan!,
            mapping,
          );
        },
        shouldCommit: () => (importResult?.imported ?? 0) > 0,
      );
      if ((commit.fileWasCommitted || commit.wasUnchanged) &&
          importResult != null) {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_plain_import_result',
          params: <String, Object?>{
            'imported': importResult!.imported,
            'duplicates': importResult!.duplicates,
            'invalid': importResult!.invalid,
          },
          kind: importResult!.invalid > 0
              ? PasswordVaultV1StatusKind.warning
              : PasswordVaultV1StatusKind.success,
        );
      }
    } on ToolboxCryptoException catch (error) {
      if (error.message ==
          'Selected file provider does not expose a native file path.') {
        passwordVaultV1ShowMessage(
          'toolbox.crypto.password_vault.v1_plain_import_native_path_required',
          kind: PasswordVaultV1StatusKind.failure,
        );
      } else {
        passwordVaultV1ShowError(error);
      }
    } on Object catch (error) {
      passwordVaultV1ShowError(error);
    } finally {
      plan?.dispose();
      await picked?.dispose();
    }
  }
}
