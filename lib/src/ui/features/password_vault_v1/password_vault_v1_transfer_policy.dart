import '../../../features/password_vault/infrastructure/password_vault_v1_store.dart';
import '../../../services/toolbox_picker_interaction.dart';
import 'password_vault_v1_rollback_coordinator.dart';

enum PasswordVaultV1ImportAction {
  commitNew,
  reportIdentical,
  requestReplacement,
}

enum PasswordVaultV1ExportPresentation { cancelled, committed, indeterminate }

/// Pure UI policy for encrypted Password Vault v1 transfer decisions.
final class PasswordVaultV1TransferPolicy {
  const PasswordVaultV1TransferPolicy();

  PasswordVaultV1ImportAction importAction(
    PasswordVaultV1ImportConflict conflict,
  ) => switch (conflict) {
    PasswordVaultV1ImportConflict.none => PasswordVaultV1ImportAction.commitNew,
    PasswordVaultV1ImportConflict.identicalContainer =>
      PasswordVaultV1ImportAction.reportIdentical,
    PasswordVaultV1ImportConflict.replacementRequired =>
      PasswordVaultV1ImportAction.requestReplacement,
  };

  bool permitsAuthenticatedImport(PasswordVaultV1RollbackTrust trust) =>
      trust != PasswordVaultV1RollbackTrust.denied;

  bool permitsCommit({
    required PasswordVaultV1RollbackTrust trust,
    required bool operationCurrent,
  }) => operationCurrent && permitsAuthenticatedImport(trust);

  bool permitsReplacement({
    required PasswordVaultV1RollbackTrust trust,
    required bool explicitlyConfirmed,
  }) => permitsAuthenticatedImport(trust) && explicitlyConfirmed;

  PasswordVaultV1ExportPresentation exportPresentation(
    ToolboxPickerSaveOutcome outcome,
  ) => switch (outcome) {
    ToolboxPickerSaveOutcome.cancelledBeforeCommit =>
      PasswordVaultV1ExportPresentation.cancelled,
    ToolboxPickerSaveOutcome.committed =>
      PasswordVaultV1ExportPresentation.committed,
    ToolboxPickerSaveOutcome.indeterminate =>
      PasswordVaultV1ExportPresentation.indeterminate,
  };
}
