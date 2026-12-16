import 'package:cipher_vault_toolbox/src/features/password_vault/infrastructure/password_vault_v1_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_picker_interaction.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_rollback_coordinator.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_transfer_policy.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  const policy = PasswordVaultV1TransferPolicy();

  test('maps every authenticated import conflict to one explicit action', () {
    expect(
      policy.importAction(PasswordVaultV1ImportConflict.none),
      PasswordVaultV1ImportAction.commitNew,
    );
    expect(
      policy.importAction(PasswordVaultV1ImportConflict.identicalContainer),
      PasswordVaultV1ImportAction.reportIdentical,
    );
    expect(
      policy.importAction(PasswordVaultV1ImportConflict.replacementRequired),
      PasswordVaultV1ImportAction.requestReplacement,
    );
  });

  test('denied rollback admission cannot import or replace', () {
    expect(
      policy.permitsAuthenticatedImport(PasswordVaultV1RollbackTrust.denied),
      isFalse,
    );
    expect(
      policy.permitsReplacement(
        trust: PasswordVaultV1RollbackTrust.denied,
        explicitlyConfirmed: true,
      ),
      isFalse,
    );
  });

  test('replacement always requires a separate explicit confirmation', () {
    for (final trust in <PasswordVaultV1RollbackTrust>[
      PasswordVaultV1RollbackTrust.trusted,
      PasswordVaultV1RollbackTrust.degraded,
      PasswordVaultV1RollbackTrust.readOnly,
    ]) {
      expect(
        policy.permitsReplacement(trust: trust, explicitlyConfirmed: false),
        isFalse,
      );
      expect(
        policy.permitsReplacement(trust: trust, explicitlyConfirmed: true),
        isTrue,
      );
    }
  });

  test('commit gate rejects a stale UI epoch before Store mutation starts', () {
    expect(
      policy.permitsCommit(
        trust: PasswordVaultV1RollbackTrust.trusted,
        operationCurrent: false,
      ),
      isFalse,
    );
    expect(
      policy.permitsCommit(
        trust: PasswordVaultV1RollbackTrust.trusted,
        operationCurrent: true,
      ),
      isTrue,
    );
  });

  test('save outcomes never present indeterminate as success', () {
    expect(
      policy.exportPresentation(ToolboxPickerSaveOutcome.cancelledBeforeCommit),
      PasswordVaultV1ExportPresentation.cancelled,
    );
    expect(
      policy.exportPresentation(ToolboxPickerSaveOutcome.committed),
      PasswordVaultV1ExportPresentation.committed,
    );
    expect(
      policy.exportPresentation(ToolboxPickerSaveOutcome.indeterminate),
      PasswordVaultV1ExportPresentation.indeterminate,
    );
  });
}
