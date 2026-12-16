import 'package:cipher_vault_toolbox/src/services/password_vault_v1/password_vault_v1_models.dart';
import 'package:cipher_vault_toolbox/src/services/secure_input/controlled_external_operation.dart';
import 'package:cipher_vault_toolbox/src/ui/features/password_vault_v1/password_vault_v1_data_entry_session_controller.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  setUp(ControlledExternalOperationRegistry.resetForTesting);
  tearDown(ControlledExternalOperationRegistry.resetForTesting);

  test(
    'holds a controlled focus boundary only while the session is active',
    () {
      final controller = PasswordVaultV1DataEntrySessionController();
      addTearDown(controller.dispose);

      controller.start(
        sessionIdentity: Object(),
        lineage: _lineage(),
        onExpired: () {},
      );
      expect(ControlledExternalOperationRegistry.hasActiveOperations, isTrue);

      controller.end(PasswordVaultV1DataEntrySessionEndReason.user);

      expect(ControlledExternalOperationRegistry.hasActiveOperations, isFalse);
    },
  );
}

PasswordVaultV1Lineage _lineage() => PasswordVaultV1Lineage(
  vaultId: 'vault',
  viewId: 'view',
  generation: 7,
  credentialGeneration: 3,
  commitIdHex: 'commit',
  parentCommitIdHex: 'parent',
  partitionRootHex: 'root',
  partitionLength: 4,
);
