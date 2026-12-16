import 'toolbox_password_vault_file_store/dependencies.dart';
import 'toolbox_password_vault_file_store/support.dart';
import 'toolbox_password_vault_file_store/write_commit_tests.dart';
import 'toolbox_password_vault_file_store/recovery_inventory_tests.dart';
import 'toolbox_password_vault_file_store/lock_resource_tests.dart';
import 'toolbox_password_vault_file_store/recovery_purge_tests.dart';
import 'toolbox_password_vault_file_store/deletion_tests.dart';

void main() {
  group('ToolboxPasswordVaultFileStore', () {
    final context = PasswordVaultFileStoreTestContext();
    setUp(context.setUp);
    tearDown(context.tearDown);
    registerPasswordVaultFileStoreWriteCommitTests(context);
    registerPasswordVaultFileStoreRecoveryInventoryTests(context);
    registerPasswordVaultFileStoreLockResourceTests(context);
    registerPasswordVaultFileStoreRecoveryPurgeTests(context);
    registerPasswordVaultFileStoreDeletionTests(context);
  });
}
