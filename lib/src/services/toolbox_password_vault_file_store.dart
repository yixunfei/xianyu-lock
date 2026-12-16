import '../features/password_vault/infrastructure/file_store/password_vault_file_store_base.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_candidate_purge.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_deletion.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_locking.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_recovery_commit.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_recovery_scan.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_secure_handles.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_sidecar_purge.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_sidecars.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_validation.dart';
import '../features/password_vault/infrastructure/file_store/password_vault_file_store_write_bytes.dart';
export '../features/password_vault/infrastructure/file_store/password_vault_file_store_contracts.dart';

class ToolboxPasswordVaultFileStore extends PasswordVaultFileStoreBase
    with
        PasswordVaultFileStoreValidation,
        PasswordVaultFileStoreLocking,
        PasswordVaultFileStoreSidecars,
        PasswordVaultFileStoreSecureHandles,
        PasswordVaultFileStoreSidecarPurge,
        PasswordVaultFileStoreRecoveryCommit,
        PasswordVaultFileStoreRecoveryScan,
        PasswordVaultFileStoreDeletion,
        PasswordVaultFileStoreCandidatePurge,
        PasswordVaultFileStoreWriteBytes {
  ToolboxPasswordVaultFileStore({
    required super.maxBytes,
    super.maxRecoveryCandidates,
    super.maxRecoveryScanBytes,
    super.maxRecoveryAuthenticationAttempts,
    super.maxRecoveryDirectoryEntries,
    super.beforeTargetRenameForTesting,
    super.afterTargetRenameForTesting,
    super.ioChunkObserverForTesting,
    super.sidecarTokenGeneratorForTesting,
    super.afterDeleteAuthenticationForTesting,
    super.afterSidecarPurgeAuthenticationForTesting,
    super.afterSidecarPurgeDirectoryLockForTesting,
    super.beforeSidecarDeleteForTesting,
    super.afterSidecarDeleteForTesting,
    super.secureFileHandleProviderForTesting,
    super.fileLockTimeoutForTesting,
    super.fileLockRetryDelayForTesting,
  });

  static const int ioChunkBytes = 64 * 1024;
}
