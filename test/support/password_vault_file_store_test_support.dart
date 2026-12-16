import 'package:cipher_vault_toolbox/src/services/toolbox_password_vault_file_store.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_secure_file_handle.dart';

ToolboxPasswordVaultFileStore createPureDartPasswordVaultFileStore({
  required int maxBytes,
  int maxRecoveryCandidates = 256,
  int maxRecoveryScanBytes = 64 * 1024 * 1024,
  int maxRecoveryAuthenticationAttempts = 4,
  int maxRecoveryDirectoryEntries = 1024,
  ToolboxPasswordVaultBeforeTargetRename? beforeTargetRenameForTesting,
  ToolboxPasswordVaultBeforeTargetRename? afterTargetRenameForTesting,
  ToolboxPasswordVaultIoChunkObserver? ioChunkObserverForTesting,
  ToolboxPasswordVaultSidecarTokenGenerator? sidecarTokenGeneratorForTesting,
  ToolboxPasswordVaultBeforeTargetRename? afterDeleteAuthenticationForTesting,
  ToolboxPasswordVaultBeforeTargetRename?
  afterSidecarPurgeAuthenticationForTesting,
  ToolboxPasswordVaultBeforeTargetRename?
  afterSidecarPurgeDirectoryLockForTesting,
  ToolboxPasswordVaultBeforeSidecarDelete? beforeSidecarDeleteForTesting,
  ToolboxPasswordVaultAfterSidecarDelete? afterSidecarDeleteForTesting,
  Duration? fileLockTimeoutForTesting,
  Duration? fileLockRetryDelayForTesting,
}) {
  return ToolboxPasswordVaultFileStore(
    maxBytes: maxBytes,
    maxRecoveryCandidates: maxRecoveryCandidates,
    maxRecoveryScanBytes: maxRecoveryScanBytes,
    maxRecoveryAuthenticationAttempts: maxRecoveryAuthenticationAttempts,
    maxRecoveryDirectoryEntries: maxRecoveryDirectoryEntries,
    beforeTargetRenameForTesting: beforeTargetRenameForTesting,
    afterTargetRenameForTesting: afterTargetRenameForTesting,
    ioChunkObserverForTesting: ioChunkObserverForTesting,
    sidecarTokenGeneratorForTesting: sidecarTokenGeneratorForTesting,
    afterDeleteAuthenticationForTesting: afterDeleteAuthenticationForTesting,
    afterSidecarPurgeAuthenticationForTesting:
        afterSidecarPurgeAuthenticationForTesting,
    afterSidecarPurgeDirectoryLockForTesting:
        afterSidecarPurgeDirectoryLockForTesting,
    beforeSidecarDeleteForTesting: beforeSidecarDeleteForTesting,
    afterSidecarDeleteForTesting: afterSidecarDeleteForTesting,
    secureFileHandleProviderForTesting:
        const ToolboxPlatformSecureFileHandleProvider(
          supportedPlatformForTesting: false,
        ),
    fileLockTimeoutForTesting: fileLockTimeoutForTesting,
    fileLockRetryDelayForTesting: fileLockRetryDelayForTesting,
  );
}
