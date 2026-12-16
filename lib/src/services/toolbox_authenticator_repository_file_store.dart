import '../features/authenticator/infrastructure/file_store/authenticator_file_store_base.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_io.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_locking.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_promotion.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_purge.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_purge_support.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_recovery_inspection.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_sidecars.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_validation.dart';
import '../features/authenticator/infrastructure/file_store/authenticator_file_store_write.dart';

export '../features/authenticator/infrastructure/file_store/authenticator_file_store_contracts.dart';

class ToolboxAuthenticatorRepositoryFileStore extends AuthenticatorFileStoreBase
    with
        AuthenticatorFileStoreValidation,
        AuthenticatorFileStoreIo,
        AuthenticatorFileStoreLocking,
        AuthenticatorFileStoreSidecars,
        AuthenticatorFileStorePurgeSupport,
        AuthenticatorFileStoreRecoveryInspection,
        AuthenticatorFileStoreWrite,
        AuthenticatorFileStorePromotion,
        AuthenticatorFileStorePurge {
  ToolboxAuthenticatorRepositoryFileStore({
    super.maxBytes,
    super.maxRecoveryCandidates,
    super.maxRecoveryScanBytes,
    super.maxRecoveryAuthenticationAttempts,
    super.maxRecoveryDirectoryEntries,
    super.beforeTargetRenameForTesting,
    super.afterTargetRenameForTesting,
    super.ioChunkObserverForTesting,
    super.beforeSidecarDeleteForTesting,
    super.afterSidecarDeleteForTesting,
    super.fileLockTimeoutForTesting,
    super.fileLockRetryDelayForTesting,
  });

  static const int ioChunkBytes = authenticatorFileStoreIoChunkBytes;
}
