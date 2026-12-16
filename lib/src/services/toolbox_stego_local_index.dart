import '../features/steganography/infrastructure/local_index/stego_local_index_base.dart';
import '../features/steganography/infrastructure/local_index/stego_local_index_filesystem.dart';
import '../features/steganography/infrastructure/local_index/stego_local_index_operations.dart';
import '../features/steganography/infrastructure/local_index/stego_local_index_protected_store.dart';
import '../features/steganography/infrastructure/local_index/stego_local_index_snapshot_transaction.dart';
import '../features/steganography/infrastructure/local_index/stego_local_index_utilities.dart';

export '../features/steganography/infrastructure/local_index/stego_local_index_contracts.dart';

/// Private, advisory recognition index for carriers created on this device.
///
/// The index stores fixed-size keyed HMAC tokens and never stores a carrier
/// path, name, timestamp, MD5 digest, or raw SHA-256 digest. Encrypted slots
/// live in application support storage; the master key remains in the
/// OS-protected, non-migrating Password Vault rollback-anchor store.
class ToolboxStegoLocalIndexService extends StegoLocalIndexBase
    with
        StegoLocalIndexUtilities,
        StegoLocalIndexFilesystem,
        StegoLocalIndexProtectedStore,
        StegoLocalIndexSnapshotTransaction,
        StegoLocalIndexOperations {
  ToolboxStegoLocalIndexService({
    super.applicationSupportDirectoryProvider,
    super.protectedStoreChannel,
    super.beforePendingOpenForTesting,
    super.afterPendingWriteForTesting,
    super.protectedStoreCallBudgetForTesting,
    super.fileLockTimeoutForTesting,
    super.fileLockRetryDelayForTesting,
    super.protectedStoreSupportedForTesting,
  });

  static const int maxEntries = stegoIndexMaxEntries;
  static const int maxIndexFileBytes = stegoIndexMaxFileBytes;

  static bool get isSupportedPlatform => stegoIndexIsSupportedPlatform;
}
