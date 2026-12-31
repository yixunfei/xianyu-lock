import '../features/file_crypto/infrastructure/file_store/crypto_file_store_base.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_file_store_io.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_file_store_operations.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_file_store_transaction.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_base.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_io.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_paths.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_replacing.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_validation.dart';
import '../features/file_crypto/infrastructure/file_store/crypto_transactional_writer_write_new.dart';

export '../features/file_crypto/infrastructure/file_store/crypto_file_store_contracts.dart';
export '../features/file_crypto/infrastructure/file_store/crypto_private_export.dart';

final class ToolboxCryptoTransactionalFileWriter
    extends CryptoTransactionalWriterBase
    with
        CryptoTransactionalWriterValidation,
        CryptoTransactionalWriterIo,
        CryptoTransactionalWriterWriteNew,
        CryptoTransactionalWriterPaths,
        CryptoTransactionalWriterReplacing {
  ToolboxCryptoTransactionalFileWriter({
    super.beforePendingOpenForTesting,
    super.beforeCommitForTesting,
    super.beforeDisplacementForTesting,
    super.afterChunkWrittenForTesting,
  });

  static const int readChunkBytes = cryptoWriterReadChunkBytes;
  static const int maximumPathCodeUnits = cryptoWriterMaximumPathCodeUnits;
  static const int maximumDirectorySegments =
      cryptoWriterMaximumDirectorySegments;
  static const int maximumTargetLeafUtf8Bytes =
      cryptoWriterMaximumTargetLeafUtf8Bytes;
  static const int maximumUniquePreferredLeafUtf8Bytes =
      cryptoWriterMaximumUniquePreferredLeafUtf8Bytes;
  static const int maximumReplacementTargetBytes =
      cryptoWriterMaximumReplacementTargetBytes;
}

class ToolboxCryptoFileStore extends CryptoFileStoreBase
    with
        CryptoFileStoreIo,
        CryptoFileStoreTransaction,
        CryptoFileStoreOperations {
  ToolboxCryptoFileStore({
    super.streamService,
    super.beforePersistedOutputVerification,
    super.beforeSourceRevalidation,
    super.beforePendingOutputOpenForTesting,
  });

  static const int readChunkBytes = cryptoFileStoreReadChunkBytes;
}
