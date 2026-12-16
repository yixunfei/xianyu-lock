import '../../../../services/toolbox_crypto_service.dart';

class ToolboxCryptoFileOperationResult {
  const ToolboxCryptoFileOperationResult({
    required this.outputPath,
    required this.crypto,
  });

  final String outputPath;
  final ToolboxCryptoFileStreamResult crypto;
}

enum ToolboxCryptoFileWriteError {
  invalidDirectory,
  targetAlreadyExists,
  pendingFileChanged,
  persistedBytesChanged,
  outputCannotBeCreated,
  replacementTargetChanged,
  commitIndeterminate,
}

/// Closed, caller-safe failure for a transactional local-file write.
final class ToolboxCryptoFileWriteException extends ToolboxCryptoException {
  const ToolboxCryptoFileWriteException(this.code, String message)
    : super(message);

  final ToolboxCryptoFileWriteError code;
}

final class ToolboxCryptoFileWriteResult {
  const ToolboxCryptoFileWriteResult({
    required this.outputPath,
    required this.length,
    required this.sha256,
  });

  final String outputPath;
  final int length;
  final String sha256;
}

enum ToolboxCryptoFileTimeNormalizationCapability { full, partial, unsupported }
