import '../../../../services/crypto_native/crypto_native.dart';
import '../access/veracrypt_container_access.dart';
import '../fat32/veracrypt_fat32_types.dart';
import '../fat32/veracrypt_unlocked_session.dart';
import '../service/veracrypt_contracts.dart';

enum ToolboxVeraCryptNameConflictPolicy { fail, replace, skip, keepBoth }

final class ToolboxVeraCryptManagementRequest {
  const ToolboxVeraCryptManagementRequest({
    required this.containerPath,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.volumeTarget,
    this.cancellationToken,
  });

  final String containerPath;

  /// Borrowed for the duration of one [ToolboxVeraCryptManagementService.run]
  /// invocation. The caller retains disposal ownership.
  final CryptoNativeCredentialHandle? credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptCancellationToken? cancellationToken;
}

final class ToolboxVeraCryptManagementOpenRequest {
  const ToolboxVeraCryptManagementOpenRequest({
    required this.lease,
    required this.credential,
    required this.pim,
    required this.keyFile,
    required this.volumeTarget,
    required this.cancellationToken,
  });

  final VeraCryptContainerAccessLease lease;
  final CryptoNativeCredentialHandle? credential;
  final int pim;
  final ToolboxVeraCryptKeyFileInspectionResult? keyFile;
  final ToolboxVeraCryptVolumeTarget volumeTarget;
  final ToolboxVeraCryptCancellationToken? cancellationToken;
}

typedef ToolboxVeraCryptManagementLeaseOpener =
    Future<VeraCryptContainerAccessLease> Function(String absolutePath);

typedef ToolboxVeraCryptManagementSessionOpener =
    Future<ToolboxVeraCryptSessionOpenResult> Function(
      ToolboxVeraCryptManagementOpenRequest request,
    );

final class ToolboxVeraCryptManagementOpenException implements Exception {
  const ToolboxVeraCryptManagementOpenException(this.status);

  final ToolboxVeraCryptSessionStatus status;

  @override
  String toString() => 'ToolboxVeraCryptManagementOpenException($status)';
}

final class ToolboxVeraCryptPendingMutationException implements Exception {
  const ToolboxVeraCryptPendingMutationException(this.operationCount);

  final int operationCount;

  @override
  String toString() =>
      'ToolboxVeraCryptPendingMutationException($operationCount)';
}

final class ToolboxVeraCryptManagementResult {
  const ToolboxVeraCryptManagementResult({
    required this.committed,
    required this.skipped,
    required this.cleanupPending,
  });

  final int committed;
  final int skipped;
  final bool cleanupPending;
}

/// Preserves committed work and the primary failure when a batch stops early.
final class ToolboxVeraCryptPartialMutationException implements Exception {
  ToolboxVeraCryptPartialMutationException({
    required this.cause,
    required this.partialResult,
    required this.failedSourceIndex,
    List<Object> cleanupErrors = const [],
  }) : cleanupErrors = List.unmodifiable(cleanupErrors);
  final Object cause;
  final ToolboxVeraCryptManagementResult partialResult;
  final int? failedSourceIndex;
  final List<Object> cleanupErrors;
  @override
  String toString() =>
      'VeraCrypt batch stopped: committed=${partialResult.committed}, '
      'skipped=${partialResult.skipped}, failedSource=$failedSourceIndex, '
      'cleanupErrors=${cleanupErrors.length}; $cause';
}

ToolboxVeraCryptPartialMutationException mergeVeraCryptPartialFailure(
  Object error,
  ToolboxVeraCryptManagementResult completed,
  int? sourceIndex,
) {
  final inner = error is ToolboxVeraCryptPartialMutationException
      ? error
      : null;
  return ToolboxVeraCryptPartialMutationException(
    cause: inner?.cause ?? error,
    partialResult: ToolboxVeraCryptManagementResult(
      committed: completed.committed + (inner?.partialResult.committed ?? 0),
      skipped: completed.skipped + (inner?.partialResult.skipped ?? 0),
      cleanupPending:
          completed.cleanupPending ||
          (inner?.partialResult.cleanupPending ?? false),
    ),
    failedSourceIndex: sourceIndex,
    cleanupErrors: inner?.cleanupErrors ?? const [],
  );
}
