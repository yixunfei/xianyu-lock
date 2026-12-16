import 'dart:async';
import 'dart:typed_data';

/// Immutable output identity used to seed File Crypto presentation tests.
final class FileCryptoTestingOutput {
  const FileCryptoTestingOutput({
    required this.path,
    required this.length,
    required this.sha256,
    required this.name,
  });

  final String path;
  final int length;
  final String sha256;
  final String name;
}

typedef FileCryptoSavePickerForTesting = Future<String?> Function();

/// Descriptor-only source port for provider and lifecycle interaction tests.
final class FileCryptoTestingSource {
  const FileCryptoTestingSource({
    required this.name,
    required this.declaredLength,
    required this.readStream,
    this.bytesToWipeOnDiscard,
  });

  final String name;
  final int declaredLength;
  final Stream<List<int>> readStream;
  final Uint8List? bytesToWipeOnDiscard;
}

typedef FileCryptoSourcePickerForTesting =
    Future<FileCryptoTestingSource?> Function();

/// Observation-only hooks; production behavior never depends on callbacks.
final class FileCryptoAdmissionHooksForTesting {
  const FileCryptoAdmissionHooksForTesting({
    this.onWebStreamRead,
    this.onWebMoveNextSettled,
    this.onWebOwnedChunk,
    this.onGeneratedKeyFile,
    this.onRequestConstructed,
    this.onWorkerInvoked,
    this.onKeyFileCombined,
  });

  final void Function()? onWebStreamRead;
  final void Function()? onWebMoveNextSettled;
  final void Function(Uint8List)? onWebOwnedChunk;
  final void Function(Uint8List)? onGeneratedKeyFile;
  final void Function()? onRequestConstructed;
  final void Function()? onWorkerInvoked;
  final void Function(Uint8List)? onKeyFileCombined;
}

/// Transaction-boundary hooks used by adversarial export tests.
final class FileCryptoExportHooksForTesting {
  const FileCryptoExportHooksForTesting({
    this.onSourceOpened,
    this.onPendingCreated,
    this.afterChunkWritten,
    this.onRehashOpened,
    this.beforeCommit,
    this.afterCommit,
  });

  final void Function()? onSourceOpened;
  final void Function(String)? onPendingCreated;
  final FutureOr<void> Function()? afterChunkWritten;
  final void Function()? onRehashOpened;
  final FutureOr<void> Function()? beforeCommit;
  final FutureOr<void> Function()? afterCommit;
}

final class FileCryptoExportCopyResultForTesting {
  const FileCryptoExportCopyResultForTesting({
    required this.targetPath,
    required this.committed,
  });

  final String targetPath;
  final bool committed;
}
