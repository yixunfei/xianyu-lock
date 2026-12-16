import 'dart:math' as math;

import 'file_crypto_page_dependencies.dart';
import 'file_crypto_output_export.dart';

const int fileCryptoPublicSourceChunkBytes = 1024 * 1024;
const Duration fileCryptoPublicSourceIdleTimeout = Duration(seconds: 10);

@visibleForTesting
Duration fileCryptoPublicSourceAdoptionTimeoutForBytes(int bytes) {
  if (bytes <= 0) {
    throw ArgumentError.value(bytes, 'bytes');
  }
  const minimum = Duration(seconds: 90);
  const maximum = Duration(minutes: 10);
  const minimumBytesPerSecond = 512 * 1024;
  const setupAllowanceSeconds = 30;
  final transferSeconds =
      (bytes + minimumBytesPerSecond - 1) ~/ minimumBytesPerSecond;
  final estimated = Duration(seconds: transferSeconds + setupAllowanceSeconds);
  if (estimated < minimum) return minimum;
  if (estimated > maximum) return maximum;
  return estimated;
}

final class FileCryptoAdoptedPublicSource {
  const FileCryptoAdoptedPublicSource({
    required this.path,
    required this.length,
  });

  final String path;
  final int length;

  Future<void> dispose() => deleteFileCryptoTemporaryOutputStrict(path);
}

Future<FileCryptoAdoptedPublicSource> adoptFileCryptoPublicDownload({
  required ToolboxPublicSpaceDownloadResult download,
  required ToolboxPublicShareCancellationToken cancellationToken,
  FutureOr<void> Function(int copiedBytes)? afterChunkCopiedForTesting,
}) async {
  if (kIsWeb) {
    throw const ToolboxPublicSpaceDownloadException(
      'Public-space decryption sources are not supported on this platform.',
      kind: ToolboxPublicSpaceDownloadFailureKind.unsupportedPlatform,
    );
  }
  _validateDownloadMetadata(download);
  final deadline = _FileCryptoPublicSourceDeadline(
    fileCryptoPublicSourceAdoptionTimeoutForBytes(download.sizeBytes),
  );
  try {
    return await _adoptValidatedFileCryptoPublicDownload(
      download: download,
      cancellationToken: cancellationToken,
      deadline: deadline,
      afterChunkCopiedForTesting: afterChunkCopiedForTesting,
    );
  } on TimeoutException {
    throw const ToolboxPublicSpaceDownloadException(
      'The temporary download stopped making progress during adoption.',
      kind: ToolboxPublicSpaceDownloadFailureKind.storage,
    );
  }
}

Future<FileCryptoAdoptedPublicSource> _adoptValidatedFileCryptoPublicDownload({
  required ToolboxPublicSpaceDownloadResult download,
  required ToolboxPublicShareCancellationToken cancellationToken,
  required _FileCryptoPublicSourceDeadline deadline,
  required FutureOr<void> Function(int copiedBytes)? afterChunkCopiedForTesting,
}) async {
  cancellationToken.throwIfCancelled();
  final source = File(download.path).absolute;
  final sourceType = await deadline.wait(
    FileSystemEntity.type(source.path, followLinks: false),
  );
  if (sourceType != FileSystemEntityType.file ||
      await deadline.wait(source.length()) != download.sizeBytes) {
    throw _storageFailure('The temporary download changed before adoption.');
  }

  final targetPath = await deadline.wait(
    createFileCryptoTemporaryTarget(download.fileName),
  );
  final target = File(targetPath).absolute;
  var adopted = false;
  try {
    await deadline.wait(target.create(exclusive: true));
    final outcome = await _copyAndHash(
      source: source,
      target: target,
      expectedBytes: download.sizeBytes,
      cancellationToken: cancellationToken,
      deadline: deadline,
      afterChunkCopiedForTesting: afterChunkCopiedForTesting,
    );
    if (outcome.sha256 != download.sha256 ||
        outcome.length != download.sizeBytes) {
      throw const ToolboxPublicSpaceDownloadException(
        'The temporary download failed integrity validation during adoption.',
        kind: ToolboxPublicSpaceDownloadFailureKind.integrityMismatch,
      );
    }
    adopted = true;
    return FileCryptoAdoptedPublicSource(
      path: target.path,
      length: outcome.length,
    );
  } finally {
    if (!adopted) {
      await deleteFileCryptoTemporaryOutput(target.path);
    }
  }
}

void _validateDownloadMetadata(ToolboxPublicSpaceDownloadResult download) {
  if (download.sizeBytes <= 0 ||
      download.sizeBytes > ToolboxCryptoService.maxEnvelopeBytes ||
      !RegExp(r'^[0-9a-f]{64}$').hasMatch(download.sha256)) {
    throw const ToolboxPublicSpaceDownloadException(
      'The temporary download metadata is invalid.',
      kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
    );
  }
}

Future<({int length, String sha256})> _copyAndHash({
  required File source,
  required File target,
  required int expectedBytes,
  required ToolboxPublicShareCancellationToken cancellationToken,
  required _FileCryptoPublicSourceDeadline deadline,
  required FutureOr<void> Function(int copiedBytes)? afterChunkCopiedForTesting,
}) async {
  final digestSink = _PublicSourceDigestSink();
  final digestInput = sha256.startChunkedConversion(digestSink);
  RandomAccessFile? input;
  RandomAccessFile? output;
  var digestClosed = false;
  var copied = 0;
  try {
    input = await deadline.wait(source.open(mode: FileMode.read));
    output = await deadline.wait(target.open(mode: FileMode.append));
    final inputHandle = input;
    final outputHandle = output;
    if (inputHandle == null || outputHandle == null) {
      throw _storageFailure('The adopted download streams could not open.');
    }
    if (await deadline.wait(
              FileSystemEntity.type(source.path, followLinks: false),
            ) !=
            FileSystemEntityType.file ||
        await deadline.wait(
              FileSystemEntity.type(target.path, followLinks: false),
            ) !=
            FileSystemEntityType.file ||
        await deadline.wait(outputHandle.length()) != 0 ||
        await deadline.wait(outputHandle.position()) != 0 ||
        await deadline.wait(target.length()) != 0) {
      throw _storageFailure('The adopted download target is invalid.');
    }
    while (copied < expectedBytes) {
      cancellationToken.throwIfCancelled();
      final chunk = await deadline.wait(
        inputHandle.read(
          math.min(fileCryptoPublicSourceChunkBytes, expectedBytes - copied),
        ),
      );
      try {
        if (chunk.isEmpty) {
          throw _storageFailure('The temporary download is incomplete.');
        }
        await deadline.wait(outputHandle.writeFrom(chunk));
        digestInput.add(chunk);
        copied += chunk.length;
        await afterChunkCopiedForTesting?.call(copied);
      } finally {
        wipeCryptoBytes(chunk);
      }
    }
    cancellationToken.throwIfCancelled();
    final trailing = await deadline.wait(inputHandle.read(1));
    try {
      if (trailing.isNotEmpty ||
          await deadline.wait(inputHandle.length()) != expectedBytes ||
          await deadline.wait(source.length()) != expectedBytes) {
        throw _storageFailure(
          'The temporary download changed during adoption.',
        );
      }
    } finally {
      wipeCryptoBytes(trailing);
    }
    await deadline.wait(outputHandle.flush());
    if (await deadline.wait(
              FileSystemEntity.type(source.path, followLinks: false),
            ) !=
            FileSystemEntityType.file ||
        await deadline.wait(
              FileSystemEntity.type(target.path, followLinks: false),
            ) !=
            FileSystemEntityType.file ||
        await deadline.wait(inputHandle.length()) != expectedBytes ||
        await deadline.wait(outputHandle.length()) != expectedBytes) {
      throw _storageFailure('The adopted download is incomplete.');
    }
    digestInput.close();
    digestClosed = true;
    final digest = digestSink.value;
    if (digest == null) {
      throw _storageFailure('The adopted download could not be verified.');
    }
    return (length: copied, sha256: digest.toString());
  } finally {
    if (!digestClosed) {
      try {
        digestInput.close();
      } on Object {
        // Preserve the primary cancellation, storage, or integrity failure.
      }
    }
    await input?.close();
    await output?.close();
  }
}

final class _FileCryptoPublicSourceDeadline {
  _FileCryptoPublicSourceDeadline(this.totalTimeout)
    : _stopwatch = Stopwatch()..start();

  final Duration totalTimeout;
  final Stopwatch _stopwatch;

  Future<T> wait<T>(Future<T> operation) {
    final remaining = totalTimeout - _stopwatch.elapsed;
    if (remaining <= Duration.zero) {
      return Future<T>.error(TimeoutException('Adoption deadline elapsed.'));
    }
    final timeout = remaining < fileCryptoPublicSourceIdleTimeout
        ? remaining
        : fileCryptoPublicSourceIdleTimeout;
    return operation.timeout(timeout);
  }
}

final class _PublicSourceDigestSink implements Sink<Digest> {
  Digest? value;

  @override
  void add(Digest data) => value = data;

  @override
  void close() {}
}

ToolboxPublicSpaceDownloadException _storageFailure(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.storage,
    );
