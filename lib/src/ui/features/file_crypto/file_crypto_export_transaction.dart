import 'dart:convert';
import 'dart:math' as math;

import 'package:path/path.dart' as path;

import 'file_crypto_export_contracts.dart';
import 'file_crypto_page_dependencies.dart';

Future<FileCryptoExportCopyResult> copyFileCryptoOutputBounded({
  required String sourcePath,
  required String targetPath,
  required String expectedSha256,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required bool normalizePrivateTimestamps,
  FileCryptoExportHooksForTesting? hooks,
}) {
  return _FileCryptoExportTransaction(
    sourcePath: sourcePath,
    targetPath: targetPath,
    expectedSha256: expectedSha256,
    cancellationToken: cancellationToken,
    normalizePrivateTimestamps: normalizePrivateTimestamps,
    hooks: hooks,
  ).run();
}

final class _FileCryptoExportTransaction {
  _FileCryptoExportTransaction({
    required String sourcePath,
    required String targetPath,
    required this.expectedSha256,
    required this.cancellationToken,
    required this.normalizePrivateTimestamps,
    required this.hooks,
  }) : source = File(sourcePath).absolute,
       target = File(targetPath).absolute;

  final File source;
  final File target;
  final String expectedSha256;
  final ToolboxSecurityWorkCancellationToken cancellationToken;
  final bool normalizePrivateTimestamps;
  final FileCryptoExportHooksForTesting? hooks;

  late int expectedLength;
  late String token;
  late File pending;
  RandomAccessFile? input;
  RandomAccessFile? output;
  File? replacedBackup;
  final _FileCryptoExportDigestSink sourceDigestSink =
      _FileCryptoExportDigestSink();
  late ByteConversionSink sourceDigestInput;
  bool sourceDigestClosed = false;
  bool committed = false;

  Future<FileCryptoExportCopyResult> run() async {
    await _preparePaths();
    sourceDigestInput = sha256.startChunkedConversion(sourceDigestSink);
    try {
      await _openStreams();
      await _copySource();
      await _verifySourceIdentity();
      await _sealAndVerifyPending();
      await _prepareReplacementTarget();
      return await _commit();
    } finally {
      await _cleanup();
    }
  }

  Future<void> _preparePaths() async {
    _checkCancelled();
    if (!RegExp(r'^[0-9a-f]{64}$').hasMatch(expectedSha256)) {
      throw const ToolboxCryptoException('Output file changed.');
    }
    _checkCancelled();
    if (await FileSystemEntity.type(source.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxCryptoException('Selected file cannot be read.');
    }
    _checkCancelled();
    final samePath = Platform.isWindows
        ? source.path.toLowerCase() == target.path.toLowerCase()
        : source.path == target.path;
    if (samePath) {
      throw const ToolboxCryptoException(
        'Source and output paths must be different.',
      );
    }
    _checkCancelled();
    expectedLength = await source.length();
    _checkCancelled();
    if (expectedLength <= 0) {
      throw const ToolboxCryptoException('Output file changed.');
    }
    final tokenBytes = randomCryptoBytes(16);
    try {
      token = tokenBytes
          .map((byte) => byte.toRadixString(16).padLeft(2, '0'))
          .join();
    } finally {
      wipeCryptoBytes(tokenBytes);
    }
    _checkCancelled();
    pending = Platform.isAndroid || Platform.isIOS
        ? await fileCryptoMobilePendingFile(target: target, token: token)
        : File(path.join(target.parent.path, '.cvt.pending.$token'));
    _checkCancelled();
  }

  Future<void> _openStreams() async {
    _checkCancelled();
    await pending.create(exclusive: true);
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxCryptoException('Output file cannot be created.');
    }
    hooks?.onPendingCreated?.call(pending.path);
    _checkCancelled();
    input = await source.open(mode: FileMode.read);
    hooks?.onSourceOpened?.call();
    _checkCancelled();
    // Append cannot truncate a replacement raced into the pending path.
    output = await pending.open(mode: FileMode.append);
    _checkCancelled();
    if (await output!.length() != 0 || await output!.position() != 0) {
      throw const ToolboxCryptoException('Output file cannot be created.');
    }
    _checkCancelled();
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
            FileSystemEntityType.file ||
        await pending.length() != 0) {
      throw const ToolboxCryptoException('Output file cannot be created.');
    }
    _checkCancelled();
  }

  Future<void> _copySource() async {
    var remaining = expectedLength;
    while (remaining > 0) {
      _checkCancelled();
      final bytes = await input!.read(
        math.min(ToolboxCryptoFileStore.readChunkBytes, remaining),
      );
      try {
        _checkCancelled();
        if (bytes.isEmpty) {
          throw const ToolboxCryptoException(
            'Input file changed during the operation.',
          );
        }
        sourceDigestInput.add(bytes);
        _checkCancelled();
        await output!.writeFrom(bytes);
        _checkCancelled();
        remaining -= bytes.length;
        await hooks?.afterChunkWritten?.call();
        _checkCancelled();
      } finally {
        wipeCryptoBytes(bytes);
      }
    }
  }

  Future<void> _verifySourceIdentity() async {
    _checkCancelled();
    final trailing = await input!.read(1);
    try {
      _checkCancelled();
      if (trailing.isNotEmpty || await input!.length() != expectedLength) {
        throw const ToolboxCryptoException(
          'Input file changed during the operation.',
        );
      }
      _checkCancelled();
    } finally {
      wipeCryptoBytes(trailing);
    }
    _checkCancelled();
    sourceDigestInput.close();
    sourceDigestClosed = true;
    if (sourceDigestSink.value.toString() != expectedSha256) {
      throw const ToolboxCryptoException('Output file changed.');
    }
  }

  Future<void> _sealAndVerifyPending() async {
    _checkCancelled();
    await output!.flush();
    _checkCancelled();
    await output!.close();
    output = null;
    _checkCancelled();
    await input!.close();
    input = null;
    _checkCancelled();
    final digest = await _sha256FileCryptoExport(
      pending,
      expectedLength: expectedLength,
      cancellationToken: cancellationToken,
      hooks: hooks,
    );
    if (digest != expectedSha256) {
      throw const ToolboxCryptoException('Output file changed.');
    }
    _checkCancelled();
    if (normalizePrivateTimestamps) {
      await ToolboxCryptoPrivateExport.normalizeAppOwnedFileTimes(pending);
      _checkCancelled();
    }
  }

  Future<void> _prepareReplacementTarget() async {
    if (await FileSystemEntity.type(target.path, followLinks: false) ==
        FileSystemEntityType.notFound) {
      return;
    }
    if (Platform.isAndroid ||
        Platform.isIOS ||
        await FileSystemEntity.type(target.path, followLinks: false) !=
            FileSystemEntityType.file) {
      throw const ToolboxCryptoException('Output file already exists.');
    }
    replacedBackup = File(
      path.join(target.parent.path, '.cvt.replaced.$token'),
    );
    if (await FileSystemEntity.type(replacedBackup!.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxCryptoException('Output file cannot be created.');
    }
    _checkCancelled();
    await target.rename(replacedBackup!.path);
  }

  Future<FileCryptoExportCopyResult> _commit() async {
    await hooks?.beforeCommit?.call();
    // No cancellation check is allowed after rename reports success.
    _checkCancelled();
    if (await FileSystemEntity.type(target.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw const ToolboxCryptoException('Output file already exists.');
    }
    _checkCancelled();
    await pending.rename(target.path);
    committed = true;
    try {
      await hooks?.afterCommit?.call();
    } on Object {
      // Instrumentation cannot reclassify a completed filesystem commit.
    }
    final backup = replacedBackup;
    if (backup != null) {
      try {
        await backup.delete();
        replacedBackup = null;
      } on Object {
        // Preserve successful export status even if backup cleanup fails.
      }
    }
    return FileCryptoExportCopyResult(targetPath: target.path, committed: true);
  }

  Future<void> _cleanup() async {
    if (!sourceDigestClosed) {
      try {
        sourceDigestInput.close();
      } on Object {
        // Preserve the primary export failure.
      }
    }
    try {
      await output?.close();
    } on Object {
      // Preserve the primary failure.
    }
    try {
      await input?.close();
    } on Object {
      // Preserve the primary failure.
    }
    final backup = replacedBackup;
    if (!committed && backup != null) {
      try {
        if (await FileSystemEntity.type(backup.path, followLinks: false) ==
                FileSystemEntityType.file &&
            await FileSystemEntity.type(target.path, followLinks: false) ==
                FileSystemEntityType.notFound) {
          await backup.rename(target.path);
          replacedBackup = null;
        }
      } on Object {
        // Keep the named recovery copy when restoration fails.
      }
    }
    try {
      await deleteFileCryptoOutputBestEffort(pending);
    } on Object {
      // Best-effort cleanup of the export sidecar.
    }
  }

  void _checkCancelled() {
    if (cancellationToken.isCancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }
}

Future<String> _sha256FileCryptoExport(
  File file, {
  required int expectedLength,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FileCryptoExportHooksForTesting? hooks,
}) async {
  void checkCancelled() {
    if (cancellationToken.isCancelled) {
      throw const ToolboxSecurityWorkCancelledException();
    }
  }

  checkCancelled();
  if (expectedLength <= 0 ||
      await FileSystemEntity.type(file.path, followLinks: false) !=
          FileSystemEntityType.file ||
      await file.length() != expectedLength) {
    throw const ToolboxCryptoException('Output file changed.');
  }
  checkCancelled();
  final digestSink = _FileCryptoExportDigestSink();
  final digestInput = sha256.startChunkedConversion(digestSink);
  final handle = await file.open(mode: FileMode.read);
  var total = 0;
  var closed = false;
  try {
    hooks?.onRehashOpened?.call();
    while (total < expectedLength) {
      checkCancelled();
      final bytes = await handle.read(
        math.min(ToolboxCryptoFileStore.readChunkBytes, expectedLength - total),
      );
      try {
        checkCancelled();
        if (bytes.isEmpty) {
          throw const ToolboxCryptoException('Output file changed.');
        }
        total += bytes.length;
        digestInput.add(bytes);
      } finally {
        wipeCryptoBytes(bytes);
      }
    }
    checkCancelled();
    final trailing = await handle.read(1);
    try {
      checkCancelled();
      if (trailing.isNotEmpty ||
          await handle.length() != expectedLength ||
          await file.length() != expectedLength) {
        throw const ToolboxCryptoException('Output file changed.');
      }
    } finally {
      wipeCryptoBytes(trailing);
    }
    checkCancelled();
    digestInput.close();
    closed = true;
    return digestSink.value.toString();
  } finally {
    if (!closed) {
      try {
        digestInput.close();
      } on Object {
        // Preserve the primary verification failure.
      }
    }
    await handle.close();
  }
}

final class _FileCryptoExportDigestSink implements Sink<Digest> {
  Digest? _value;

  Digest get value {
    final value = _value;
    if (value == null) {
      throw StateError('File digest is not available.');
    }
    return value;
  }

  @override
  void add(Digest data) {
    if (_value != null) {
      throw StateError('File digest was emitted more than once.');
    }
    _value = data;
  }

  @override
  void close() {}
}
