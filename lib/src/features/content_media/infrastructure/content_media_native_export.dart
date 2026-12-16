import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';
import 'package:path/path.dart' as path;

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../domain/content_media_export_models.dart';
import 'content_media_workflows.dart';

const int _exportPathMaxCodeUnits = 4096;
const int _exportMaxAncestors = 256;
const int _exportChunkBytes = 64 * 1024;

final class _PendingExport {
  const _PendingExport({required this.file, required this.handle});

  final File file;
  final RandomAccessFile handle;
}

final class _DigestSink implements Sink<Digest> {
  Digest? _value;

  Digest get value {
    final result = _value;
    if (result == null) {
      throw const ToolboxContentMediaException(
        'Export verification did not complete.',
      );
    }
    return result;
  }

  @override
  void add(Digest data) {
    if (_value != null) {
      throw StateError('Export digest completed more than once.');
    }
    _value = data;
  }

  @override
  void close() {}
}

Future<ContentMediaExportResultForTesting>
writeContentMediaNativeExportForTesting({
  required Uint8List bytes,
  required String targetPath,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  ContentMediaNativeExportHooksForTesting? hooks,
}) {
  return writeContentMediaNativeExport(
    bytes: bytes,
    targetPath: targetPath,
    cancellationToken: cancellationToken,
    hooks: hooks,
  );
}

Future<ContentMediaExportResultForTesting> writeContentMediaNativeExport({
  required Uint8List bytes,
  required String targetPath,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  ContentMediaNativeExportHooksForTesting? hooks,
}) async {
  validateContentMediaResidentOutputLength(bytes.length);
  throwIfContentMediaWorkCancelled(cancellationToken);
  final normalizedTarget = await validateContentMediaExportTargetPath(
    targetPath,
    requireAbsent: true,
    cancellationToken: cancellationToken,
  );
  final target = File(normalizedTarget);
  throwIfContentMediaWorkCancelled(cancellationToken);
  final pending = await _openPendingExport(
    target,
    cancellationToken: cancellationToken,
    beforePendingOpenForTesting: hooks?.beforePendingOpen,
  );
  return _writeAndCommitPendingExport(
    bytes: bytes,
    target: target,
    pending: pending,
    cancellationToken: cancellationToken,
    hooks: hooks,
  );
}

Future<ContentMediaExportResultForTesting> _writeAndCommitPendingExport({
  required Uint8List bytes,
  required File target,
  required _PendingExport pending,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required ContentMediaNativeExportHooksForTesting? hooks,
}) async {
  RandomAccessFile? handle = pending.handle;
  var committed = false;
  try {
    hooks?.onPendingOpened?.call(pending.file.path);
    final expectedDigest = await _writePendingChunks(
      handle: pending.handle,
      bytes: bytes,
      cancellationToken: cancellationToken,
      afterChunkWritten: hooks?.afterChunkWritten,
    );
    await _verifyPendingExport(
      pending: pending,
      expectedLength: bytes.length,
      expectedDigest: expectedDigest,
      cancellationToken: cancellationToken,
    );
    handle = null;
    final promoted = await _commitPendingExport(
      pending: pending,
      target: target,
      cancellationToken: cancellationToken,
      hooks: hooks,
    );
    committed = true;
    return ContentMediaExportResultForTesting(
      savedPath: contentMediaDisplayedSavePath(promoted.path),
      committed: true,
      cancelledByUser: false,
    );
  } finally {
    if (handle != null) {
      try {
        await handle.close();
      } on Object {
        // Continue pending cleanup after close failure.
      }
    }
    if (!committed) {
      await _deletePendingNoFollow(pending.file);
    }
  }
}

Future<String> _writePendingChunks({
  required RandomAccessFile handle,
  required Uint8List bytes,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required FutureOr<void> Function()? afterChunkWritten,
}) async {
  final sink = _DigestSink();
  final digestInput = sha256.startChunkedConversion(sink);
  var digestClosed = false;
  try {
    for (var offset = 0; offset < bytes.length; offset += _exportChunkBytes) {
      throwIfContentMediaWorkCancelled(cancellationToken);
      final end = math.min(offset + _exportChunkBytes, bytes.length);
      await handle.writeFrom(bytes, offset, end);
      digestInput.add(Uint8List.sublistView(bytes, offset, end));
      if (afterChunkWritten != null) {
        await Future<void>.sync(afterChunkWritten);
      }
    }
    throwIfContentMediaWorkCancelled(cancellationToken);
    await handle.flush();
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (await handle.length() != bytes.length) {
      throw const ToolboxContentMediaException('Export verification failed.');
    }
    await handle.close();
    throwIfContentMediaWorkCancelled(cancellationToken);
    digestInput.close();
    digestClosed = true;
    return sink.value.toString();
  } finally {
    if (!digestClosed) {
      try {
        digestInput.close();
      } on Object {
        // Preserve the primary write or cancellation outcome.
      }
    }
  }
}

Future<void> _verifyPendingExport({
  required _PendingExport pending,
  required int expectedLength,
  required String expectedDigest,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  final persistedDigest = await _hashExportFile(
    pending.file,
    expectedLength: expectedLength,
    cancellationToken: cancellationToken,
  );
  if (persistedDigest != expectedDigest) {
    throw const ToolboxContentMediaException('Export verification failed.');
  }
}

Future<File> _commitPendingExport({
  required _PendingExport pending,
  required File target,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  required ContentMediaNativeExportHooksForTesting? hooks,
}) async {
  if (hooks?.beforeCommit case final beforeCommit?) {
    await Future<void>.sync(beforeCommit);
  }
  throwIfContentMediaWorkCancelled(cancellationToken);
  final finalType = await FileSystemEntity.type(
    target.path,
    followLinks: false,
  );
  throwIfContentMediaWorkCancelled(cancellationToken);
  if (finalType != FileSystemEntityType.notFound) {
    throw const ToolboxContentMediaException(
      'Export target already exists or is unsafe.',
    );
  }
  final promoted = await pending.file.rename(target.path);
  if (hooks?.afterCommit case final afterCommit?) {
    await Future<void>.sync(afterCommit);
  }
  return promoted;
}

Future<String> validateContentMediaExportTargetPath(
  String rawPath, {
  required bool requireAbsent,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  _validateExportPathText(rawPath);
  if (rawPath != rawPath.trim() || !path.isAbsolute(rawPath)) {
    throw const ToolboxContentMediaException('Export path is invalid.');
  }
  final target = File(rawPath).absolute;
  _validateExportPathText(target.path);
  final name = path.basename(target.path);
  if (name.isEmpty || name == '.' || name == '..') {
    throw const ToolboxContentMediaException('Export path is invalid.');
  }
  await _validateExportDirectory(
    target.parent,
    cancellationToken: cancellationToken,
  );
  final type = await FileSystemEntity.type(target.path, followLinks: false);
  throwIfContentMediaWorkCancelled(cancellationToken);
  if ((requireAbsent && type != FileSystemEntityType.notFound) ||
      (!requireAbsent &&
          type != FileSystemEntityType.notFound &&
          type != FileSystemEntityType.file)) {
    throw const ToolboxContentMediaException(
      'Export target already exists or is unsafe.',
    );
  }
  return target.path;
}

Future<void> validateContentMediaExportDirectory(
  Directory directory, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) => _validateExportDirectory(directory, cancellationToken: cancellationToken);

Future<void> _validateExportDirectory(
  Directory directory, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  var current = directory.absolute;
  for (var depth = 0; depth < _exportMaxAncestors; depth += 1) {
    _validateExportPathText(current.path);
    final type = await FileSystemEntity.type(current.path, followLinks: false);
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (type != FileSystemEntityType.directory) {
      throw const ToolboxContentMediaException('Export directory is invalid.');
    }
    final parent = current.parent.absolute;
    if (parent.path == current.path) {
      return;
    }
    current = parent;
  }
  throw const ToolboxContentMediaException('Export path is too deep.');
}

void _validateExportPathText(String value) {
  if (value.isEmpty || value.length > _exportPathMaxCodeUnits) {
    throw const ToolboxContentMediaException('Export path is invalid.');
  }
  for (var index = 0; index < value.length; index += 1) {
    final codeUnit = value.codeUnitAt(index);
    if (codeUnit <= 0x1f ||
        (codeUnit >= 0x7f && codeUnit <= 0x9f) ||
        codeUnit == 0x202a ||
        codeUnit == 0x202b ||
        codeUnit == 0x202c ||
        codeUnit == 0x202d ||
        codeUnit == 0x202e ||
        codeUnit == 0x2066 ||
        codeUnit == 0x2067 ||
        codeUnit == 0x2068 ||
        codeUnit == 0x2069) {
      throw const ToolboxContentMediaException('Export path is invalid.');
    }
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw const ToolboxContentMediaException('Export path is invalid.');
      }
      final next = value.codeUnitAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw const ToolboxContentMediaException('Export path is invalid.');
      }
      index += 1;
    } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      throw const ToolboxContentMediaException('Export path is invalid.');
    }
  }
}

Future<_PendingExport> _openPendingExport(
  File target, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FutureOr<void> Function(String pendingPath)? beforePendingOpenForTesting,
}) async {
  final random = CryptoNativeRandom();
  for (var attempt = 0; attempt < 8; attempt += 1) {
    throwIfContentMediaWorkCancelled(cancellationToken);
    final token = List<int>.generate(
      16,
      (_) => random.nextInt(256),
    ).map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    final pending = File(
      path.join(target.parent.path, '.cvt-content-$token.pending'),
    );
    _validateExportPathText(pending.path);
    try {
      await pending.create(exclusive: true);
    } on FileSystemException {
      continue;
    }
    try {
      return await _openValidatedPendingHandle(
        pending,
        cancellationToken: cancellationToken,
        beforePendingOpenForTesting: beforePendingOpenForTesting,
      );
    } catch (error, stackTrace) {
      await _deletePendingNoFollow(pending);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }
  throw const ToolboxContentMediaException(
    'Export pending file cannot be created.',
  );
}

Future<_PendingExport> _openValidatedPendingHandle(
  File pending, {
  required ToolboxSecurityWorkCancellationToken cancellationToken,
  FutureOr<void> Function(String pendingPath)? beforePendingOpenForTesting,
}) async {
  RandomAccessFile? handle;
  try {
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxContentMediaException(
        'Export pending file is unsafe.',
      );
    }
    if (beforePendingOpenForTesting != null) {
      await Future<void>.sync(() => beforePendingOpenForTesting(pending.path));
    }
    throwIfContentMediaWorkCancelled(cancellationToken);
    handle = await pending.open(mode: FileMode.append);
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (await handle.length() != 0 || await handle.position() != 0) {
      throw const ToolboxContentMediaException(
        'Export pending file is unsafe.',
      );
    }
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (await FileSystemEntity.type(pending.path, followLinks: false) !=
        FileSystemEntityType.file) {
      throw const ToolboxContentMediaException(
        'Export pending file is unsafe.',
      );
    }
    throwIfContentMediaWorkCancelled(cancellationToken);
    if (await pending.length() != 0) {
      throw const ToolboxContentMediaException(
        'Export pending file is unsafe.',
      );
    }
    throwIfContentMediaWorkCancelled(cancellationToken);
    return _PendingExport(file: pending, handle: handle);
  } catch (error, stackTrace) {
    if (handle != null) {
      try {
        await handle.close();
      } on Object {
        // Continue no-follow pending cleanup.
      }
    }
    Error.throwWithStackTrace(error, stackTrace);
  }
}

Future<String> _hashExportFile(
  File file, {
  required int expectedLength,
  required ToolboxSecurityWorkCancellationToken cancellationToken,
}) async {
  if (await FileSystemEntity.type(file.path, followLinks: false) !=
      FileSystemEntityType.file) {
    throw const ToolboxContentMediaException('Export verification failed.');
  }
  final handle = await file.open(mode: FileMode.read);
  final sink = _DigestSink();
  final digestInput = sha256.startChunkedConversion(sink);
  var total = 0;
  var digestClosed = false;
  try {
    while (total < expectedLength) {
      throwIfContentMediaWorkCancelled(cancellationToken);
      final chunk = await handle.read(
        math.min(_exportChunkBytes, expectedLength - total),
      );
      try {
        if (chunk.isEmpty) {
          throw const ToolboxContentMediaException(
            'Export verification failed.',
          );
        }
        total += chunk.length;
        digestInput.add(chunk);
      } finally {
        wipeSensitiveBytes(chunk);
      }
    }
    final trailing = await handle.read(1);
    try {
      if (trailing.isNotEmpty || total != expectedLength) {
        throw const ToolboxContentMediaException('Export verification failed.');
      }
    } finally {
      wipeSensitiveBytes(trailing);
    }
    digestInput.close();
    digestClosed = true;
    return sink.value.toString();
  } finally {
    if (!digestClosed) {
      try {
        digestInput.close();
      } on Object {
        // Preserve the primary verification outcome.
      }
    }
    await handle.close();
  }
}

Future<void> _deletePendingNoFollow(File pending) async {
  try {
    final type = await FileSystemEntity.type(pending.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await pending.delete();
    } else if (type == FileSystemEntityType.link) {
      await Link(pending.path).delete();
    }
  } on Object {
    // Best-effort cleanup cannot promise physical erasure on flash/CoW media.
  }
}

String? contentMediaDisplayedSavePathForTesting(String? savedPath) =>
    contentMediaDisplayedSavePath(savedPath);

String? contentMediaDisplayedSavePath(String? savedPath) {
  return savedPath == null ? null : path.basename(savedPath);
}
