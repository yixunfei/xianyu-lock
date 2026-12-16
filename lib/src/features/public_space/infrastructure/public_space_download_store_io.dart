import 'dart:io';

import 'package:crypto/crypto.dart';

import 'public_space_digest_sink.dart';
import '../../../core/io/publish_new_file.dart';

import 'package:path/path.dart' as path;
import 'package:path_provider/path_provider.dart';

import '../application/public_space_download_ports.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_models.dart';
import 'public_space_file_names.dart';

final class ToolboxPublicSpaceDownloadTempLease {
  const ToolboxPublicSpaceDownloadTempLease({
    required this.directory,
    required this.file,
  });

  final Directory directory;
  final File file;

  Future<void> cleanup({bool requireConfirmed = false}) async {
    await _deleteFileBestEffort(file);
    try {
      if (await FileSystemEntity.type(directory.path, followLinks: false) ==
          FileSystemEntityType.directory) {
        await directory.delete();
      }
    } on Object {
      // Temporary cleanup is best-effort after the file has been removed.
    }
    if (!requireConfirmed) return;
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.notFound ||
          await FileSystemEntity.type(directory.path, followLinks: false) !=
              FileSystemEntityType.notFound) {
        throw const ToolboxPublicSpaceCleanupException();
      }
    } on FileSystemException {
      throw const ToolboxPublicSpaceCleanupException();
    }
  }
}

final class ToolboxPublicSpaceDownloadStore {
  ToolboxPublicSpaceDownloadStore({
    Future<Directory> Function()? temporaryDirectoryProvider,
    Future<Directory> Function()? documentsDirectoryProvider,
    this.requireExplicitSavePathOverride,
  }) : _temporaryDirectoryProvider =
           temporaryDirectoryProvider ?? getTemporaryDirectory,
       _documentsDirectoryProvider =
           documentsDirectoryProvider ?? getApplicationDocumentsDirectory;

  final Future<Directory> Function() _temporaryDirectoryProvider;
  final Future<Directory> Function() _documentsDirectoryProvider;
  final bool? requireExplicitSavePathOverride;

  Future<ToolboxPublicSpaceDownloadTempLease> createTempLease(String _) async {
    final root = (await _temporaryDirectoryProvider()).absolute;
    await _requireDirectory(root);
    final directory = await root.createTemp('cvt_public_space_');
    try {
      final token = ToolboxPublicShareFileNames.randomOpaqueToken();
      // The untrusted remote name remains metadata only. An opaque extension
      // prevents the OS from associating temporary content with an executable
      // or document handler while it is being validated.
      final file = File(path.join(directory.path, '$token.blob'));
      await file.create(exclusive: true);
      return ToolboxPublicSpaceDownloadTempLease(
        directory: directory,
        file: file,
      );
    } on Object {
      try {
        await directory.delete(recursive: true);
      } on Object {
        // The just-created task directory contains no adopted user data.
      }
      rethrow;
    }
  }

  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    cancellationToken.throwIfCancelled();
    final source = File(download.path).absolute;
    await _validateSource(source, download.sizeBytes);
    final File target;
    if (requiresExplicitSavePath) {
      target = await _selectedTarget(selectedPath);
      await _copyAtomically(
        source: source,
        expectedBytes: download.sizeBytes,
        expectedDigest: download.sha256,
        target: target,
        cancellationToken: cancellationToken,
      );
    } else {
      final directory = await _mobileDirectory(cancellationToken);
      target = await _copyToUniqueMobileTarget(
        source: source,
        expectedBytes: download.sizeBytes,
        expectedDigest: download.sha256,
        directory: directory,
        fileName: ToolboxPublicShareFileNames.safeDownloadName(
          download.fileName,
        ),
        cancellationToken: cancellationToken,
      );
    }
    return ToolboxPublicSpaceExportResult(
      displayedName: path.basename(target.path),
      path: target.path,
    );
  }

  bool get requiresExplicitSavePath =>
      requireExplicitSavePathOverride ??
      (Platform.isWindows || Platform.isLinux || Platform.isMacOS);

  Future<File> _selectedTarget(String? selectedPath) async {
    final raw = selectedPath?.trim() ?? '';
    if (raw.isEmpty || raw.length > 32768 || !path.isAbsolute(raw)) {
      throw _storageFailure('The selected save path is invalid.');
    }
    final target = File(path.normalize(raw)).absolute;
    await _validateTarget(target);
    return target;
  }

  Future<Directory> _mobileDirectory(
    ToolboxPublicShareCancellationToken cancellationToken,
  ) async {
    final root = (await _documentsDirectoryProvider()).absolute;
    cancellationToken.throwIfCancelled();
    await _requireDirectory(root);
    final directory = Directory(path.join(root.path, 'PublicSpaceDownloads'));
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (type == FileSystemEntityType.notFound) {
      await directory.create();
    } else if (type != FileSystemEntityType.directory) {
      throw _storageFailure('The download directory is invalid.');
    }
    await _requireDirectory(directory);
    return directory;
  }

  Future<File> _copyToUniqueMobileTarget({
    required File source,
    required int expectedBytes,
    required String expectedDigest,
    required Directory directory,
    required String fileName,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    final extension = path.extension(fileName);
    final stem = path.basenameWithoutExtension(fileName);
    final token = ToolboxPublicShareFileNames.randomOpaqueToken();
    final pending = File(path.join(directory.path, '.cvt-$token.pending'));
    await pending.create(exclusive: true);
    try {
      await _copyExact(
        source: source,
        expectedBytes: expectedBytes,
        expectedDigest: expectedDigest,
        pending: pending,
        cancellationToken: cancellationToken,
      );
      for (var index = 0; index < 10000; index++) {
        cancellationToken.throwIfCancelled();
        final suffix = index == 0 ? '' : '-$index';
        final candidate = File(
          path.join(directory.path, '$stem$suffix$extension'),
        );
        try {
          return publishNewFile(pending, candidate);
        } on PathExistsException {
          continue;
        }
      }
      throw _storageFailure('A unique download path cannot be created.');
    } finally {
      await _deleteFileBestEffort(pending);
    }
  }

  Future<void> _copyAtomically({
    required File source,
    required int expectedBytes,
    required String expectedDigest,
    required File target,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    final token = ToolboxPublicShareFileNames.randomOpaqueToken();
    final pending = File('${target.path}.$token.pending');
    final existed = await target.exists();
    final original = existed ? await target.stat() : null;
    await pending.create(exclusive: true);
    try {
      await _copyExact(
        source: source,
        expectedBytes: expectedBytes,
        expectedDigest: expectedDigest,
        pending: pending,
        cancellationToken: cancellationToken,
      );
      await _validateTarget(target);
      cancellationToken.throwIfCancelled();
      if (original == null) {
        publishNewFile(pending, target);
      } else {
        final current = await target.stat();
        if (current.type != FileSystemEntityType.file ||
            current.changed != original.changed ||
            current.modified != original.modified ||
            current.size != original.size) {
          throw _storageFailure('The selected file changed during export.');
        }
        cancellationToken.throwIfCancelled();
        await pending.rename(target.path);
      }
    } finally {
      await _deleteFileBestEffort(pending);
    }
  }

  Future<void> _copyExact({
    required File source,
    required int expectedBytes,
    required String expectedDigest,
    required File pending,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) async {
    final input = await source.open(mode: FileMode.read);
    RandomAccessFile? output;
    final digestSink = PublicSpaceDigestSink();
    final hash = sha256.startChunkedConversion(digestSink);
    var copied = 0;
    try {
      output = await pending.open(mode: FileMode.append);
      while (copied < expectedBytes) {
        cancellationToken.throwIfCancelled();
        final remaining = expectedBytes - copied;
        final chunk = await input.read(
          remaining < 1024 * 1024 ? remaining : 1024 * 1024,
        );
        if (chunk.isEmpty) {
          throw _storageFailure('The temporary download is incomplete.');
        }
        hash.add(chunk);
        await output.writeFrom(chunk);
        copied += chunk.length;
      }
      if ((await input.readByte()) != -1) {
        throw _storageFailure('The temporary download changed before saving.');
      }
      hash.close();
      if (digestSink.value.toString() != expectedDigest) {
        throw _storageFailure(
          'The temporary download content changed before saving.',
        );
      }
      await output.flush();
    } finally {
      try {
        await output?.close();
      } finally {
        await input.close();
      }
    }
    cancellationToken.throwIfCancelled();
    await _validateSource(source, expectedBytes);
    if (await pending.length() != expectedBytes) {
      throw _storageFailure('The saved download is incomplete.');
    }
  }

  static Future<void> _validateSource(File source, int expectedBytes) async {
    final type = await FileSystemEntity.type(source.path, followLinks: false);
    if (type != FileSystemEntityType.file ||
        expectedBytes <= 0 ||
        await source.length() != expectedBytes) {
      throw _storageFailure('The temporary download is unavailable.');
    }
  }

  static Future<void> _validateTarget(File target) async {
    await _requireDirectory(target.parent);
    final type = await FileSystemEntity.type(target.path, followLinks: false);
    if (type != FileSystemEntityType.notFound &&
        type != FileSystemEntityType.file) {
      throw _storageFailure('The selected output is not a regular file.');
    }
  }

  static Future<void> _requireDirectory(Directory directory) async {
    if (await FileSystemEntity.type(directory.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw _storageFailure('The storage directory is invalid.');
    }
  }

  static ToolboxPublicSpaceDownloadException _storageFailure(String message) =>
      ToolboxPublicSpaceDownloadException(
        message,
        kind: ToolboxPublicSpaceDownloadFailureKind.storage,
      );
}

Future<void> _deleteFileBestEffort(File? file) async {
  if (file == null) {
    return;
  }
  try {
    if (await FileSystemEntity.type(file.path, followLinks: false) ==
        FileSystemEntityType.file) {
      await file.delete();
    }
  } on Object {
    // Cleanup remains bounded by local filesystem operations.
  }
}
