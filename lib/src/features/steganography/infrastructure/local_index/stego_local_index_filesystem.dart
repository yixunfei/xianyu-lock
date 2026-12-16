import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'stego_local_index_base.dart';
import 'stego_local_index_contracts.dart';
import 'stego_local_index_utilities.dart';

@internal
mixin StegoLocalIndexFilesystem on StegoLocalIndexUtilities {
  void stegoIndexRequireProtectedStoreSupport() {
    if (!stegoIndexProtectedStoreSupported) {
      throw stegoIndexUnavailable();
    }
  }

  Future<Directory?> stegoIndexResolveDirectory({required bool create}) async {
    final applicationSupport =
        await stegoIndexApplicationSupportDirectoryProvider();
    final applicationSupportPath = path.normalize(
      path.absolute(applicationSupport.path),
    );
    final applicationSupportType = await FileSystemEntity.type(
      applicationSupportPath,
      followLinks: false,
    );
    if (applicationSupportType != FileSystemEntityType.directory) {
      throw stegoIndexUnavailable();
    }
    Directory? current = Directory(applicationSupportPath);
    for (final name in const <String>['cipher_vault', 'steganography']) {
      final childPath = path.join(current!.path, name);
      if (!path.isWithin(applicationSupportPath, childPath)) {
        throw stegoIndexUnavailable();
      }
      var type = await FileSystemEntity.type(childPath, followLinks: false);
      if (type == FileSystemEntityType.notFound) {
        if (!create) {
          return null;
        }
        try {
          await Directory(childPath).create();
        } on FileSystemException {
          type = await FileSystemEntity.type(childPath, followLinks: false);
          if (type != FileSystemEntityType.directory) {
            rethrow;
          }
        }
        type = await FileSystemEntity.type(childPath, followLinks: false);
      }
      if (type != FileSystemEntityType.directory) {
        throw stegoIndexUnavailable();
      }
      current = Directory(childPath);
    }
    return current;
  }

  Future<T> stegoIndexWithFileLock<T>(
    Directory directory,
    Future<T> Function() operation,
  ) async {
    final lockFile = File(path.join(directory.path, stegoIndexLockFileName));
    final lockType = await FileSystemEntity.type(
      lockFile.path,
      followLinks: false,
    );
    if (lockType != FileSystemEntityType.notFound &&
        lockType != FileSystemEntityType.file) {
      throw stegoIndexCorrupt();
    }
    final handle = await lockFile.open(mode: FileMode.append);
    var acquired = false;
    try {
      await stegoIndexAcquireFileLock(handle);
      acquired = true;
      if (await handle.length() != 0) {
        throw stegoIndexCorrupt();
      }
      return await operation();
    } finally {
      if (acquired) {
        try {
          await handle.unlock();
        } on Object {
          // Closing the handle below still releases the OS lock.
        }
      }
      await handle.close();
    }
  }

  Future<void> stegoIndexAcquireFileLock(RandomAccessFile handle) async {
    final stopwatch = Stopwatch()..start();
    while (true) {
      try {
        await handle.lock(FileLock.exclusive);
        return;
      } on FileSystemException {
        if (stopwatch.elapsed >= stegoIndexFileLockTimeout) {
          throw stegoIndexUnavailable();
        }
      } on Object {
        throw stegoIndexUnavailable();
      }

      final remaining = stegoIndexFileLockTimeout - stopwatch.elapsed;
      if (remaining <= Duration.zero) {
        throw stegoIndexUnavailable();
      }
      await Future<void>.delayed(
        remaining < stegoIndexFileLockRetryDelay
            ? remaining
            : stegoIndexFileLockRetryDelay,
      );
    }
  }

  Future<File> stegoIndexNewPendingFile(
    Directory directory, {
    required String kind,
  }) async {
    for (var attempt = 0; attempt < 8; attempt++) {
      final suffix = stegoIndexHex(stegoIndexRandomBytes(16));
      final file = File(
        path.join(directory.path, '.cvt-stego-$kind-$suffix.pending'),
      );
      if (await FileSystemEntity.type(file.path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return file;
      }
    }
    throw const ToolboxStegoLocalIndexException(
      ToolboxStegoLocalIndexError.unavailable,
      'Could not allocate a local recognition transaction file.',
    );
  }

  Future<void> stegoIndexWriteExclusive(File file, Uint8List bytes) async {
    if (bytes.isEmpty || bytes.length > stegoIndexMaxFileBytes) {
      throw stegoIndexWriteFailed();
    }
    await file.create(exclusive: true);
    await Future<void>.sync(() => beforePendingOpenForTesting?.call(file));
    // Append is deliberately non-truncating so a raced link target cannot be
    // truncated before the path and handle identity checks complete.
    final handle = await file.open(mode: FileMode.append);
    try {
      if (await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await file.length() != 0 ||
          await handle.length() != 0 ||
          await handle.position() != 0) {
        throw stegoIndexWriteFailed();
      }
      await handle.writeFrom(bytes);
      await handle.flush();
      if (await handle.length() != bytes.length ||
          await handle.position() != bytes.length ||
          await FileSystemEntity.type(file.path, followLinks: false) !=
              FileSystemEntityType.file ||
          await file.length() != bytes.length) {
        throw stegoIndexWriteFailed();
      }
    } finally {
      await handle.close();
    }
  }

  Future<Uint8List> stegoIndexReadBounded(File file) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type != FileSystemEntityType.file) {
      throw stegoIndexCorrupt();
    }
    final handle = await file.open(mode: FileMode.read);
    Uint8List? output;
    try {
      final length = await handle.length();
      if (length <= 0 || length > stegoIndexMaxFileBytes) {
        throw stegoIndexCorrupt();
      }
      output = Uint8List(length);
      var offset = 0;
      while (offset < output.length) {
        final read = await handle.readInto(output, offset, output.length);
        if (read <= 0) {
          throw stegoIndexCorrupt();
        }
        offset += read;
      }
      if (await handle.length() != length) {
        throw stegoIndexCorrupt();
      }
      final result = output;
      output = null;
      return result;
    } finally {
      stegoIndexWipe(output);
      await handle.close();
    }
  }

  Future<void> stegoIndexCleanupPending(Directory directory) async {
    final entities = await stegoIndexBoundedDirectoryEntries(directory);
    final pending = <File>[];
    for (final entity in entities) {
      if (!stegoIndexPendingNamePattern.hasMatch(path.basename(entity.path))) {
        continue;
      }
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type != FileSystemEntityType.file) {
        throw stegoIndexCorrupt();
      }
      pending.add(File(entity.path));
      if (pending.length > stegoIndexMaxPendingFiles) {
        throw const ToolboxStegoLocalIndexException(
          ToolboxStegoLocalIndexError.resourceLimit,
          'Too many local recognition transaction files exist.',
        );
      }
    }
    for (final file in pending) {
      await file.delete();
    }
  }

  Future<List<FileSystemEntity>> stegoIndexBoundedDirectoryEntries(
    Directory directory,
  ) async {
    final entries = <FileSystemEntity>[];
    await for (final entity in directory.list(followLinks: false)) {
      entries.add(entity);
      if (entries.length > stegoIndexMaxDirectoryEntries) {
        throw const ToolboxStegoLocalIndexException(
          ToolboxStegoLocalIndexError.resourceLimit,
          'Local recognition directory exceeds its traversal budget.',
        );
      }
    }
    return entries;
  }

  Future<bool> stegoIndexHasIndexArtifacts(Directory directory) async {
    for (final name in const <String>[
      stegoIndexSlotAFileName,
      stegoIndexSlotBFileName,
    ]) {
      if (await FileSystemEntity.type(
            path.join(directory.path, name),
            followLinks: false,
          ) !=
          FileSystemEntityType.notFound) {
        return true;
      }
    }
    return false;
  }

  Future<bool> stegoIndexHasSlot(Directory directory) async {
    for (var slot = 0; slot < 2; slot++) {
      if (await FileSystemEntity.type(
            stegoIndexSlotFile(directory, slot).path,
            followLinks: false,
          ) !=
          FileSystemEntityType.notFound) {
        return true;
      }
    }
    return false;
  }

  Future<void> stegoIndexDeleteCanonicalEntity(FileSystemEntity entity) async {
    final type = await FileSystemEntity.type(entity.path, followLinks: false);
    if (type == FileSystemEntityType.file) {
      await File(entity.path).delete();
    } else if (type == FileSystemEntityType.link) {
      await Link(entity.path).delete();
    } else if (type != FileSystemEntityType.notFound) {
      throw stegoIndexCorrupt();
    }
  }

  Future<void> stegoIndexDeleteRegularFileBestEffort(File file) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) {
        await file.delete();
      } else if (type == FileSystemEntityType.link) {
        await Link(file.path).delete();
      }
    } on Object {
      // The next bounded startup cleanup retries canonical pending files.
    }
  }
}
