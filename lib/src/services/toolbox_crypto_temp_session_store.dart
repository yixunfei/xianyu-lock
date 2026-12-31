import 'dart:async';
import 'dart:io';
import 'dart:math' as math;
import 'dart:typed_data';

import '../core/security/sensitive_bytes.dart';

import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import 'toolbox_crypto_service.dart';

/// Owns one opaque process session beneath the file-crypto temporary root.
///
/// A held OS file lock prevents a different process from treating this
/// session as crash residue. Locks are advisory on Unix and process-scoped;
/// callers must share one lease per process (the UI does so through a static
/// future). A compromised/root process remains outside this trust boundary.
class ToolboxCryptoTempSessionLease {
  ToolboxCryptoTempSessionLease._({
    required this.root,
    required this.directory,
    required this.markerModified,
    required this._leaseHandle,
  });

  final DateTime markerModified;
  final Directory root;
  final Directory directory;
  RandomAccessFile? _leaseHandle;
  static final math.Random _secureRandom = CryptoNativeRandom();

  bool get isDisposed => _leaseHandle == null;

  Future<bool> isAvailable() async {
    if (isDisposed) return false;
    final marker = File(path.join(directory.path, '.lease'));
    try {
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
              FileSystemEntityType.directory ||
          !path.equals(
            await directory.resolveSymbolicLinks(),
            directory.absolute.path,
          ) ||
          await FileSystemEntity.type(marker.path, followLinks: false) !=
              FileSystemEntityType.file) {
        return false;
      }
      final stat = await marker.stat();
      return !isDisposed && stat.size == 1 && stat.modified == markerModified;
    } on FileSystemException {
      return false;
    }
  }

  Future<String> newOpaqueTarget() async {
    if (!await isAvailable()) {
      throw const ToolboxCryptoException('Output directory is invalid.');
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final candidate = File(
        path.join(directory.path, '${_randomToken()}.blob'),
      );
      if (await FileSystemEntity.type(candidate.path, followLinks: false) ==
          FileSystemEntityType.notFound) {
        return candidate.absolute.path;
      }
    }
    throw const ToolboxCryptoException('Output file cannot be created.');
  }

  Future<void> deleteOwnedFile(String? filePath) async {
    final value = filePath?.trim();
    if (value == null || value.isEmpty || isDisposed) {
      return;
    }
    final file = File(value).absolute;
    final ownedRoot = directory.absolute.path;
    if (!path.isWithin(ownedRoot, file.path)) {
      return;
    }
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type == FileSystemEntityType.link) {
      try {
        await Link(file.path).delete();
      } on FileSystemException {
        throw const ToolboxCryptoException(
          'Temporary output could not be removed safely.',
        );
      }
      return;
    }
    if (type != FileSystemEntityType.file) {
      return;
    }
    try {
      await file.delete();
    } on FileSystemException {
      // Never fall back to reopening and overwriting a path that failed to
      // unlink. Besides being unable to prove physical erasure on flash/CoW,
      // that pattern creates a new check-to-open race where a hostile
      // filesystem can replace the app-owned leaf with a symlink, hard link,
      // or different inode. Leaving the opaque residue for bounded crash
      // cleanup is safer than risking mutation of an unrelated file.
      throw const ToolboxCryptoException(
        'Temporary output could not be removed safely.',
      );
    }
  }

  Future<void> dispose({bool deleteSession = true}) async {
    final handle = _leaseHandle;
    if (handle == null) {
      return;
    }
    _leaseHandle = null;
    try {
      await handle.unlock();
    } on Object {
      // Closing the descriptor still releases the OS lock.
    }
    await handle.close();
    ToolboxCryptoTempSessionStore._active.remove(directory.path);
    if (deleteSession) {
      await ToolboxCryptoTempSessionStore._deleteSessionDirectory(directory);
    }
  }

  static String _randomToken() {
    final bytes = Uint8List(16);
    try {
      for (var index = 0; index < bytes.length; index += 1) {
        bytes[index] = _secureRandom.nextInt(256);
      }
      return bytes.map((byte) => byte.toRadixString(16).padLeft(2, '0')).join();
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }
}

class ToolboxCryptoTempSessionStore {
  const ToolboxCryptoTempSessionStore();

  static final _active = <String>{};
  static const int maxRecoverySessionsPerOpen = 256;
  static final RegExp _sessionName = RegExp(r'^[0-9a-f]{32}$');

  Future<ToolboxCryptoTempSessionLease> open(
    Directory root, {
    FutureOr<void> Function(File leaseFile)? beforeLeaseOpenForTesting,
  }) async {
    final absoluteRoot = root.absolute;
    if (!await absoluteRoot.exists()) {
      await absoluteRoot.create(recursive: true);
    }
    if (await FileSystemEntity.type(absoluteRoot.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      throw const ToolboxCryptoException('Output directory is invalid.');
    }
    await _cleanupCrashedSessions(absoluteRoot);

    for (var attempt = 0; attempt < 8; attempt += 1) {
      final token = ToolboxCryptoTempSessionLease._randomToken();
      final directory = Directory(path.join(absoluteRoot.path, token));
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        continue;
      }
      await directory.create();
      if (await FileSystemEntity.type(directory.path, followLinks: false) !=
          FileSystemEntityType.directory) {
        continue;
      }
      _active.add(directory.path);
      final leaseFile = File(path.join(directory.path, '.lease'));
      RandomAccessFile? handle;
      var leaseCreated = false;
      try {
        await leaseFile.create(exclusive: true);
        leaseCreated = true;
        if (await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await leaseFile.length() != 0) {
          throw const ToolboxCryptoException('Output directory is invalid.');
        }
        await beforeLeaseOpenForTesting?.call(leaseFile);
        // Append is deliberately non-truncating. A raced symlink or non-empty
        // victim is rejected by the handle/path checks before the marker byte
        // is written.
        handle = await leaseFile.open(mode: FileMode.append);
        if (await handle.length() != 0 ||
            await handle.position() != 0 ||
            await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await leaseFile.length() != 0) {
          throw const ToolboxCryptoException('Output directory is invalid.');
        }
        await handle.lock(FileLock.exclusive);
        await handle.writeByte(1);
        await handle.flush();
        if (await handle.length() != 1 ||
            await handle.position() != 1 ||
            await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await leaseFile.length() != 1) {
          throw const ToolboxCryptoException('Output directory is invalid.');
        }
        return ToolboxCryptoTempSessionLease._(
          root: absoluteRoot,
          directory: directory,
          markerModified: (await leaseFile.stat()).modified,
          leaseHandle: handle,
        );
      } catch (error, stackTrace) {
        _active.remove(directory.path);
        await _closeQuietly(handle);
        if (leaseCreated) {
          await _deleteRejectedNewSession(
            directory: directory,
            leaseFile: leaseFile,
          );
        }
        if (!leaseCreated && error is FileSystemException) {
          continue;
        }
        Error.throwWithStackTrace(error, stackTrace);
      }
    }
    throw const ToolboxCryptoException('Output directory is invalid.');
  }

  Future<void> _cleanupCrashedSessions(Directory root) async {
    var inspected = 0;
    await for (final entity in root.list(followLinks: false)) {
      if (inspected >= maxRecoverySessionsPerOpen) {
        break;
      }
      inspected += 1;
      if (_active.contains(entity.path) ||
          entity is! Directory ||
          !_sessionName.hasMatch(path.basename(entity.path)) ||
          await FileSystemEntity.type(entity.path, followLinks: false) !=
              FileSystemEntityType.directory) {
        continue;
      }
      final leaseFile = File(path.join(entity.path, '.lease'));
      final leaseType = await FileSystemEntity.type(
        leaseFile.path,
        followLinks: false,
      );
      try {
        if (leaseType != FileSystemEntityType.file ||
            await leaseFile.length() != 1) {
          // A different process may still be between mkdir, create and lock.
          final stat = await entity.stat();
          if (DateTime.now().difference(stat.modified) <
                  const Duration(minutes: 5) ||
              await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                  leaseType ||
              (leaseType == FileSystemEntityType.file &&
                  await leaseFile.length() == 1)) {
            continue;
          }
          await _deleteSessionDirectory(entity);
          continue;
        }
      } on FileSystemException {
        continue;
      }
      RandomAccessFile? handle;
      var acquired = false;
      try {
        handle = await leaseFile.open(mode: FileMode.append);
        if (await handle.length() != 1 ||
            await handle.position() != 1 ||
            await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await leaseFile.length() != 1) {
          throw const ToolboxCryptoException('Output directory is invalid.');
        }
        await handle.lock(FileLock.exclusive);
        if (await handle.length() != 1 ||
            await FileSystemEntity.type(leaseFile.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await leaseFile.length() != 1) {
          throw const ToolboxCryptoException('Output directory is invalid.');
        }
        acquired = true;
      } on Object {
        // Another process still owns this session.
      } finally {
        if (acquired && handle != null) {
          try {
            await handle.unlock();
          } on Object {
            // Closing still releases the lock.
          }
        }
        await _closeQuietly(handle);
      }
      if (acquired) {
        await _deleteSessionDirectory(entity);
      }
    }
  }

  static Future<void> _deleteSessionDirectory(Directory directory) async {
    try {
      final type = await FileSystemEntity.type(
        directory.path,
        followLinks: false,
      );
      if (type == FileSystemEntityType.link) {
        await Link(directory.path).delete();
      } else if (type == FileSystemEntityType.directory) {
        // Session names and contents are app-owned and opaque. Fast unlink is
        // deliberate: flash/CoW makes physical overwrite unverifiable, while
        // long random overwrite expands the plaintext exposure/thermal window.
        await directory.delete(recursive: true);
      }
    } on Object {
      // Crash recovery is best-effort and retried on the next open.
    }
  }

  static Future<void> _deleteRejectedNewSession({
    required Directory directory,
    required File leaseFile,
  }) async {
    try {
      final leaseType = await FileSystemEntity.type(
        leaseFile.path,
        followLinks: false,
      );
      if (leaseType == FileSystemEntityType.link) {
        await Link(leaseFile.path).delete();
      } else if (leaseType == FileSystemEntityType.file) {
        await leaseFile.delete();
      }
    } on Object {
      // Preserve the primary create/open failure.
    }
    try {
      final directoryType = await FileSystemEntity.type(
        directory.path,
        followLinks: false,
      );
      if (directoryType == FileSystemEntityType.link) {
        await Link(directory.path).delete();
      } else if (directoryType == FileSystemEntityType.directory) {
        // A rejected brand-new session owns no payload files. Non-recursive
        // deletion avoids erasing attacker-injected directory contents.
        await directory.delete();
      }
    } on Object {
      // Bounded crash cleanup will revisit any opaque residue.
    }
  }

  static Future<void> _closeQuietly(RandomAccessFile? handle) async {
    if (handle == null) {
      return;
    }
    try {
      await handle.close();
    } on Object {
      // Preserve the primary lock/cleanup result.
    }
  }
}
