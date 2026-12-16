import 'dart:async';
import 'dart:io';

import 'package:path/path.dart' as path;

import 'password_vault_file_store_contracts.dart';
import 'password_vault_file_store_validation.dart';

import 'package:meta/meta.dart';

@internal
mixin PasswordVaultFileStoreLocking on PasswordVaultFileStoreValidation {
  // POSIX record locks are process-scoped. Serialize each lock path in the
  // isolate as well so two file descriptors in this process cannot release
  // one another's kernel lock.
  static final Map<String, Future<void>> _processLockTails =
      <String, Future<void>>{};
  static final Map<RandomAccessFile, _ProcessLockLease> _processLockLeases =
      <RandomAccessFile, _ProcessLockLease>{};

  Future<ToolboxPasswordVaultFileVersion> inspectTargetVersion(
    File file,
  ) async {
    vaultValidateConfiguration();
    if (!await file.parent.exists() || !await file.exists()) {
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.conflict,
        'Vault target does not exist.',
      );
    }
    final lock = await vaultOpenLock(file);
    try {
      await vaultAcquireLock(lock);
      return await vaultInspectVersionUnlocked(file);
    } finally {
      await vaultReleaseLock(lock);
    }
  }

  Future<RandomAccessFile> vaultOpenLock(File file) async {
    return vaultOpenLockPath('${file.path}.lock');
  }

  Future<RandomAccessFile> vaultOpenDirectoryLock(Directory directory) {
    return vaultOpenLockPath(
      path.join(directory.path, vaultDirectorySidecarLockName),
    );
  }

  Future<RandomAccessFile> vaultOpenLockPath(String lockPath) async {
    RandomAccessFile? handle;
    try {
      final type = await FileSystemEntity.type(lockPath, followLinks: false);
      if (type != FileSystemEntityType.notFound &&
          type != FileSystemEntityType.file) {
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault write lock is unavailable.',
        );
      }
      handle = await File(lockPath).open(mode: FileMode.append);
      if (await FileSystemEntity.type(lockPath, followLinks: false) !=
          FileSystemEntityType.file) {
        await handle.close();
        handle = null;
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault write lock is unavailable.',
        );
      }
      final result = handle;
      handle = null;
      _processLockLeases[result] = _ProcessLockLease(path.normalize(lockPath));
      return result;
    } on ToolboxPasswordVaultFileStoreException {
      rethrow;
    } on Object {
      try {
        await handle?.close();
      } on Object {
        // The stable unavailable error below remains authoritative.
      }
      throw const ToolboxPasswordVaultFileStoreException(
        ToolboxPasswordVaultFileStoreError.unavailable,
        'Vault write lock is unavailable.',
      );
    }
  }

  Future<void> vaultAcquireLock(RandomAccessFile lock) async {
    final lease = _processLockLeases[lock];
    if (lease != null) {
      final previous = _processLockTails[lease.path] ?? Future<void>.value();
      lease.previous = previous;
      _processLockTails[lease.path] = lease.released.future;
      try {
        await previous.timeout(vaultFileLockTimeout);
      } catch (_) {
        _finishProcessLockLease(lease);
        throw const ToolboxPasswordVaultFileStoreException(
          ToolboxPasswordVaultFileStoreError.unavailable,
          'Vault write lock is unavailable.',
        );
      }
    }
    final stopwatch = Stopwatch()..start();
    try {
      while (true) {
        try {
          await lock.lock(FileLock.exclusive);
          if (lease != null) {
            lease.acquired = true;
          }
          return;
        } on FileSystemException {
          if (stopwatch.elapsed >= vaultFileLockTimeout) {
            throw const ToolboxPasswordVaultFileStoreException(
              ToolboxPasswordVaultFileStoreError.unavailable,
              'Vault write lock is unavailable.',
            );
          }
        } on Object {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.unavailable,
            'Vault write lock is unavailable.',
          );
        }

        final remaining = vaultFileLockTimeout - stopwatch.elapsed;
        if (remaining <= Duration.zero) {
          throw const ToolboxPasswordVaultFileStoreException(
            ToolboxPasswordVaultFileStoreError.unavailable,
            'Vault write lock is unavailable.',
          );
        }
        await Future<void>.delayed(
          remaining < vaultFileLockRetryDelay
              ? remaining
              : vaultFileLockRetryDelay,
        );
      }
    } catch (_) {
      if (lease != null) {
        _finishProcessLockLease(lease);
      }
      rethrow;
    }
  }

  Future<void> vaultReleaseLock(RandomAccessFile lock) async {
    try {
      await lock.unlock();
    } on Object {
      // Closing the handle also releases the platform lock.
    }
    try {
      await lock.close();
    } on Object {
      // No additional recovery action is possible here.
    }
    final lease = _processLockLeases.remove(lock);
    if (lease != null) {
      _finishProcessLockLease(lease);
    }
  }

  void _finishProcessLockLease(_ProcessLockLease lease) {
    if (lease.finished) {
      return;
    }
    lease.finished = true;
    if (identical(_processLockTails[lease.path], lease.released.future)) {
      _processLockTails.remove(lease.path);
    }
    lease.released.complete();
  }

  Future<void> vaultFlushFile(File file) async {
    RandomAccessFile? handle;
    try {
      handle = await file.open(mode: FileMode.append);
      await handle.flush();
    } finally {
      await handle?.close();
    }
  }

  /// Persists directory entry updates on platforms where Dart can open the
  /// directory as a file descriptor. Windows does not expose directory fsync
  /// through the Dart IO API, so the fallback is intentionally best effort.
  Future<void> vaultFlushDirectory(Directory directory) async {
    RandomAccessFile? handle;
    try {
      handle = await File(directory.path).open(mode: FileMode.read);
      await handle.flush();
    } on Object {
      // Native secure-file transactions provide the stronger primitive where
      // it is available; desktop fallback must remain usable on Windows.
    } finally {
      try {
        await handle?.close();
      } on Object {
        // Nothing else can improve directory durability here.
      }
    }
  }
}

final class _ProcessLockLease {
  _ProcessLockLease(this.path);

  final String path;
  final Completer<void> released = Completer<void>();
  Future<void>? previous;
  bool acquired = false;
  bool finished = false;
}
