import 'dart:io';

import 'package:meta/meta.dart';
import 'package:path/path.dart' as path;

import 'authenticator_file_store_contracts.dart';
import 'authenticator_file_store_io.dart';

@internal
mixin AuthenticatorFileStoreLocking on AuthenticatorFileStoreIo {
  Future<T> authFileWithLock<T>(
    File file,
    Future<T> Function() operation,
  ) async {
    final lock = await authFileOpenLock(file);
    try {
      await authFileAcquireLock(lock);
      return await operation();
    } finally {
      await authFileReleaseLock(lock);
    }
  }

  Future<RandomAccessFile> authFileOpenLock(File file) {
    return authFileOpenLockPath('${file.path}.lock');
  }

  Future<RandomAccessFile> authFileOpenDirectoryLock(Directory directory) {
    return authFileOpenLockPath(
      path.join(directory.path, authenticatorDirectorySidecarLockName),
    );
  }

  Future<RandomAccessFile> authFileOpenLockPath(String lockPath) async {
    RandomAccessFile? handle;
    try {
      final type = await FileSystemEntity.type(lockPath, followLinks: false);
      if (type != FileSystemEntityType.notFound &&
          type != FileSystemEntityType.file) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator repository write lock is unavailable.',
        );
      }
      handle = await File(lockPath).open(mode: FileMode.append);
      if (await FileSystemEntity.type(lockPath, followLinks: false) !=
          FileSystemEntityType.file) {
        await handle.close();
        handle = null;
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator repository write lock is unavailable.',
        );
      }
      final result = handle;
      handle = null;
      return result;
    } on ToolboxAuthenticatorRepositoryFileStoreException {
      rethrow;
    } on Object {
      await authFileCloseQuietly(handle);
      throw const ToolboxAuthenticatorRepositoryFileStoreException(
        ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
        'Authenticator repository write lock is unavailable.',
      );
    }
  }

  Future<void> authFileAcquireLock(RandomAccessFile lock) async {
    final stopwatch = Stopwatch()..start();
    while (true) {
      try {
        await lock.lock(FileLock.exclusive);
        return;
      } on FileSystemException {
        if (stopwatch.elapsed >= authenticatorFileLockTimeout) {
          throw const ToolboxAuthenticatorRepositoryFileStoreException(
            ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
            'Authenticator repository write lock is unavailable.',
          );
        }
      } on Object {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator repository write lock is unavailable.',
        );
      }
      final remaining = authenticatorFileLockTimeout - stopwatch.elapsed;
      if (remaining <= Duration.zero) {
        throw const ToolboxAuthenticatorRepositoryFileStoreException(
          ToolboxAuthenticatorRepositoryFileStoreError.unavailable,
          'Authenticator repository write lock is unavailable.',
        );
      }
      await Future<void>.delayed(
        remaining < authenticatorFileLockRetryDelay
            ? remaining
            : authenticatorFileLockRetryDelay,
      );
    }
  }

  Future<void> authFileReleaseLock(RandomAccessFile lock) async {
    try {
      await lock.unlock();
    } on Object {
      // Closing also releases the lock on Windows and Android.
    }
    await authFileCloseQuietly(lock);
  }

  Future<void> authFileFlush(File file) async {
    RandomAccessFile? handle;
    try {
      handle = await file.open(mode: FileMode.append);
      await handle.flush();
    } finally {
      await handle?.close();
    }
  }
}
