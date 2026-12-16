import 'dart:io';
import 'dart:math' as math;

import 'package:path/path.dart' as path;

import '../domain/asymmetric_key_repository_models.dart';

const String _repositoryLockFileName = '.repository.lock';
const Duration _repositoryLockTimeout = Duration(minutes: 2);
const Duration _repositoryLockInitialRetry = Duration(milliseconds: 10);
const Duration _repositoryLockMaximumRetry = Duration(milliseconds: 250);
const Set<int> _repositoryLockBusyErrorCodes = <int>{11, 13, 33, 35};

final class AsymmetricKeyRepositoryLock {
  const AsymmetricKeyRepositoryLock({
    required this.repositoryDirectoryProvider,
  });

  final Future<Directory> Function() repositoryDirectoryProvider;

  Future<T> run<T>(Future<T> Function() operation) async {
    final directory = await repositoryDirectoryProvider();
    final lockFile = File(path.join(directory.path, _repositoryLockFileName));
    await _ensureLockFile(lockFile);

    RandomAccessFile? handle;
    var locked = false;
    var operationFailed = false;
    try {
      handle = await lockFile.open(mode: FileMode.append);
      if (await FileSystemEntity.type(lockFile.path, followLinks: false) !=
          FileSystemEntityType.file) {
        throw const ToolboxAsymmetricKeyRepositoryException(
          'Managed key repository lock changed while opening.',
        );
      }
      await _acquire(handle);
      locked = true;
      return await operation();
    } catch (_) {
      operationFailed = true;
      rethrow;
    } finally {
      await _release(
        handle,
        locked: locked,
        preservePrimaryFailure: operationFailed,
      );
    }
  }

  Future<void> _ensureLockFile(File lockFile) async {
    var type = await FileSystemEntity.type(lockFile.path, followLinks: false);
    if (type == FileSystemEntityType.notFound) {
      try {
        await lockFile.create(exclusive: true);
      } on FileSystemException catch (error, stackTrace) {
        type = await FileSystemEntity.type(lockFile.path, followLinks: false);
        if (type != FileSystemEntityType.file) {
          Error.throwWithStackTrace(error, stackTrace);
        }
      }
      type = await FileSystemEntity.type(lockFile.path, followLinks: false);
    }
    if (type != FileSystemEntityType.file) {
      throw const ToolboxAsymmetricKeyRepositoryException(
        'Managed key repository lock is unsafe.',
      );
    }
  }

  Future<void> _acquire(RandomAccessFile handle) async {
    final stopwatch = Stopwatch()..start();
    var retryDelay = _repositoryLockInitialRetry;
    while (true) {
      try {
        await handle.lock(FileLock.exclusive);
        return;
      } on FileSystemException catch (error) {
        final errorCode = error.osError?.errorCode;
        if (!_repositoryLockBusyErrorCodes.contains(errorCode) ||
            stopwatch.elapsed >= _repositoryLockTimeout) {
          throw const ToolboxAsymmetricKeyRepositoryException(
            'Managed key repository is busy.',
          );
        }
        await Future<void>.delayed(retryDelay);
        retryDelay = Duration(
          milliseconds: math.min(
            retryDelay.inMilliseconds * 2,
            _repositoryLockMaximumRetry.inMilliseconds,
          ),
        );
      }
    }
  }

  Future<void> _release(
    RandomAccessFile? handle, {
    required bool locked,
    required bool preservePrimaryFailure,
  }) async {
    if (handle == null) return;
    Object? cleanupFailure;
    StackTrace? cleanupStackTrace;
    if (locked) {
      try {
        await handle.unlock();
      } catch (error, stackTrace) {
        cleanupFailure = error;
        cleanupStackTrace = stackTrace;
      }
    }
    try {
      await handle.close();
    } catch (error, stackTrace) {
      cleanupFailure ??= error;
      cleanupStackTrace ??= stackTrace;
    }
    if (!preservePrimaryFailure && cleanupFailure != null) {
      Error.throwWithStackTrace(cleanupFailure, cleanupStackTrace!);
    }
  }
}
