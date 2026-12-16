import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:path/path.dart' as p;

import 'audio_player_temp_file_system.dart';
import 'audio_player_temp_naming.dart';

final class AudioPlayerTempSessionManager {
  AudioPlayerTempSessionManager(
    this._temporaryDirectoryProvider,
    this._nameGenerator,
    this._fileSystem, {
    required this.startupGracePeriod,
    this.beforeSessionLeaseOpenForTesting,
  });

  static const String leaseFileName = '.session.lease';
  static const int _randomNameBytes = 16;
  static const int _maxStartupRootEntries = 256;
  static final RegExp _sessionNamePattern = RegExp(
    r'^session_[0-9]+_[0-9a-f]{32}$',
  );

  final Future<Directory> Function() _temporaryDirectoryProvider;
  final AudioPlayerTempNameGenerator _nameGenerator;
  final AudioPlayerTempFileSystem _fileSystem;
  final Duration startupGracePeriod;
  final FutureOr<void> Function(File leaseFile)?
  beforeSessionLeaseOpenForTesting;

  Future<void>? _prepareFuture;
  Future<void>? _sessionFuture;
  Directory? _rootDirectory;
  Directory? _sessionDirectory;
  RandomAccessFile? _sessionLeaseFile;

  Directory? get sessionDirectory => _sessionDirectory;

  Future<void> prepare() {
    final existing = _prepareFuture;
    if (existing != null) {
      return existing;
    }
    final future = _prepareRootAndCleanAbandonedSessions();
    _prepareFuture = future;
    return future.catchError((Object error, StackTrace stackTrace) {
      _prepareFuture = null;
      Error.throwWithStackTrace(error, stackTrace);
    });
  }

  Future<void> ensureSession() {
    if (_sessionDirectory != null && _sessionLeaseFile != null) {
      return Future<void>.value();
    }
    final existing = _sessionFuture;
    if (existing != null) {
      return existing;
    }
    final future = _createSession();
    _sessionFuture = future;
    return future.whenComplete(() {
      if (identical(_sessionFuture, future)) {
        _sessionFuture = null;
      }
    });
  }

  Future<void> close() async {
    await settleInitialization();
    await _closeSessionLease();
    final session = _sessionDirectory;
    _sessionDirectory = null;
    if (session != null) {
      await _fileSystem.deleteDirectoryBestEffort(session);
    }
    await _fileSystem.deleteRootIfEmptyBestEffort(_rootDirectory);
    _prepareFuture = null;
    _sessionFuture = null;
    _rootDirectory = null;
  }

  Future<void> settleInitialization() async {
    await _settle(_prepareFuture);
    await _settle(_sessionFuture);
  }

  Future<void> _settle(Future<void>? future) async {
    if (future == null) {
      return;
    }
    try {
      await future;
    } on Object {
      // Initializers clean up their own incomplete artifacts.
    }
  }

  Future<void> _prepareRootAndCleanAbandonedSessions() async {
    final temporaryDirectory = await _temporaryDirectoryProvider();
    final root = Directory(
      p.join(temporaryDirectory.path, audioPlayerTempRootDirectoryName),
    ).absolute;
    await _fileSystem.createOrValidatePrivateDirectory(root);
    _rootDirectory = root;
    await _cleanAbandonedSessions(root);
  }

  Future<void> _createSession() async {
    final root = _rootDirectory;
    if (root == null) {
      throw const FileSystemException(
        'Audio preview temporary root is unavailable.',
      );
    }
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final name =
          'session_${pid}_${_nameGenerator.randomHex(_randomNameBytes)}';
      final session = Directory(p.join(root.path, name));
      try {
        if (await _createSessionCandidate(session)) {
          return;
        }
      } catch (error, stackTrace) {
        if (attempt == 7) {
          Error.throwWithStackTrace(error, stackTrace);
        }
      }
    }
    throw const FileSystemException(
      'Unable to allocate an audio preview temporary session.',
    );
  }

  Future<bool> _createSessionCandidate(Directory session) async {
    final existingType = await FileSystemEntity.type(
      session.path,
      followLinks: false,
    );
    if (existingType != FileSystemEntityType.notFound) {
      return false;
    }
    final leaseFile = File(p.join(session.path, leaseFileName));
    try {
      await session.create();
      await _fileSystem.verifyRealDirectory(
        session,
        'Audio preview temporary session is not a real directory.',
      );
      await leaseFile.create(exclusive: true);
      await _fileSystem.verifyRegularFilePathLength(
        leaseFile,
        expectedLength: 0,
        failureMessage:
            'Audio preview session lease creation verification failed.',
      );
      final beforeOpen = beforeSessionLeaseOpenForTesting;
      if (beforeOpen != null) {
        await beforeOpen(leaseFile);
      }
      final handle = await _openAndLockLease(leaseFile);
      _sessionDirectory = session;
      _sessionLeaseFile = handle;
      return true;
    } catch (error, stackTrace) {
      await _fileSystem.deleteDirectoryBestEffort(session);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<RandomAccessFile> _openAndLockLease(File leaseFile) async {
    RandomAccessFile? handle;
    try {
      // Append is non-truncating if the path was replaced by a victim.
      handle = await leaseFile.open(mode: FileMode.append);
      await _fileSystem.verifyHandleLengthAndPosition(
        handle,
        expectedLength: 0,
        path: leaseFile.path,
        failureMessage: 'Audio preview session lease open verification failed.',
      );
      await _fileSystem.verifyRegularFilePathLength(
        leaseFile,
        expectedLength: 0,
        failureMessage: 'Audio preview session lease path verification failed.',
      );
      final leaseBytes = utf8.encode('cipher-vault-audio-preview-v1\n$pid\n');
      await handle.writeFrom(leaseBytes);
      await handle.flush();
      await _fileSystem.verifyHandleLengthAndPosition(
        handle,
        expectedLength: leaseBytes.length,
        path: leaseFile.path,
        failureMessage:
            'Audio preview session lease write verification failed.',
      );
      await _fileSystem.verifyRegularFilePathLength(
        leaseFile,
        expectedLength: leaseBytes.length,
        failureMessage: 'Audio preview session lease path verification failed.',
      );
      await handle.lock(FileLock.exclusive);
      await _fileSystem.verifyRegularFilePathLength(
        leaseFile,
        expectedLength: leaseBytes.length,
        failureMessage: 'Audio preview session lease lock verification failed.',
      );
      return handle;
    } catch (error, stackTrace) {
      if (handle != null) {
        await _fileSystem.closeHandleBestEffort(handle);
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<void> _cleanAbandonedSessions(Directory root) async {
    final now = DateTime.now();
    var inspectedEntries = 0;
    await for (final entity in root.list(followLinks: false)) {
      inspectedEntries += 1;
      if (inspectedEntries > _maxStartupRootEntries) {
        return;
      }
      final type = await FileSystemEntity.type(entity.path, followLinks: false);
      if (type != FileSystemEntityType.directory ||
          !_sessionNamePattern.hasMatch(p.basename(entity.path))) {
        continue;
      }
      final session = Directory(entity.path);
      if (!await _isOutsideStartupGracePeriod(session, now)) {
        continue;
      }
      final leasePath = p.join(session.path, leaseFileName);
      final leaseType = await FileSystemEntity.type(
        leasePath,
        followLinks: false,
      );
      if (leaseType != FileSystemEntityType.file) {
        await _fileSystem.deleteDirectoryBestEffort(session);
        continue;
      }
      if (await _canLockAbandonedLease(leasePath)) {
        await _fileSystem.deleteDirectoryBestEffort(session);
      }
    }
  }

  Future<bool> _isOutsideStartupGracePeriod(
    Directory session,
    DateTime now,
  ) async {
    try {
      final stat = await session.stat();
      return now.difference(stat.modified).abs() >= startupGracePeriod;
    } on FileSystemException {
      return false;
    }
  }

  Future<bool> _canLockAbandonedLease(String leasePath) async {
    RandomAccessFile? handle;
    var ownsLock = false;
    try {
      handle = await File(leasePath).open(mode: FileMode.append);
      await handle.lock(FileLock.exclusive);
      ownsLock = true;
      return true;
    } on FileSystemException {
      return false;
    } finally {
      if (handle != null) {
        if (ownsLock) {
          try {
            await handle.unlock();
          } on FileSystemException {
            // Closing below remains sufficient for best-effort recovery.
          }
        }
        await _fileSystem.closeHandleBestEffort(handle);
      }
    }
  }

  Future<void> _closeSessionLease() async {
    final handle = _sessionLeaseFile;
    _sessionLeaseFile = null;
    if (handle == null) {
      return;
    }
    try {
      await handle.unlock();
    } on FileSystemException {
      // Closing still releases the operating-system handle.
    }
    await _fileSystem.closeHandleBestEffort(handle);
  }
}
