import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import 'audio_player_temp_file_system.dart';
import 'audio_player_temp_file_writer.dart';
import 'audio_player_temp_naming.dart';
import 'audio_player_temp_session_manager.dart';

typedef AudioPlayerTempLeaseFactory<TLease> = TLease Function(
  String path,
  Future<void> Function() release,
);

final class AudioPlayerTempStoreRuntime<TLease> {
  AudioPlayerTempStoreRuntime(
    this._leaseFactory, {
    required Future<Directory> Function() temporaryDirectoryProvider,
    Random? secureRandom,
    this.maxBytes = 128 * 1024 * 1024,
    this.maxEntries = 16,
    this.startupGracePeriod = const Duration(minutes: 1),
    FutureOr<void> Function(File leaseFile)? beforeSessionLeaseOpenForTesting,
    FutureOr<void> Function(File partialFile)? beforePartialOpenForTesting,
  }) {
    _validateConfiguration();
    final nameGenerator = AudioPlayerTempNameGenerator(
      secureRandom ?? CryptoNativeRandom(),
    );
    const fileSystem = AudioPlayerTempFileSystem();
    final sessionManager = AudioPlayerTempSessionManager(
      temporaryDirectoryProvider,
      nameGenerator,
      fileSystem,
      startupGracePeriod: startupGracePeriod,
      beforeSessionLeaseOpenForTesting: beforeSessionLeaseOpenForTesting,
    );
    _fileSystem = fileSystem;
    _sessionManager = sessionManager;
    _fileWriter = AudioPlayerTempFileWriter(
      () => sessionManager.sessionDirectory,
      nameGenerator,
      fileSystem,
      beforePartialOpenForTesting: beforePartialOpenForTesting,
    );
  }

  static const int _maxPendingDeletePaths = 64;

  final AudioPlayerTempLeaseFactory<TLease> _leaseFactory;
  final int maxBytes;
  final int maxEntries;
  final Duration startupGracePeriod;
  final AudioPlayerTempExtensionResolver _extensionResolver =
      const AudioPlayerTempExtensionResolver();
  final Map<String, AudioPlayerTempEntry> _entries =
      <String, AudioPlayerTempEntry>{};
  final Set<String> _pendingDeletePaths = <String>{};

  late final AudioPlayerTempFileSystem _fileSystem;
  late final AudioPlayerTempSessionManager _sessionManager;
  late final AudioPlayerTempFileWriter _fileWriter;
  Future<void>? _closeFuture;
  bool _closing = false;
  int _generation = 0;

  Future<void> prepare() => _sessionManager.prepare();

  Future<TLease> acquire(
    Uint8List bytes, {
    String? mimeType,
    String? hintPath,
  }) async {
    if (_closing) {
      throw StateError('Audio preview temporary storage is closing.');
    }
    final generation = _generation;
    _validateSource(bytes);
    await prepare();
    _checkAcquireGeneration(generation);
    await retryPendingDeletes();
    _checkAcquireGeneration(generation);
    await _sessionManager.ensureSession();
    _checkAcquireGeneration(generation);

    final extension = _extensionResolver.resolve(
      bytes: bytes,
      mimeType: mimeType,
      hintPath: hintPath,
    );
    final cacheKey = '${sha256.convert(bytes)}:$extension';
    var entry = _entries[cacheKey];
    if (entry == null) {
      if (_entries.length >= maxEntries) {
        throw FileSystemException(
          'Too many concurrent audio preview temporary files.',
          null,
          OSError('Maximum entries: $maxEntries'),
        );
      }
      entry = AudioPlayerTempEntry(
        cacheKey: cacheKey,
        pathFuture: _fileWriter.write(bytes, extension),
      );
      _entries[cacheKey] = entry;
    }
    entry.referenceCount += 1;
    try {
      entry.path = await entry.pathFuture;
      _checkAcquireGeneration(generation);
      return _leaseFactory(entry.path, () => _release(entry!));
    } catch (error, stackTrace) {
      entry.referenceCount -= 1;
      if (identical(_entries[cacheKey], entry)) {
        _entries.remove(cacheKey);
      }
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<void> retryPendingDeletes() async {
    if (_pendingDeletePaths.isEmpty) {
      return;
    }
    final paths = _pendingDeletePaths.toList(growable: false);
    for (final path in paths) {
      if (await _fileSystem.deleteFileBestEffort(path)) {
        _pendingDeletePaths.remove(path);
      }
    }
  }

  Future<void> close() {
    final existing = _closeFuture;
    if (existing != null) {
      return existing;
    }
    final future = _closeInternal();
    _closeFuture = future;
    return future.whenComplete(() {
      if (identical(_closeFuture, future)) {
        _closeFuture = null;
      }
    });
  }

  Future<void> _closeInternal() async {
    _closing = true;
    _generation += 1;
    try {
      await _sessionManager.settleInitialization();
      final entries = _entries.values.toSet().toList(growable: false);
      _entries.clear();
      for (final entry in entries) {
        if (entry.path.isEmpty) {
          try {
            entry.path = await entry.pathFuture;
          } on Object {
            continue;
          }
        }
        final path = entry.path;
        if (path.isNotEmpty && !await _fileSystem.deleteFileBestEffort(path)) {
          _rememberPendingDelete(path);
        }
      }
      await retryPendingDeletes();
      await _sessionManager.close();
    } finally {
      _closing = false;
    }
  }

  Future<void> _release(AudioPlayerTempEntry entry) async {
    if (entry.referenceCount <= 0) {
      return;
    }
    entry.referenceCount -= 1;
    if (entry.referenceCount > 0) {
      return;
    }
    if (identical(_entries[entry.cacheKey], entry)) {
      _entries.remove(entry.cacheKey);
    }
    final path = entry.path;
    if (path.isNotEmpty && !await _fileSystem.deleteFileBestEffort(path)) {
      _rememberPendingDelete(path);
    }
  }

  void _validateConfiguration() {
    if (maxBytes <= 0) {
      throw ArgumentError.value(maxBytes, 'maxBytes', 'Must be positive.');
    }
    if (maxEntries <= 0 || maxEntries > 64) {
      throw ArgumentError.value(
        maxEntries,
        'maxEntries',
        'Must be between 1 and 64.',
      );
    }
    if (startupGracePeriod.isNegative) {
      throw ArgumentError.value(
        startupGracePeriod,
        'startupGracePeriod',
        'Must not be negative.',
      );
    }
  }

  void _validateSource(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const FileSystemException('Audio preview bytes must not be empty.');
    }
    if (bytes.length > maxBytes) {
      throw FileSystemException(
        'Audio preview exceeds the temporary-file resource limit.',
        null,
        OSError('Maximum bytes: $maxBytes'),
      );
    }
  }

  void _checkAcquireGeneration(int generation) {
    if (_closing || generation != _generation) {
      throw StateError('Audio preview temporary storage was closed.');
    }
  }

  void _rememberPendingDelete(String path) {
    if (_pendingDeletePaths.length < _maxPendingDeletePaths) {
      _pendingDeletePaths.add(path);
    }
  }
}

final class AudioPlayerTempEntry {
  AudioPlayerTempEntry({required this.cacheKey, required this.pathFuture});

  final String cacheKey;
  final Future<String> pathFuture;
  String path = '';
  int referenceCount = 0;
}
