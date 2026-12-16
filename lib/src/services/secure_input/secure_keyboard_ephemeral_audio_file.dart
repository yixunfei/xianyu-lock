import 'dart:io';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

final class SecureKeyboardEphemeralAudioFile {
  SecureKeyboardEphemeralAudioFile._(
    this.file,
    this.directory,
    this._handle,
    this._wipeBuffer,
  );

  final File file;
  final Directory directory;
  final RandomAccessFile _handle;
  final Uint8List _wipeBuffer;
  Future<void>? _disposeFuture;
  bool _handleClosed = false;
  bool _disposed = false;

  String get path => file.path;

  static bool get requiredForCurrentPlatform =>
      Platform.isIOS ||
      Platform.isMacOS ||
      Platform.isLinux ||
      Platform.isWindows;

  static Future<SecureKeyboardEphemeralAudioFile> create(
    Uint8List bytes, {
    required Directory parentDirectory,
  }) async {
    await _requireDirectory(parentDirectory, 'parent');
    final directory = await parentDirectory.createTemp(
      'cvt_secure_keyboard_audio_',
    );
    final file = File('${directory.path}${Platform.pathSeparator}signal.wav');
    RandomAccessFile? handle;
    try {
      await _requireDirectory(directory, 'ephemeral');
      await file.create(exclusive: true);
      await _requirePathLength(file, 0);
      handle = await file.open(mode: FileMode.write);
      if (await handle.length() != 0) {
        throw StateError('Ephemeral audio handle changed before writing.');
      }
      await handle.writeFrom(bytes);
      await handle.flush();
      if (await handle.length() != bytes.length ||
          await handle.position() != bytes.length) {
        throw StateError(
          'Ephemeral audio handle length changed while writing.',
        );
      }
      await _requirePathLength(file, bytes.length);
      return SecureKeyboardEphemeralAudioFile._(file, directory, handle, bytes);
    } on Object catch (error, stackTrace) {
      await _closeBestEffort(handle);
      await _deleteBestEffort(file, directory);
      Error.throwWithStackTrace(error, stackTrace);
    }
  }

  Future<void> dispose() {
    if (_disposed) {
      return Future<void>.value();
    }
    final pending = _disposeFuture;
    if (pending != null) {
      return pending;
    }
    late final Future<void> guarded;
    guarded = _dispose().whenComplete(() {
      if (identical(_disposeFuture, guarded)) {
        _disposeFuture = null;
      }
    });
    _disposeFuture = guarded;
    return guarded;
  }

  Future<void> _dispose() async {
    Object? failure;
    StackTrace? failureStack;
    try {
      wipeSensitiveBytes(_wipeBuffer);
      if (!_handleClosed) {
        await _wipeFile();
      }
    } on Object catch (error, stackTrace) {
      failure = error;
      failureStack = stackTrace;
    }
    try {
      if (!_handleClosed) {
        await _handle.close();
        _handleClosed = true;
      }
    } on Object catch (error, stackTrace) {
      failure ??= error;
      failureStack ??= stackTrace;
    }
    try {
      await _deleteOwnedPaths(file, directory);
    } on Object catch (error, stackTrace) {
      failure ??= error;
      failureStack ??= stackTrace;
    }
    if (failure != null) {
      Error.throwWithStackTrace(failure, failureStack ?? StackTrace.current);
    }
    _disposed = true;
  }

  Future<void> _wipeFile() async {
    if (await _handle.length() != _wipeBuffer.length) {
      throw StateError('Ephemeral audio file length changed before cleanup.');
    }
    await _handle.setPosition(0);
    await _handle.writeFrom(_wipeBuffer);
    await _handle.flush();
    if (await _handle.length() != _wipeBuffer.length ||
        await _handle.position() != _wipeBuffer.length) {
      throw StateError('Ephemeral audio file length changed during cleanup.');
    }
  }

  static Future<void> _requirePathLength(File file, int expectedLength) async {
    final type = await FileSystemEntity.type(file.path, followLinks: false);
    if (type != FileSystemEntityType.file ||
        await file.length() != expectedLength) {
      throw StateError('Ephemeral audio file path changed unexpectedly.');
    }
  }

  static Future<void> _requireDirectory(
    Directory directory,
    String description,
  ) async {
    final type = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (type != FileSystemEntityType.directory) {
      throw StateError('Ephemeral audio $description path is not a directory.');
    }
  }

  static Future<void> _deleteOwnedPaths(File file, Directory directory) async {
    final fileType = await FileSystemEntity.type(file.path, followLinks: false);
    if (fileType == FileSystemEntityType.file ||
        fileType == FileSystemEntityType.link) {
      await file.delete();
    } else if (fileType != FileSystemEntityType.notFound) {
      throw StateError('Ephemeral audio path is no longer a file.');
    }
    final directoryType = await FileSystemEntity.type(
      directory.path,
      followLinks: false,
    );
    if (directoryType == FileSystemEntityType.directory) {
      await directory.delete();
    } else if (directoryType != FileSystemEntityType.notFound) {
      throw StateError('Ephemeral audio directory changed unexpectedly.');
    }
  }

  static Future<void> _deleteBestEffort(File file, Directory directory) async {
    try {
      await _deleteOwnedPaths(file, directory);
    } on Object {
      // The original creation error remains authoritative.
    }
  }

  static Future<void> _closeBestEffort(RandomAccessFile? handle) async {
    try {
      await handle?.close();
    } on Object {
      // The original creation error remains authoritative.
    }
  }
}
