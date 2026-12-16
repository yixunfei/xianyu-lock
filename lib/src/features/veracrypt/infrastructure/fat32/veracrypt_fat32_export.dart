import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../../../../core/io/publish_new_file.dart';
import '../../../../services/veracrypt_native/veracrypt_native_crypto_ffi.dart'
    show VeraCryptNativeBuffer;
import '../creation/veracrypt_create_file_native.dart';
import '../service/veracrypt_contracts.dart'
    show ToolboxVeraCryptCancellationToken;

final class VeraCryptExportConflict extends StateError {
  VeraCryptExportConflict()
    : super('VeraCrypt export destination already exists');
}

class ToolboxVeraCryptFat32ExportTransaction {
  static final RegExp _canonicalPendingName = RegExp(
    r'^\.cvt-veracrypt-export-[0-9a-f]{32}\.pending$',
  );

  ToolboxVeraCryptFat32ExportTransaction._({
    required this.destination,
    required this._pending,
    this._writer,
    this._native,
  });

  final File destination;
  final File _pending;
  RandomAccessFile? _writer;
  VeraCryptCreateFileNative? _native;
  int _nativeLength = 0;
  bool _committed = false;

  @visibleForTesting
  String get pendingPathForTesting => _pending.path;

  static Future<Directory> _stagingParent(
    File destination,
    Directory? appOwnedStaging,
  ) async {
    final parent = appOwnedStaging ?? destination.parent;
    if (appOwnedStaging != null &&
        (Platform.isWindows ||
            Platform.isLinux ||
            await FileSystemEntity.type(parent.path, followLinks: false) !=
                FileSystemEntityType.directory)) {
      throw StateError('Invalid private export staging directory');
    }
    return parent;
  }

  static Future<ToolboxVeraCryptFat32ExportTransaction> begin({
    required File destination,
    Directory? appOwnedStaging,
    FutureOr<void> Function(File pending)? beforePendingOpenForTesting,
  }) async {
    if (await FileSystemEntity.type(destination.path, followLinks: false) !=
        FileSystemEntityType.notFound) {
      throw VeraCryptExportConflict();
    }
    final parent = await _stagingParent(destination, appOwnedStaging);
    final random = CryptoNativeRandom();
    for (var attempt = 0; attempt < 8; attempt += 1) {
      final suffix = List<String>.generate(
        16,
        (_) => random.nextInt(256).toRadixString(16).padLeft(2, '0'),
        growable: false,
      ).join();
      final pending = File(
        '${parent.path}${Platform.pathSeparator}'
        '.cvt-veracrypt-export-$suffix.pending',
      );
      if (Platform.isWindows || Platform.isLinux) {
        // A test can race the leaf before the exclusive native create. Never
        // clean up a name created by someone else.
        if (beforePendingOpenForTesting != null) {
          await pending.create(exclusive: true);
          await beforePendingOpenForTesting(pending);
          if (await FileSystemEntity.type(pending.path, followLinks: false) !=
              FileSystemEntityType.file) {
            await _deleteRegularFileBestEffort(pending);
            throw StateError('VeraCrypt export pending file changed');
          }
          await pending.delete();
        }
        final handle = VeraCryptCreateFileNative.open(
          pending.absolute.path,
          destination.absolute.path,
          ephemeral: true,
        );
        return ToolboxVeraCryptFat32ExportTransaction._(
          destination: destination,
          pending: pending,
          native: handle,
        );
      }
      try {
        await pending.create(exclusive: true);
      } on PathExistsException {
        continue;
      }
      RandomAccessFile? writer;
      try {
        if (await FileSystemEntity.type(pending.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await pending.length() != 0) {
          throw StateError('VeraCrypt export pending file changed');
        }
        await beforePendingOpenForTesting?.call(pending);
        // Append is deliberately non-truncating. A hostile writable directory
        // may replace the exclusively-created leaf before this path-based open;
        // preserving a non-empty victim lets the checks below reject it before
        // the first plaintext byte is written.
        writer = await pending.open(mode: FileMode.append);
        if (await writer.length() != 0 ||
            await writer.position() != 0 ||
            await FileSystemEntity.type(pending.path, followLinks: false) !=
                FileSystemEntityType.file ||
            await pending.length() != 0) {
          throw StateError('VeraCrypt export pending file changed');
        }
        final transaction = ToolboxVeraCryptFat32ExportTransaction._(
          destination: destination,
          pending: pending,
          writer: writer,
        );
        if (await FileSystemEntity.type(destination.path, followLinks: false) !=
            FileSystemEntityType.notFound) {
          await transaction.abort();
          throw VeraCryptExportConflict();
        }
        return transaction;
      } on Object {
        if (writer != null) {
          try {
            await writer.close();
          } on Object {
            // Best-effort cleanup continues below.
          }
        }
        await _deleteRegularFileBestEffort(pending);
        rethrow;
      }
    }
    throw StateError(
      'could not allocate a unique VeraCrypt export transaction',
    );
  }

  /// Deletes only stale regular files using this class's canonical random
  /// pending name. Callers must scope [directory] to an app-owned export
  /// directory; arbitrary user-selected desktop directories are intentionally
  /// not scanned.
  static Future<int> cleanupStalePendingExports({
    required Directory directory,
    Duration minimumAge = const Duration(hours: 1),
  }) async {
    if (minimumAge.isNegative) {
      throw ArgumentError.value(
        minimumAge,
        'minimumAge',
        'must be non-negative',
      );
    }
    if (await FileSystemEntity.type(directory.path, followLinks: false) !=
        FileSystemEntityType.directory) {
      return 0;
    }
    final cutoff = DateTime.now().toUtc().subtract(minimumAge);
    var deleted = 0;
    await for (final entity in directory.list(followLinks: false)) {
      final normalizedPath = entity.path.replaceAll('\\', '/');
      final name = normalizedPath.substring(
        normalizedPath.lastIndexOf('/') + 1,
      );
      if (!_canonicalPendingName.hasMatch(name)) {
        continue;
      }
      try {
        if (await FileSystemEntity.type(entity.path, followLinks: false) !=
            FileSystemEntityType.file) {
          continue;
        }
        final file = File(entity.path);
        final stat = await file.stat();
        if (stat.modified.toUtc().isAfter(cutoff)) {
          continue;
        }
        await file.delete();
        deleted += 1;
      } on Object {
        // Best effort: never broaden matching or follow links after failure.
      }
    }
    return deleted;
  }

  Future<void> writeChunk(Uint8List chunk) async {
    final native = _native;
    if (native != null) {
      final buffer = VeraCryptNativeBuffer(chunk.length);
      try {
        buffer.bytes.setAll(0, chunk);
        await native.writeAsync(buffer);
        _nativeLength += chunk.length;
      } finally {
        buffer.dispose();
      }
      return;
    }
    final writer = _writer;
    if (_committed || writer == null) {
      throw StateError('VeraCrypt export transaction is closed');
    }
    await writer.writeFrom(chunk);
  }

  Future<void> commit({
    required int expectedLength,
    ToolboxVeraCryptCancellationToken? cancellationToken,
  }) async {
    final native = _native;
    if (native != null) {
      try {
        cancellationToken?.throwIfCancelled();
        if (_nativeLength != expectedLength) {
          throw StateError('VeraCrypt export transaction length mismatch');
        }
        if (await FileSystemEntity.type(destination.path, followLinks: false) !=
            FileSystemEntityType.notFound) {
          throw VeraCryptExportConflict();
        }
        cancellationToken?.throwIfCancelled();
        await native.sealAsync(expectedLength);
        cancellationToken?.throwIfCancelled();
        await native.publishAsync(expectedLength);
        _committed = true;
      } finally {
        _native = null;
        native.close();
      }
      return;
    }
    final writer = _writer;
    if (_committed || writer == null) {
      throw StateError('VeraCrypt export transaction is closed');
    }
    if (expectedLength < 0) {
      throw ArgumentError.value(
        expectedLength,
        'expectedLength',
        'must be non-negative',
      );
    }
    try {
      cancellationToken?.throwIfCancelled();
      await writer.flush();
      final actualLength = await writer.length();
      final actualPosition = await writer.position();
      final pendingType = await FileSystemEntity.type(
        _pending.path,
        followLinks: false,
      );
      final pendingPathLength = pendingType == FileSystemEntityType.file
          ? await _pending.length()
          : -1;
      await writer.close();
      _writer = null;
      cancellationToken?.throwIfCancelled();
      if (actualLength != expectedLength ||
          actualPosition != expectedLength ||
          pendingType != FileSystemEntityType.file ||
          pendingPathLength != expectedLength) {
        throw StateError('VeraCrypt export transaction length mismatch');
      }
      if (await FileSystemEntity.type(destination.path, followLinks: false) !=
          FileSystemEntityType.notFound) {
        throw VeraCryptExportConflict();
      }
      cancellationToken?.throwIfCancelled();
      publishNewFile(_pending, destination);
      _committed = true;
    } on Object {
      await abort();
      rethrow;
    }
  }

  Future<void> abort() async {
    if (Platform.isWindows || Platform.isLinux) {
      final native = _native;
      _native = null;
      native?.close();
      return;
    }
    if (_committed) {
      return;
    }
    final writer = _writer;
    _writer = null;
    if (writer != null) {
      try {
        await writer.close();
      } on Object {
        // Continue with best-effort pending cleanup.
      }
    }
    await _deleteRegularFileBestEffort(_pending);
  }

  static Future<void> _deleteRegularFileBestEffort(File file) async {
    try {
      final type = await FileSystemEntity.type(file.path, followLinks: false);
      if (type == FileSystemEntityType.file) {
        await file.delete();
      } else if (type == FileSystemEntityType.link) {
        // Delete only the pending directory entry. Never resolve or mutate the
        // link target during cleanup of a hostile export directory.
        await Link(file.path).delete();
      }
    } on Object {
      // An untrusted OS may prevent cleanup; callers must not treat physical
      // erasure of flash/CoW history as guaranteed.
    }
  }
}
