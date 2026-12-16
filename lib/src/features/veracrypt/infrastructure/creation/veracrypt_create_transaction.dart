import 'dart:io';

import 'package:path/path.dart' as path;

import '../../../../services/veracrypt_native/veracrypt_native_crypto_ffi.dart';
import '../service/veracrypt_creation_contracts.dart';
import 'veracrypt_create_file_native.dart';

final class VeraCryptCreateTransaction {
  VeraCryptCreateTransaction._(this.destination, this._directory, this._file);
  final File destination;
  final Directory _directory;
  final VeraCryptCreateFileNative _file;
  bool _sealed = false;
  bool _closed = false;

  static Future<VeraCryptCreateTransaction> begin(
    String destinationPath,
  ) async {
    final destination = File(
      path.normalize(File(destinationPath).absolute.path),
    );
    if (!path.isAbsolute(destinationPath) ||
        destination.path != destinationPath ||
        await FileSystemEntity.type(
              destination.parent.path,
              followLinks: false,
            ) !=
            FileSystemEntityType.directory) {
      throw ArgumentError.value(destinationPath, 'destinationPath');
    }
    // createTemp uses mkdtemp (0700) on POSIX. Verification and publication
    // retain the original native handle instead of reopening the leaf by path.
    final directory = await destination.parent.createTemp(
      '.cvt-veracrypt-create-',
    );
    try {
      final file = VeraCryptCreateFileNative.open(
        path.join(directory.path, 'container.partial'),
        destination.path,
      );
      return VeraCryptCreateTransaction._(destination, directory, file);
    } on Object {
      await directory.delete();
      rethrow;
    }
  }

  Future<void> write(VeraCryptNativeBuffer buffer) async {
    if (_sealed || _closed) throw StateError('creation transaction is closed');
    await _file.writeAsync(buffer);
  }

  Future<void> readIntoAt(int offset, VeraCryptNativeBuffer buffer) async {
    if (!_sealed || _closed) {
      throw StateError('creation transaction is not sealed');
    }
    _file.readInto(offset, buffer);
  }

  Future<void> seal({
    required int expectedLength,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
  }) async {
    cancellationToken?.throwIfCancelled();
    await _file.sealAsync(expectedLength);
    _sealed = true;
  }

  Future<void> commit({
    required int expectedLength,
    required ToolboxVeraCryptCreateCancellationToken? cancellationToken,
  }) async {
    if (!_sealed || _closed) {
      throw StateError('creation transaction is not sealed');
    }
    cancellationToken?.throwIfCancelled();
    await _file.publishAsync(expectedLength);
    await abort(); // Native close retains an already published target.
  }

  Future<void> abort() async {
    if (_closed) return;
    _closed = true;
    try {
      _file.close();
    } finally {
      try {
        await _directory.delete();
      } on FileSystemException {
        // Preserve unexpected content; never recursively delete by path.
      }
    }
  }
}
