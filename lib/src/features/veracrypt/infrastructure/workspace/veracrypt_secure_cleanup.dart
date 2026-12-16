import 'dart:io';
import 'dart:isolate';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';

/// Handle-bound cleanup for app-private plaintext staging files.
///
/// The Rust implementation opens without following links, validates the
/// opened handle, overwrites and flushes that same handle, and binds deletion
/// to it where the platform permits. Flash wear levelling, filesystem
/// snapshots, copy-on-write history, and a compromised OS remain outside the
/// guarantee; app-private storage and a short plaintext lifetime are still the
/// primary controls.
final class VeraCryptSecureCleanup {
  const VeraCryptSecureCleanup._();

  static Future<void> overwriteAndDelete(File file) =>
      _runNative(file, deleteAfterOverwrite: true);

  @visibleForTesting
  static Future<void> overwrite(File file) =>
      _runNative(file, deleteAfterOverwrite: false);

  static Future<void> _runNative(
    File file, {
    required bool deleteAfterOverwrite,
  }) async {
    final path = file.absolute.path;
    try {
      await Isolate.run(
        () => CryptoNative.secureOverwriteFile(
          path,
          deleteAfterOverwrite: deleteAfterOverwrite,
        ),
      );
    } on CryptoNativeException catch (error) {
      throw FileSystemException(
        'Secure VeraCrypt cleanup rejected the target (native code ${error.code}).',
        path,
      );
    }
  }
}
