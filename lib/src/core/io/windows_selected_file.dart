import 'dart:ffi';
import 'dart:io';
import 'dart:isolate';

import 'package:crypto/crypto.dart';
import 'package:ffi/ffi.dart';

const _asset =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<
  Int32 Function(
    Pointer<Utf8>,
    IntPtr,
    Pointer<Utf8>,
    IntPtr,
    Uint64,
    Pointer<Uint64>,
  )
>(assetId: _asset, symbol: 'cvt_selection_open')
external int _open(
  Pointer<Utf8> path,
  int pathLength,
  Pointer<Utf8> backup,
  int backupLength,
  int size,
  Pointer<Uint64> result,
);

@Native<Int32 Function(Uint64, Pointer<Uint8>, Pointer<Uint8>)>(
  assetId: _asset,
  symbol: 'cvt_selection_hash_step',
)
external int _step(int handle, Pointer<Uint8> digest, Pointer<Uint8> done);

@Native<Int32 Function(Uint64)>(
  assetId: _asset,
  symbol: 'cvt_selection_displace',
)
external int _displace(int handle);

@Native<Int32 Function(Uint64, Uint8)>(
  assetId: _asset,
  symbol: 'cvt_selection_close',
)
external int _close(int handle, int committed);

@Native<Int32 Function(Pointer<Utf8>, IntPtr, Uint64, Pointer<Utf8>, IntPtr)>(
  assetId: _asset,
  symbol: 'cvt_workspace_remove_committed_stage',
)
external int _removeCommittedStage(
  Pointer<Utf8> path,
  int pathLength,
  int size,
  Pointer<Utf8> digest,
  int digestLength,
);

/// The native handle denies other writes and renames until closed. Opening
/// without a backup pins a queued selection without reading the file body.
final class WindowsSelectedFile {
  WindowsSelectedFile._(this._handle);
  final int _handle;

  /// A changed or still-open stage belongs to the editor. Keep it for retry.
  static Future<bool> removeCommittedStage(File file, int size, String sha256) {
    final name = file.absolute.path;
    return Isolate.run(
      () => using((arena) {
        final path = name.toNativeUtf8(allocator: arena);
        final digest = sha256.toNativeUtf8(allocator: arena);
        final status = _removeCommittedStage(
          path,
          path.length,
          size,
          digest,
          digest.length,
        );
        if (status == 13 || status == 4) return false;
        _check(status);
        return true;
      }),
    );
  }

  static WindowsSelectedFile open(File file, int size, {File? backup}) =>
      using((arena) {
        final path = file.absolute.path.toNativeUtf8(allocator: arena);
        final sibling = backup?.absolute.path.toNativeUtf8(allocator: arena);
        final result = arena<Uint64>();
        _check(
          _open(
            path,
            path.length,
            sibling ?? nullptr,
            sibling?.length ?? 0,
            size,
            result,
          ),
        );
        return WindowsSelectedFile._(result.value);
      });

  Future<Digest> digest(void Function()? checkpoint) async {
    final handle = _handle;
    while (true) {
      checkpoint?.call();
      final digest = await _readBatch(handle);
      checkpoint?.call();
      if (digest != null) return digest;
    }
  }

  // Disk reads stay off the UI isolate. Only a handle and the final digest
  // cross isolates. Observe cancellation at least every 8 MiB.
  static Future<Digest?> _readBatch(int handle) => Isolate.run(
    () => using((arena) {
      final digest = arena<Uint8>(32);
      final done = arena<Uint8>();
      for (var i = 0; i < 16; i++) {
        _check(_step(handle, digest, done));
        if (done.value != 0) return Digest(digest.asTypedList(32).toList());
      }
      return null;
    }),
  );

  void displace() => _check(_displace(_handle));

  bool close({bool committed = false}) =>
      _close(_handle, committed ? 1 : 0) == 0;

  static void _check(int status) {
    if (status == 13) {
      throw const PathExistsException('', OSError('Destination changed'));
    }
    if (status != 0) {
      throw FileSystemException(
        'Unable to verify the selected version.',
        '',
        OSError('Native file transaction', status),
      );
    }
  }
}
