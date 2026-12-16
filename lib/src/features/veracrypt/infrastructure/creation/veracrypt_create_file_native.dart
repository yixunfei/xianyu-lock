import 'dart:convert';
import 'dart:ffi';

import 'package:ffi/ffi.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import '../../../../services/crypto_native/native_background_call.dart';
import '../../../../services/crypto_native/veracrypt_background_bindings.dart';
import '../../../../services/veracrypt_native/veracrypt_native_crypto_ffi.dart'
    show VeraCryptNativeBuffer;

const _asset =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
  )
>(assetId: _asset, symbol: 'cvt_veracrypt_create_file_open')
external int _open(
  Pointer<Uint8> pending,
  int pendingLength,
  Pointer<Uint8> target,
  int targetLength,
  Pointer<Uint64> output,
);
@Native<
  Int32 Function(
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint8>,
    IntPtr,
    Pointer<Uint64>,
  )
>(assetId: _asset, symbol: 'cvt_veracrypt_export_file_open')
external int _openExport(
  Pointer<Uint8> pending,
  int pendingLength,
  Pointer<Uint8> target,
  int targetLength,
  Pointer<Uint64> output,
);
@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_write',
)
external int _write(int handle, Pointer<Uint8> bytes, int length);
@Native<Int32 Function(Uint64, Uint64, Pointer<Uint8>, IntPtr)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_read',
)
external int _read(int handle, int offset, Pointer<Uint8> bytes, int length);
@Native<Int32 Function(Uint64, Uint64)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_seal',
)
external int _seal(int handle, int length);
@Native<Int32 Function(Uint64, Uint64)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_publish',
)
external int _publish(int handle, int length);
@Native<Int32 Function(Uint64)>(
  assetId: _asset,
  symbol: 'cvt_veracrypt_create_file_close',
)
external int _close(int handle);

final class VeraCryptCreateFileNative {
  VeraCryptCreateFileNative._(this._handle);
  int _handle;

  static VeraCryptCreateFileNative open(
    String pending,
    String destination, {
    bool ephemeral = false,
  }) => using((arena) {
    final source = utf8.encode(pending);
    final target = utf8.encode(destination);
    final sourcePointer = arena<Uint8>(source.length)
      ..asTypedList(source.length).setAll(0, source);
    final targetPointer = arena<Uint8>(target.length)
      ..asTypedList(target.length).setAll(0, target);
    final handle = arena<Uint64>();
    _check(
      (ephemeral ? _openExport : _open)(
        sourcePointer,
        source.length,
        targetPointer,
        target.length,
        handle,
      ),
    );
    return VeraCryptCreateFileNative._(handle.value);
  });

  void write(VeraCryptNativeBuffer buffer) {
    _check(_write(_handle, buffer.pointer, buffer.length));
  }

  Future<void> writeAsync(VeraCryptNativeBuffer buffer) async {
    _check(
      await runNativeBackgroundCall(
        (status) => veraCryptCreateFileWriteStart(
          _handle,
          buffer.pointer,
          buffer.length,
          status,
        ),
      ),
    );
  }

  Future<void> sealAsync(int length) async {
    _check(
      await runNativeBackgroundCall(
        (status) => veraCryptCreateFileSealStart(_handle, length, status),
      ),
    );
  }

  Future<void> publishAsync(int length) async {
    _check(
      await runNativeBackgroundCall(
        (status) => veraCryptCreateFilePublishStart(_handle, length, status),
      ),
    );
  }

  void readInto(int offset, VeraCryptNativeBuffer buffer) {
    _check(_read(_handle, offset, buffer.pointer, buffer.length));
  }

  void seal(int length) => _check(_seal(_handle, length));
  void publish(int length) => _check(_publish(_handle, length));
  void close() {
    final handle = _handle;
    _handle = 0;
    if (handle != 0) _check(_close(handle));
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(
        operation: 'VeraCrypt stable file transaction',
        code: code,
      );
    }
  }
}
