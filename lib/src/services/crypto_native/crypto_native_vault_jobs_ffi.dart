import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto_native_models.dart';
import 'crypto_native_bindings.dart';
import 'crypto_native_error_codes.dart';

const _asset =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

@Native<
  Int32 Function(
    Uint8,
    Uint64,
    Uint64,
    Pointer<Uint8>,
    IntPtr,
    Uint32,
    Uint32,
    Uint32,
    Pointer<Uint64>,
  )
>(symbol: 'cvt_vault1_job_start', assetId: _asset)
external int _start(
  int kind,
  int first,
  int second,
  Pointer<Uint8> input,
  int length,
  int memory,
  int iterations,
  int parallelism,
  Pointer<Uint64> output,
);
@Native<Int32 Function(Uint64, Pointer<Uint8>, IntPtr, Pointer<IntPtr>)>(
  symbol: 'cvt_vault1_job_poll',
  assetId: _asset,
)
external int _poll(
  int handle,
  Pointer<Uint8> output,
  int capacity,
  Pointer<IntPtr> length,
);
@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_vault1_job_destroy',
  assetId: _asset,
)
external int _destroy(int handle);

final class CryptoNativeVaultJobs {
  const CryptoNativeVaultJobs._();

  static const _pollTimeout = Duration(minutes: 2);

  static Future<Uint8List> run({
    required int kind,
    required int first,
    int second = 0,
    Uint8List? input,
    int memory = 0,
    int iterations = 0,
    int parallelism = 0,
  }) async {
    final handle = calloc<Uint64>();
    final length = calloc<IntPtr>();
    final bytes = calloc<Uint8>(input?.length ?? 1);
    var job = 0;
    try {
      if (input != null) bytes.asTypedList(input.length).setAll(0, input);
      _check(
        _start(
          kind,
          first,
          second,
          bytes,
          input?.length ?? 0,
          memory,
          iterations,
          parallelism,
          handle,
        ),
      );
      job = handle.value;
    } finally {
      calloc.free(bytes);
      calloc.free(handle);
      if (job == 0) calloc.free(length);
    }
    try {
      final deadline = Stopwatch()..start();
      while (true) {
        // Serialization, credential rotation and import application can mutate
        // an existing session. Keep their result until the worker exits.
        if (kind != 3 &&
            kind != 4 &&
            kind != 7 &&
            deadline.elapsed >= _pollTimeout) {
          _check(_destroy(job));
          job = 0;
          throw const CryptoNativeException(
            operation: 'vault_job_poll',
            code: CryptoNativeErrorCodes.operationTimeout,
          );
        }
        final status = _poll(job, nullptr, 0, length);
        if (status == CryptoNativeErrorCodes.bufferTooSmall) break;
        _check(status);
        await Future<void>.delayed(const Duration(milliseconds: 8));
      }
      final count = length.value;
      if (count <= 0 || count > 16 * 1024 * 1024) {
        throw const CryptoNativeException(
          operation: 'vault_job_length',
          code: CryptoNativeErrorCodes.invalidLength,
        );
      }
      final output = calloc<Uint8>(count);
      try {
        _check(_poll(job, output, count, length));
        return Uint8List.fromList(output.asTypedList(count));
      } finally {
        cvtCryptoSecureZero(output, count);
        calloc.free(output);
      }
    } finally {
      if (job != 0) {
        _destroy(job);
      }
      calloc.free(length);
    }
  }

  static void _check(int code) {
    if (code != 0) {
      throw CryptoNativeException(operation: 'vault_job', code: code);
    }
  }
}
