import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import 'crypto_native.dart';
import 'crypto_native_robust_video_bindings.dart';
import 'crypto_native_robust_video_models.dart';

export 'crypto_native_robust_video_models.dart';

abstract final class CryptoNativeRobustVideoRecovery {
  static const int _maximumTransportBytes = 64 * 1024;

  /// Consumes an opaque recovery and lends its transport to [verifier] once.
  ///
  /// The list is a view over Rust-owned memory, is valid only during the
  /// callback, and is zeroized immediately afterwards. The verifier must run
  /// the payload AEAD check synchronously and must not retain the view.
  static CryptoNativeRobustVideoVerifiedResult<T> consume<T>(
    int handle,
    T Function(Uint8List borrowedTransport) verifier,
  ) {
    if (handle <= 0) throw ArgumentError.value(handle, 'handle');
    Object? verifiedValue;
    var verifierAccepted = false;
    final callback =
        NativeCallable<CryptoNativeRobustVideoTransportVerifier>.isolateLocal((
          Pointer<Void> _,
          Pointer<Uint8> transport,
          int transportLength,
        ) {
          if (transport == nullptr ||
              transportLength <= 0 ||
              transportLength > _maximumTransportBytes) {
            return CryptoNative.invalidLengthCode;
          }
          try {
            verifiedValue = verifier(transport.asTypedList(transportLength));
            verifierAccepted = true;
            return 0;
          } on Object {
            return CryptoNative.authenticationFailedCode;
          }
        }, exceptionalReturn: CryptoNative.authenticationFailedCode);
    final output = calloc<CryptoNativeRobustVideoRevealStatsOutput>();
    try {
      final status = cvtStegoRobustVideoRecoveryConsume(
        handle,
        callback.nativeFunction,
        nullptr,
        output,
      );
      if (status != 0 || !verifierAccepted) {
        throw CryptoNativeException(
          operation: 'robust_video_recovery_consume',
          code: status == 0 ? CryptoNative.authenticationFailedCode : status,
        );
      }
      return CryptoNativeRobustVideoVerifiedResult<T>(
        value: verifiedValue as T,
        stats: CryptoNativeRobustVideoRevealStats(
          inputFrames: output.ref.inputFrames,
          observedFrames: output.ref.observedFrames,
          candidateSymbols: output.ref.candidateSymbols,
          payloadObservedSymbols: output.ref.payloadObservedSymbols,
          payloadUnknownSymbols: output.ref.payloadUnknownSymbols,
          authenticatedBytes: output.ref.authenticatedBytes,
        ),
      );
    } finally {
      callback.close();
      calloc.free(output);
    }
  }

  static void destroy(int handle) {
    if (handle <= 0) return;
    final status = cvtStegoRobustVideoRecoveryDestroy(handle);
    if (status != 0) {
      throw CryptoNativeException(
        operation: 'robust_video_recovery_destroy',
        code: status,
      );
    }
  }
}
