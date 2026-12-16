import 'dart:ffi';

const _cryptoNativeAssetId =
    'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';

final class CryptoNativeRobustVideoRevealStatsOutput extends Struct {
  @Uint32()
  external int inputFrames;

  @Uint32()
  external int observedFrames;

  @Uint64()
  external int reserved;

  @Uint64()
  external int candidateSymbols;

  @Uint64()
  external int payloadObservedSymbols;

  @Uint64()
  external int payloadUnknownSymbols;

  @Uint64()
  external int authenticatedBytes;
}

typedef CryptoNativeRobustVideoTransportVerifier = Int32 Function(
  Pointer<Void>,
  Pointer<Uint8>,
  IntPtr,
);

@Native<
  Int32 Function(
    Uint64,
    Pointer<NativeFunction<CryptoNativeRobustVideoTransportVerifier>>,
    Pointer<Void>,
    Pointer<CryptoNativeRobustVideoRevealStatsOutput>,
  )
>(
  symbol: 'cvt_stego_robust_video_recovery_consume',
  assetId: _cryptoNativeAssetId,
)
external int cvtStegoRobustVideoRecoveryConsume(
  int handle,
  Pointer<NativeFunction<CryptoNativeRobustVideoTransportVerifier>> verifier,
  Pointer<Void> context,
  Pointer<CryptoNativeRobustVideoRevealStatsOutput> output,
);

@Native<Int32 Function(Uint64)>(
  symbol: 'cvt_stego_robust_video_recovery_destroy',
  assetId: _cryptoNativeAssetId,
)
external int cvtStegoRobustVideoRecoveryDestroy(int handle);
