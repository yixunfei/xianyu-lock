import 'dart:typed_data';

import 'crypto_native_robust_video_models.dart';

export 'crypto_native_robust_video_models.dart';

abstract final class CryptoNativeRobustVideoRecovery {
  static CryptoNativeRobustVideoVerifiedResult<T> consume<T>(
    int handle,
    T Function(Uint8List borrowedTransport) verifier,
  ) => throw UnsupportedError(
    'Robust-video native recovery is unavailable on Web.',
  );

  static void destroy(int handle) => throw UnsupportedError(
    'Robust-video native recovery is unavailable on Web.',
  );
}
