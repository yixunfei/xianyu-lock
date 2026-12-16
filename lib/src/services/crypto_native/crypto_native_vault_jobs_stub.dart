import 'dart:typed_data';

import 'crypto_native_models.dart';

final class CryptoNativeVaultV1Ffi {
  static Future<CryptoNativeVaultV1ImportPlan> importPlan(String path) =>
      throw UnsupportedError('Native vault jobs unavailable.');
  static Future<CryptoNativeVaultV1OpenResult> openJob({
    required CryptoNativeCredentialHandle primary,
    CryptoNativeCredentialHandle? decoy,
    required int kind,
    required Uint8List input,
    int memory = 0,
    int iterations = 0,
    int parallelism = 0,
  }) => throw UnsupportedError('Native vault jobs unavailable.');
}
