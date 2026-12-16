import 'dart:typed_data';

import 'crypto_native_models.dart';

/// Web fails closed: protected-key cryptography requires the Rust native ABI.
final class CryptoNativeProtectedKey {
  const CryptoNativeProtectedKey._();

  static CryptoNativeArgon2idKeyResult deriveCryptoRootKey({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required Uint8List context,
    required int memoryKib,
    required int iterations,
    required int parallelism,
    int outputLength = 64,
  }) => _unsupported();

  static CryptoNativeKeyHandle deriveHkdfSha256Key({
    required CryptoNativeKeyHandle key,
    required Uint8List salt,
    required Uint8List info,
    required int outputLength,
  }) => _unsupported();

  static Uint8List processAead({
    required CryptoNativeKeyHandle key,
    int keyOffset = 0,
    required CryptoNativeAeadAlgorithm algorithm,
    required bool encrypt,
    required Uint8List nonce,
    required Uint8List associatedData,
    required Uint8List input,
  }) => _unsupported();

  static Uint8List hmac({
    required CryptoNativeKeyHandle key,
    required CryptoNativeHmacAlgorithm algorithm,
    required Uint8List input,
  }) => _unsupported();

  static CryptoNativeStegoPositionSession createStegoPositionSession({
    required CryptoNativeKeyHandle key,
    required int algorithmCode,
    required String domain,
    required Uint8List context,
    required int total,
    required int count,
  }) => _unsupported();
}

Never _unsupported() => throw UnsupportedError(
  'Protected-key native cryptography is unavailable on Web.',
);
