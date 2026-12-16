import 'dart:convert';
import 'dart:typed_data';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';

const int _minArgon2MemoryKib = 64 * 1024;
const int _maxArgon2MemoryKib = 256 * 1024;
const int _argon2MemoryGranularityKib = 1024;
const int _minArgon2Iterations = 2;
const int _maxArgon2Iterations = 6;
const int _minArgon2Parallelism = 1;
const int _maxArgon2Parallelism = 4;

final class KdfSettings {
  const KdfSettings({
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
  });

  factory KdfSettings.fromStrength(ToolboxCryptoStrength strength) {
    return KdfSettings(
      memoryKib: strength.argon2MemoryKib,
      iterations: strength.argon2Iterations,
      parallelism: strength.argon2Parallelism,
    );
  }

  final int memoryKib;
  final int iterations;
  final int parallelism;

  int get estimatedMemoryBytes => memoryKib * 1024;

  Map<String, Object?> toJson() {
    return <String, Object?>{
      'id': 'argon2id',
      'memoryKib': memoryKib,
      'iterations': iterations,
      'parallelism': parallelism,
    };
  }
}

/// Argon2id and HKDF key hierarchy whose secret bytes remain Rust-owned.
///
/// Dart owns only public KDF inputs and opaque native handles. Callers retain
/// ownership of [credential] and [keyFileBytes], and must dispose every key
/// handle returned by this class.
final class RootKeyDerivation {
  RootKeyDerivation({this.onArgon2idInvocation});

  final void Function()? onArgon2idInvocation;

  void validate(KdfSettings settings) {
    if (settings.memoryKib < _minArgon2MemoryKib ||
        settings.memoryKib > _maxArgon2MemoryKib ||
        settings.memoryKib % _argon2MemoryGranularityKib != 0 ||
        settings.iterations < _minArgon2Iterations ||
        settings.iterations > _maxArgon2Iterations ||
        settings.parallelism < _minArgon2Parallelism ||
        settings.parallelism > _maxArgon2Parallelism ||
        settings.memoryKib < settings.parallelism * 8) {
      throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
    }
  }

  CryptoNativeArgon2idKeyResult derive({
    required CryptoNativeCredentialHandle? credential,
    required Uint8List? keyFileBytes,
    required Uint8List salt,
    required ToolboxCryptoMacAlgorithm macAlgorithm,
    required KdfSettings kdfSettings,
  }) {
    validate(kdfSettings);
    if (credential == null && (keyFileBytes == null || keyFileBytes.isEmpty)) {
      throw const ToolboxCryptoException('A protected credential is required.');
    }
    if (salt.isEmpty) {
      throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
    }
    onArgon2idInvocation?.call();
    try {
      return CryptoNativeProtectedKey.deriveCryptoRootKey(
        credential: credential,
        keyFileBytes: keyFileBytes,
        salt: salt,
        context: _asciiBytes('cipher-vault-root-v1-${macAlgorithm.id}'),
        memoryKib: kdfSettings.memoryKib,
        iterations: kdfSettings.iterations,
        parallelism: kdfSettings.parallelism,
        outputLength: 64,
      );
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        throw const ToolboxCryptoAuthenticationException();
      }
      rethrow;
    }
  }

  CryptoNativeKeyHandle expand(
    CryptoNativeKeyHandle rootKey,
    String purpose,
    int length,
  ) {
    if (length <= 0) {
      throw ArgumentError.value(length, 'length', 'Must be positive.');
    }
    return CryptoNativeProtectedKey.deriveHkdfSha256Key(
      key: rootKey,
      salt: Uint8List(0),
      info: _asciiBytes('cipher-vault-crypto-expand-v1\u0000$purpose'),
      outputLength: length,
    );
  }

  Uint8List _asciiBytes(String value) =>
      Uint8List.fromList(ascii.encode(value));
}
