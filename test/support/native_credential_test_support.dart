import 'dart:ffi';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_bindings.dart';
import 'package:ffi/ffi.dart';
import 'package:flutter_test/flutter_test.dart';

/// Creates a Rust-owned credential from an intentionally non-production test
/// string. Production code must acquire credentials from native secure input.
CryptoNativeCredentialHandle createNativeTestCredential(String value) {
  final units = value.codeUnits;
  final input = calloc<Uint16>(units.length);
  final outputHandle = calloc<Uint64>();
  final outputProtection = calloc<Uint8>();
  try {
    input.asTypedList(units.length).setAll(0, units);
    final status = cvtCryptoProtectedSecretCreateUtf16(
      input,
      units.length,
      utf8.encode(value).length,
      outputHandle,
      outputProtection,
    );
    if (status != 0 || outputHandle.value == 0) {
      throw StateError(
        'Unable to create native test credential (status $status).',
      );
    }
    return CryptoNative.adoptNativeCredentialHandle(outputHandle.value);
  } finally {
    input.asTypedList(units.length).fillRange(0, units.length, 0);
    calloc.free(input);
    calloc.free(outputHandle);
    calloc.free(outputProtection);
  }
}

/// Creates a test-only native credential and registers idempotent disposal at
/// the end of the current test.
CryptoNativeCredentialHandle createAutoDisposedNativeTestCredential(
  String value,
) {
  final credential = createNativeTestCredential(value);
  addTearDown(credential.dispose);
  return credential;
}

/// Low-cost native-only locator derivation for Steganography tests.
///
/// This intentionally bypasses the production Argon2 cost so carrier and
/// malformed-input tests stay fast, while preserving the security boundary:
/// the credential is still consumed in Rust and the result is only an opaque
/// protected-key handle. Production code must never call this helper.
CryptoNativeArgon2idKeyResult deriveFastNativeTestSteganographyLocatorKey({
  required CryptoNativeCredentialHandle? credential,
  required Uint8List? keyFileBytes,
  required Uint8List salt,
  required ToolboxCryptoStrength strength,
  required String purpose,
  required int length,
  void Function()? onInvocation,
}) {
  if (credential == null && (keyFileBytes == null || keyFileBytes.isEmpty)) {
    throw const ToolboxCryptoException('A protected credential is required.');
  }
  if (salt.isEmpty || length <= 0) {
    throw const ToolboxCryptoException('Crypto KDF parameters are invalid.');
  }
  onInvocation?.call();
  return CryptoNativeProtectedKey.deriveCryptoRootKey(
    credential: credential,
    keyFileBytes: keyFileBytes,
    salt: salt,
    context: Uint8List.fromList(
      utf8.encode(
        'cipher-vault/test/stego-fast-locator/v1\u0000${strength.id}\u0000$purpose',
      ),
    ),
    memoryKib: 32,
    iterations: 1,
    parallelism: 1,
    outputLength: length,
  );
}
