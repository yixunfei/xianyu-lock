import 'package:flutter/material.dart';

import '../../services/crypto_native/crypto_native.dart';
import 'native_credential_input_field.dart';
import 'native_crypto_credential_coordinator.dart';
import 'native_private_key_credential_coordinator.dart';

/// Owns the short-lived native credential duplicates used by one operation.
///
/// No plaintext is exposed to Dart. Disposing this object releases every
/// Rust-owned handle that was acquired before the operation completed.
final class NativeOperationCredentials {
  NativeOperationCredentials({
    required this.privateKey,
    required this.symmetric,
  });

  final CryptoNativeCredentialHandle? privateKey;
  final CryptoNativeCredentialHandle? symmetric;
  bool _disposed = false;

  void dispose() {
    if (_disposed) {
      return;
    }
    _disposed = true;
    privateKey?.dispose();
    symmetric?.dispose();
  }
}

/// Acquires operation-scoped credentials from configured native inputs or a
/// platform-native prompt, with one ownership and cancellation boundary.
final class NativeOperationCredentialAcquirer {
  const NativeOperationCredentialAcquirer._();

  static Future<NativeOperationCredentials?> acquire({
    required BuildContext context,
    required bool Function() isMounted,
    required bool privateKeyRequired,
    required bool symmetricRequired,
    required NativeCredentialInputController privateKeyInput,
    required NativePrivateKeyCredentialCoordinator privateKeyCoordinator,
    required NativeCredentialInputController symmetricInput,
    required NativeCryptoCredentialCoordinator symmetricCoordinator,
    required int argon2MemoryKib,
    required bool symmetricConfirmation,
    required bool allowEmptySymmetric,
    required int minimumSymmetricUnicodeScalars,
    NativeCryptoCredentialPurpose symmetricPurpose =
        NativeCryptoCredentialPurpose.genericAccess,
    bool warnIfWeakSymmetric = false,
  }) async {
    CryptoNativeCredentialHandle? privateKey;
    CryptoNativeCredentialHandle? symmetric;
    try {
      if (privateKeyRequired) {
        privateKey = await _acquirePrivateKey(
          context: context,
          isMounted: isMounted,
          input: privateKeyInput,
          coordinator: privateKeyCoordinator,
        );
        if (privateKey == null) {
          return null;
        }
      }
      if (symmetricRequired) {
        if (!context.mounted || !isMounted()) {
          privateKey?.dispose();
          return null;
        }
        final acquired = await _acquireSymmetric(
          context: context,
          isMounted: isMounted,
          input: symmetricInput,
          coordinator: symmetricCoordinator,
          argon2MemoryKib: argon2MemoryKib,
          confirmation: symmetricConfirmation,
          allowEmpty: allowEmptySymmetric,
          minimumUnicodeScalars: minimumSymmetricUnicodeScalars,
          purpose: symmetricPurpose,
          warnIfWeak: warnIfWeakSymmetric,
        );
        if (!acquired.accepted) {
          privateKey?.dispose();
          return null;
        }
        symmetric = acquired.credential;
      }
      return NativeOperationCredentials(
        privateKey: privateKey,
        symmetric: symmetric,
      );
    } catch (_) {
      privateKey?.dispose();
      symmetric?.dispose();
      rethrow;
    }
  }

  static Future<CryptoNativeCredentialHandle?> _acquirePrivateKey({
    required BuildContext context,
    required bool Function() isMounted,
    required NativeCredentialInputController input,
    required NativePrivateKeyCredentialCoordinator coordinator,
  }) async {
    if (!input.configured) {
      return coordinator.prompt(context: context, confirmation: false);
    }
    final admitted = await coordinator.ensureMemoryProtection(
      context: context,
      knownCredentialBytes: input.selectedBytes,
    );
    if (!admitted || !isMounted()) {
      return null;
    }
    return input.duplicateSelection().credential;
  }

  static Future<NativeCryptoCredentialResult> _acquireSymmetric({
    required BuildContext context,
    required bool Function() isMounted,
    required NativeCredentialInputController input,
    required NativeCryptoCredentialCoordinator coordinator,
    required int argon2MemoryKib,
    required bool confirmation,
    required bool allowEmpty,
    required int minimumUnicodeScalars,
    required NativeCryptoCredentialPurpose purpose,
    required bool warnIfWeak,
  }) async {
    if (!isMounted()) {
      return const NativeCryptoCredentialResult.cancelled();
    }
    if (!input.configured) {
      return coordinator.prompt(
        context: context,
        argon2MemoryKib: argon2MemoryKib,
        confirmation: confirmation,
        allowEmpty: allowEmpty,
        minimumUnicodeScalars: minimumUnicodeScalars,
        purpose: purpose,
        warnIfWeak: warnIfWeak,
      );
    }
    final admitted = await coordinator.ensureMemoryProtection(
      context: context,
      knownCredentialBytes: input.selectedBytes,
      argon2MemoryKib: argon2MemoryKib,
    );
    if (!admitted || !isMounted()) {
      return const NativeCryptoCredentialResult.cancelled();
    }
    return input.duplicateSelection();
  }
}
