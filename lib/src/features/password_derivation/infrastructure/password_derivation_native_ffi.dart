import 'dart:convert';
import 'dart:ffi';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

import '../../../services/crypto_native/crypto_native.dart';
import '../../../services/crypto_native/crypto_native_bindings.dart';
import '../../../services/crypto_native/crypto_native_credential_handle_ffi.dart';
import 'password_derivation_backend.dart';
import '../domain/password_derivation_profile.dart';
import 'password_derivation_bindings.dart';

final class NativePasswordDerivationBackend
    implements PasswordDerivationBackend {
  @override
  Future<Uint8List> mapKeyFile({
    required FingerprintKeyMode mode,
    required String profileSalt,
    required CryptoNativeCredentialHandle factor,
    CryptoNativeCredentialHandle? passphrase,
  }) async {
    if (profileSalt.length != 43 ||
        (mode == FingerprintKeyMode.combined) != (passphrase != null)) {
      throw const FormatException('Invalid mapping inputs.');
    }
    const length = FingerprintKeyMode.byteLength;
    final salt = profileSalt.toNativeUtf8(allocator: calloc);
    final output = calloc<Uint64>();
    final status = calloc<Uint8>();
    final key = calloc<Uint8>(length);
    var job = 0;
    try {
      _check(
        startMappingNative(
          salt.cast(),
          utf8.encode(profileSalt).length,
          mode.id,
          passphrase?.handleForNativePlatformUse ?? 0,
          factor.handleForNativePlatformUse,
          output,
        ),
      );
      job = output.value;
      _jobs.add(job);
      while (_jobs.contains(job)) {
        _check(pollMappingNative(job, status, key, length));
        if (status.value == 1) {
          return Uint8List.fromList(key.asTypedList(length));
        }
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      throw const PasswordDerivationCancelled();
    } finally {
      if (_jobs.remove(job)) destroyJobNative(job);
      key.asTypedList(length).fillRange(0, length, 0);
      calloc.free(key);
      calloc.free(status);
      calloc.free(output);
      calloc.free(salt);
    }
  }

  @override
  Future<List<CryptoNativeCredentialHandle>> derive({
    required PasswordDerivationProfile profile,
    required CryptoNativeCredentialHandle shortCredential,
    CryptoNativeCredentialHandle? masterCredential,
    CryptoNativeCredentialHandle? biometricCredential,
    required int count,
  }) async {
    final encoded = profile.encode();
    if (count < 1 ||
        count > PasswordDerivationProfile.maximumBatch ||
        profile.useMaster != (masterCredential != null) ||
        profile.useBiometric != (biometricCredential != null)) {
      throw const FormatException('Invalid derivation inputs.');
    }
    final input = encoded.toNativeUtf8();
    final output = calloc<Uint64>();
    var job = 0;
    try {
      _check(
        startJobNative(
          input.cast(),
          utf8.encode(encoded).length,
          shortCredential.handleForNativePlatformUse,
          masterCredential?.handleForNativePlatformUse ?? 0,
          biometricCredential?.handleForNativePlatformUse ?? 0,
          count,
          output,
        ),
      );
      job = output.value;
      _jobs.add(job);
    } finally {
      calloc.free(input);
      calloc.free(output);
    }
    try {
      while (_jobs.contains(job)) {
        final handles = _poll(job);
        if (handles != null) return _adoptAll(handles);
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
      throw const PasswordDerivationCancelled();
    } finally {
      if (_jobs.remove(job)) destroyJobNative(job);
    }
  }

  final Set<int> _jobs = {};
  @override
  void cancel() {
    for (final job in _jobs) {
      destroyJobNative(job);
    }
    _jobs.clear();
  }

  @override
  CryptoNativeCredentialHandle randomSecret() {
    final output = calloc<Uint64>();
    try {
      _check(randomSecretNative(output));
      return CryptoNativeCredentialHandleFfi.adopt(output.value);
    } finally {
      calloc.free(output);
    }
  }

  @override
  PasswordDerivationRecovery exportRecovery(
    CryptoNativeCredentialHandle factor,
    String profileSalt,
  ) {
    final salt = profileSalt.toNativeUtf8();
    final output = calloc<Uint8>(1024);
    final written = calloc<IntPtr>();
    final recovery = calloc<Uint64>();
    try {
      _check(
        exportNative(
          factor.handleForNativePlatformUse,
          salt.cast(),
          utf8.encode(profileSalt).length,
          output,
          1024,
          written,
          recovery,
        ),
      );
      final envelope = utf8.decode(output.asTypedList(written.value));
      final handle = recovery.value;
      recovery.value = 0;
      return PasswordDerivationRecovery(
        envelope,
        CryptoNativeCredentialHandleFfi.adopt(handle),
      );
    } finally {
      if (recovery.value != 0) cvtCryptoProtectedSecretDestroy(recovery.value);
      calloc.free(salt);
      calloc.free(output);
      calloc.free(written);
      calloc.free(recovery);
    }
  }

  @override
  CryptoNativeCredentialHandle restoreRecovery({
    required CryptoNativeCredentialHandle recoveryKey,
    required String profileSalt,
    required String envelope,
  }) {
    if (envelope.length > 1024) {
      throw const FormatException('Invalid recovery envelope.');
    }
    final salt = profileSalt.toNativeUtf8();
    final input = envelope.toNativeUtf8();
    final output = calloc<Uint64>();
    try {
      _check(
        restoreNative(
          recoveryKey.handleForNativePlatformUse,
          salt.cast(),
          utf8.encode(profileSalt).length,
          input.cast(),
          utf8.encode(envelope).length,
          output,
        ),
      );
      return CryptoNativeCredentialHandleFfi.adopt(output.value);
    } finally {
      calloc.free(salt);
      calloc.free(input);
      calloc.free(output);
    }
  }
}

// Poll returns credential ownership only on the original Dart isolate.
List<int>? _poll(int job) {
  final status = calloc<Uint8>();
  final output = calloc<Uint64>(PasswordDerivationProfile.maximumBatch);
  final count = calloc<IntPtr>();
  try {
    _check(
      pollJobNative(
        job,
        status,
        output,
        PasswordDerivationProfile.maximumBatch,
        count,
      ),
    );
    if (status.value == 0) return null;
    return List<int>.generate(count.value, (i) => output[i]);
  } finally {
    calloc.free(status);
    calloc.free(output);
    calloc.free(count);
  }
}

List<CryptoNativeCredentialHandle> _adoptAll(List<int> handles) {
  final adopted = <CryptoNativeCredentialHandle>[];
  try {
    for (var i = 0; i < handles.length; i++) {
      final handle = handles[i];
      handles[i] = 0;
      adopted.add(CryptoNativeCredentialHandleFfi.adopt(handle));
    }
    return adopted;
  } catch (_) {
    for (final handle in adopted) {
      handle.dispose();
    }
    rethrow;
  } finally {
    for (final handle in handles) {
      if (handle != 0) cvtCryptoProtectedSecretDestroy(handle);
    }
  }
}

void _check(int code) {
  if (code != 0) {
    throw CryptoNativeException(operation: 'password_derivation', code: code);
  }
}
