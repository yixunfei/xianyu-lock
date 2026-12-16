import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_backend.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_native.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:flutter_test/flutter_test.dart';

import 'native_credential_test_support.dart';

/// The same public fixtures run in the host and packaged mobile native assets.
Future<void> verifyFingerprintMappingVectors() async {
  if (!Platform.isAndroid) {
    CryptoNative.authorizeUnlockedMemoryForSession(allowed: true);
    addTearDown(
      () => CryptoNative.authorizeUnlockedMemoryForSession(allowed: false),
    );
  }
  final backend = NativePasswordDerivationBackend();
  addTearDown(backend.cancel);
  String encoded(int value) =>
      base64Url.encode(List.filled(32, value)).replaceAll('=', '');
  final salt = encoded(7);
  final factor = createAutoDisposedNativeTestCredential(encoded(1));
  final pass = createAutoDisposedNativeTestCredential(' 密码🔑 ');
  final backup = backend.exportRecovery(factor, salt);
  addTearDown(backup.dispose);
  final restored = backend.restoreRecovery(
    recoveryKey: backup.recoveryKey,
    profileSalt: salt,
    envelope: backup.envelope,
  );
  addTearDown(restored.dispose);
  Future<Uint8List> derive(
    CryptoNativeCredentialHandle secret, [
    CryptoNativeCredentialHandle? input,
  ]) async {
    final bytes = await backend.mapKeyFile(
      mode: input == null
          ? FingerprintKeyMode.raw
          : FingerprintKeyMode.combined,
      profileSalt: salt,
      factor: secret,
      passphrase: input,
    );
    addTearDown(() => bytes.fillRange(0, bytes.length, 0));
    expect(bytes.length, 32);
    return bytes;
  }

  String hex(List<int> bytes) =>
      bytes.map((v) => v.toRadixString(16).padLeft(2, '0')).join();
  final raw = await derive(factor);
  expect(
    hex(raw),
    'a3105157f5fa4b1ec6ccf8bc9b91364d0b948c899260665b92273f83466ab85b',
  );
  expect(await derive(restored), orderedEquals(raw));
  final combined = await derive(factor, pass);
  expect(
    hex(combined),
    '6677b738d6cae4caa2fbcbfbb5edbd1ff3643f41e2026464024dd805a22dcfcc',
  );
  expect(await derive(restored, pass), orderedEquals(combined));
  final changed = createAutoDisposedNativeTestCredential('密码🔑');
  expect(await derive(restored, changed), isNot(orderedEquals(combined)));
  expect(
    await derive(createAutoDisposedNativeTestCredential(encoded(2))),
    isNot(orderedEquals(raw)),
  );
  await expectLater(
    backend.mapKeyFile(
      mode: FingerprintKeyMode.combined,
      profileSalt: salt,
      factor: factor,
    ),
    throwsFormatException,
  );
  await expectLater(
    backend.mapKeyFile(
      mode: FingerprintKeyMode.raw,
      profileSalt: salt,
      factor: factor,
      passphrase: pass,
    ),
    throwsFormatException,
  );
}
