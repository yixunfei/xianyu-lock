import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/derivation_biometry.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/domain/password_derivation_profile.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_backend.dart';
import 'package:cipher_vault_toolbox/src/features/password_derivation/infrastructure/password_derivation_biometrics.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';

class TestCredential implements CryptoNativeCredentialHandle {
  TestCredential({this.size = 43});
  final int size;
  bool disposed = false;
  final List<TestCredential> copies = [];
  @override
  int get handleForNativePlatformUse => throw UnsupportedError('Opaque fake');
  @override
  int get utf8Length => size;
  @override
  int get utf16Length => size;
  @override
  int get unicodeScalarLength => size;
  @override
  CryptoNativeMemoryProtection get protection =>
      CryptoNativeMemoryProtection.locked;
  @override
  TestCredential duplicate() {
    if (disposed) throw StateError('Disposed');
    final copy = TestCredential(size: size);
    copies.add(copy);
    return copy;
  }

  @override
  bool equals(CryptoNativeCredentialHandle other) => identical(this, other);
  @override
  void dispose() {
    disposed = true;
  }
}

class TestDerivationBackend implements PasswordDerivationBackend {
  final mapped = <FingerprintKeyMode>[];
  Completer<Uint8List>? pendingFile;
  Uint8List? file;
  @override
  Future<Uint8List> mapKeyFile({
    required FingerprintKeyMode mode,
    required String profileSalt,
    required CryptoNativeCredentialHandle factor,
    CryptoNativeCredentialHandle? passphrase,
  }) async {
    if ((mode == FingerprintKeyMode.combined) != (passphrase != null)) {
      throw StateError('Unexpected passphrase mode.');
    }
    mapped.add(mode);
    if (pendingFile != null) return pendingFile!.future;
    return file = Uint8List(32)..fillRange(0, 32, 5);
  }

  int calls = 0, cancellations = 0;
  PasswordDerivationProfile? submittedProfile;
  Completer<List<CryptoNativeCredentialHandle>>? pending;
  List<TestCredential> outputs = [];
  final factor = TestCredential();
  final recoveryKey = TestCredential();
  @override
  void cancel() {
    cancellations++;
  }

  @override
  Future<List<CryptoNativeCredentialHandle>> derive({
    required PasswordDerivationProfile profile,
    required CryptoNativeCredentialHandle shortCredential,
    CryptoNativeCredentialHandle? masterCredential,
    CryptoNativeCredentialHandle? biometricCredential,
    required int count,
  }) async {
    calls++;
    submittedProfile = profile;
    if (pending != null) return pending!.future;
    outputs = List.generate(count, (_) => TestCredential(size: profile.length));
    return outputs;
  }

  @override
  CryptoNativeCredentialHandle randomSecret() => factor;
  @override
  PasswordDerivationRecovery exportRecovery(
    CryptoNativeCredentialHandle factor,
    String profileSalt,
  ) => PasswordDerivationRecovery('{"version":1}', recoveryKey);
  @override
  CryptoNativeCredentialHandle restoreRecovery({
    required CryptoNativeCredentialHandle recoveryKey,
    required String profileSalt,
    required String envelope,
  }) => factor;
}

class TestDerivationBiometrics implements PasswordDerivationBiometrics {
  CryptoNativeCredentialHandle? factor;
  DerivationBiometricCapability capability =
      const DerivationBiometricCapability(DerivationBiometry.system);
  BiometryIssue? failure;
  Completer<CryptoNativeCredentialHandle?>? pendingUnlock;
  int enrollments = 0, restorations = 0, cancellations = 0;
  final unlockedSalts = <String>[];
  @override
  Future<DerivationBiometricCapability> capabilities() async => capability;
  @override
  Future<bool> enroll(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  ) async {
    enrollments++;
    return true;
  }

  @override
  Future<bool> restore(
    String profileSalt,
    CryptoNativeCredentialHandle factor,
    String reason,
  ) async {
    restorations++;
    return true;
  }

  @override
  Future<CryptoNativeCredentialHandle?> unlock(
    String profileSalt,
    String reason,
  ) async {
    unlockedSalts.add(profileSalt);
    if (failure case final issue?) throw DerivationBiometricException(issue);
    if (pendingUnlock case final pending?) return pending.future;
    return factor;
  }

  @override
  Future<void> cancel() async {
    cancellations++;
  }
}
