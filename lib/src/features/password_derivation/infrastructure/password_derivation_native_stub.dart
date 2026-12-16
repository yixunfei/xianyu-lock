import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import 'password_derivation_backend.dart';
import '../domain/password_derivation_profile.dart';

final class NativePasswordDerivationBackend
    implements PasswordDerivationBackend {
  @override
  void cancel() {}

  @override
  Future<Uint8List> mapKeyFile({
    required FingerprintKeyMode mode,
    required String profileSalt,
    required CryptoNativeCredentialHandle factor,
    CryptoNativeCredentialHandle? passphrase,
  }) async => _unavailable();

  Never _unavailable() =>
      throw UnsupportedError('Native password derivation is unavailable.');
  @override
  Future<List<CryptoNativeCredentialHandle>> derive({
    required PasswordDerivationProfile profile,
    required CryptoNativeCredentialHandle shortCredential,
    CryptoNativeCredentialHandle? masterCredential,
    CryptoNativeCredentialHandle? biometricCredential,
    required int count,
  }) async => _unavailable();
  @override
  CryptoNativeCredentialHandle randomSecret() => _unavailable();
  @override
  PasswordDerivationRecovery exportRecovery(
    CryptoNativeCredentialHandle factor,
    String profileSalt,
  ) => _unavailable();
  @override
  CryptoNativeCredentialHandle restoreRecovery({
    required CryptoNativeCredentialHandle recoveryKey,
    required String profileSalt,
    required String envelope,
  }) => _unavailable();
}
