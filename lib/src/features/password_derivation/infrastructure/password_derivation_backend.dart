import 'dart:typed_data';

import '../../../services/crypto_native/crypto_native.dart';
import '../domain/password_derivation_profile.dart';

final class PasswordDerivationCancelled implements Exception {
  const PasswordDerivationCancelled();
}

enum FingerprintKeyMode {
  raw(1),
  combined(2);

  const FingerprintKeyMode(this.id);
  final int id;
  static const byteLength = 32;
  int get memoryKib => this == combined ? 65536 : 0;
}

abstract interface class PasswordDerivationBackend {
  void cancel();

  /// Only for an explicit file export. Caller must wipe the returned bytes.
  Future<Uint8List> mapKeyFile({
    required FingerprintKeyMode mode,
    required String profileSalt,
    required CryptoNativeCredentialHandle factor,
    CryptoNativeCredentialHandle? passphrase,
  });
  Future<List<CryptoNativeCredentialHandle>> derive({
    required PasswordDerivationProfile profile,
    required CryptoNativeCredentialHandle shortCredential,
    CryptoNativeCredentialHandle? masterCredential,
    CryptoNativeCredentialHandle? biometricCredential,
    required int count,
  });
  CryptoNativeCredentialHandle randomSecret();
  PasswordDerivationRecovery exportRecovery(
    CryptoNativeCredentialHandle factor,
    String profileSalt,
  );
  CryptoNativeCredentialHandle restoreRecovery({
    required CryptoNativeCredentialHandle recoveryKey,
    required String profileSalt,
    required String envelope,
  });
}

final class PasswordDerivationRecovery {
  const PasswordDerivationRecovery(this.envelope, this.recoveryKey);
  final String envelope;
  final CryptoNativeCredentialHandle recoveryKey;
  void dispose() => recoveryKey.dispose();
}
