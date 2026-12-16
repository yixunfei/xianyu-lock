import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';

final class AsymmetricKeyMaterial {
  AsymmetricKeyMaterial(this.nativeKey);

  final CryptoNativeAsymmetricKey nativeKey;

  CryptoNativeAsymmetricKeyInfo get nativeInfo => nativeKey.info;

  ToolboxCryptoAsymmetricAlgorithm get algorithm => switch (nativeInfo
      .algorithm) {
    CryptoNativeAsymmetricAlgorithm.mlDsa65 =>
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
    CryptoNativeAsymmetricAlgorithm.p256 ||
    CryptoNativeAsymmetricAlgorithm.p384 ||
    CryptoNativeAsymmetricAlgorithm.p521 => ToolboxCryptoAsymmetricAlgorithm.ec,
    CryptoNativeAsymmetricAlgorithm.sm2 => ToolboxCryptoAsymmetricAlgorithm.sm2,
  };

  ToolboxCryptoEcCurve? get curve => switch (nativeInfo.algorithm) {
    CryptoNativeAsymmetricAlgorithm.mlDsa65 => null,
    CryptoNativeAsymmetricAlgorithm.p256 => ToolboxCryptoEcCurve.p256,
    CryptoNativeAsymmetricAlgorithm.p384 => ToolboxCryptoEcCurve.p384,
    CryptoNativeAsymmetricAlgorithm.p521 => ToolboxCryptoEcCurve.p521,
    CryptoNativeAsymmetricAlgorithm.sm2 => ToolboxCryptoEcCurve.sm2p256v1,
  };

  bool get sourceWasEncrypted => nativeInfo.sourceWasEncrypted;

  bool get isPrivate => nativeInfo.isPrivate;

  int get bits => nativeInfo.bits;

  void requirePrivate() {
    if (!isPrivate) {
      throw const ToolboxCryptoException('Private key is required.');
    }
  }

  void wipe() => nativeKey.dispose();
}
