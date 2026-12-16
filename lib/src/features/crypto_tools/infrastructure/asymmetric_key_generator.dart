import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import '../domain/asymmetric_crypto_models.dart';
import 'asymmetric_key_material.dart';

final class AsymmetricKeyGenerator {
  const AsymmetricKeyGenerator();

  AsymmetricKeyMaterial generate(ToolboxCryptoAsymmetricKeySpec spec) {
    spec.validate();
    try {
      return AsymmetricKeyMaterial(
        CryptoNative.generateAsymmetricKey(algorithm: _nativeAlgorithm(spec)),
      );
    } on CryptoNativeException {
      throw const ToolboxCryptoException('Asymmetric key generation failed.');
    }
  }

  CryptoNativeAsymmetricAlgorithm _nativeAlgorithm(
    ToolboxCryptoAsymmetricKeySpec spec,
  ) {
    return switch (spec.algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        CryptoNativeAsymmetricAlgorithm.mlDsa65,
      ToolboxCryptoAsymmetricAlgorithm.ec => switch (spec.curve!) {
        ToolboxCryptoEcCurve.p256 => CryptoNativeAsymmetricAlgorithm.p256,
        ToolboxCryptoEcCurve.p384 => CryptoNativeAsymmetricAlgorithm.p384,
        ToolboxCryptoEcCurve.p521 => CryptoNativeAsymmetricAlgorithm.p521,
        ToolboxCryptoEcCurve.sm2p256v1 => throw const ToolboxCryptoException(
          'SM2 is not a generic ECC key.',
        ),
      },
      ToolboxCryptoAsymmetricAlgorithm.sm2 =>
        CryptoNativeAsymmetricAlgorithm.sm2,
    };
  }
}
