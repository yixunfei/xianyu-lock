import '../../../core/crypto/crypto_types.dart';

class ToolboxCryptoAsymmetricKeySpec {
  const ToolboxCryptoAsymmetricKeySpec.mlDsa65()
    : algorithm = ToolboxCryptoAsymmetricAlgorithm.mlDsa65,
      curve = null;
  const ToolboxCryptoAsymmetricKeySpec.ec({
    this.curve = ToolboxCryptoEcCurve.p256,
  }) : algorithm = ToolboxCryptoAsymmetricAlgorithm.ec;
  const ToolboxCryptoAsymmetricKeySpec.sm2()
    : algorithm = ToolboxCryptoAsymmetricAlgorithm.sm2,
      curve = ToolboxCryptoEcCurve.sm2p256v1;

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final ToolboxCryptoEcCurve? curve;

  int get bits => curve?.bits ?? 0;

  void validate() {
    if (algorithm == ToolboxCryptoAsymmetricAlgorithm.ec &&
        (curve == null || curve == ToolboxCryptoEcCurve.sm2p256v1)) {
      throw const ToolboxCryptoException('Unsupported ECC key curve.');
    }
  }
}

class ToolboxCryptoAsymmetricKeyInfo {
  const ToolboxCryptoAsymmetricKeyInfo({
    required this.algorithm,
    this.bits = 0,
    required this.isPrivate,
    required this.publicKeyFingerprint,
    this.curve,
    this.isEncrypted = false,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final int bits;
  final ToolboxCryptoEcCurve? curve;
  final bool isPrivate;
  final bool isEncrypted;
  final String publicKeyFingerprint;
}

class ToolboxCryptoAsymmetricKeyPairResult {
  const ToolboxCryptoAsymmetricKeyPairResult({
    required this.algorithm,
    required this.publicKeyText,
    required this.publicKeyFingerprint,
    this.bits = 0,
    this.curve,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final String publicKeyText;
  final String publicKeyFingerprint;
  final int bits;
  final ToolboxCryptoEcCurve? curve;
}

class ToolboxCryptoAsymmetricSignatureResult {
  const ToolboxCryptoAsymmetricSignatureResult({
    required this.algorithm,
    required this.signatureText,
    required this.publicKeyFingerprint,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final String signatureText;
  final String publicKeyFingerprint;
}

class ToolboxCryptoAsymmetricVerifyResult {
  const ToolboxCryptoAsymmetricVerifyResult({
    required this.algorithm,
    required this.isValid,
    required this.publicKeyFingerprint,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final bool isValid;
  final String publicKeyFingerprint;
}

class ToolboxCryptoAsymmetricCipherResult {
  const ToolboxCryptoAsymmetricCipherResult({
    required this.algorithm,
    required this.cipherText,
    required this.publicKeyFingerprint,
    required this.cipherBytes,
  });

  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final String cipherText;
  final String publicKeyFingerprint;
  final int cipherBytes;
}
