import 'dart:typed_data';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import 'asymmetric_key_material.dart';

final class AsymmetricSignatureValue {
  const AsymmetricSignatureValue({required this.suite, required this.bytes});

  final String suite;
  final Uint8List bytes;
}

final class AsymmetricSignatureEngine {
  const AsymmetricSignatureEngine();

  AsymmetricSignatureValue sign(AsymmetricKeyMaterial key, Uint8List message) {
    key.requirePrivate();
    try {
      return AsymmetricSignatureValue(
        suite: _suite(key),
        bytes: key.nativeKey.sign(message),
      );
    } on CryptoNativeException {
      throw const ToolboxCryptoException('Asymmetric signing failed.');
    }
  }

  bool verify({
    required AsymmetricKeyMaterial key,
    required Uint8List message,
    required String suite,
    required Uint8List signature,
  }) {
    if (suite != _suite(key)) {
      return false;
    }
    try {
      return key.nativeKey.verify(message: message, signature: signature);
    } on CryptoNativeException {
      return false;
    }
  }

  String _suite(AsymmetricKeyMaterial key) {
    return switch (key.algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 => 'ML-DSA-65',
      ToolboxCryptoAsymmetricAlgorithm.ec => switch (key.curve!) {
        ToolboxCryptoEcCurve.p256 => 'ES256',
        ToolboxCryptoEcCurve.p384 => 'ES384',
        ToolboxCryptoEcCurve.p521 => 'ES512',
        ToolboxCryptoEcCurve.sm2p256v1 => throw StateError(
          'SM2 is not an ECDSA suite.',
        ),
      },
      ToolboxCryptoAsymmetricAlgorithm.sm2 => 'SM2SM3',
    };
  }
}
