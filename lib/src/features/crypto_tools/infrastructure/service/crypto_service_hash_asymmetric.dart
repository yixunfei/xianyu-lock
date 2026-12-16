import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/crypto/crypto_types.dart';
import '../../../../services/crypto_native/crypto_native.dart';
import '../../domain/asymmetric_crypto_models.dart';
import 'crypto_service_contracts.dart';
import 'crypto_service_decrypt.dart';

import 'package:meta/meta.dart';

@internal
mixin CryptoServiceHashAsymmetric on CryptoServiceDecrypt {
  ToolboxCryptoHashResult hashBytes({
    required Uint8List bytes,
    required ToolboxCryptoHashAlgorithm algorithm,
  }) {
    final digest = cryptoHashBytes(algorithm, bytes);
    return ToolboxCryptoHashResult(
      algorithm: algorithm,
      hex: cryptoHexDigest(digest),
      base64: base64Encode(digest),
    );
  }

  ToolboxCryptoAsymmetricKeyInfo inspectAsymmetricKey(String keyText) =>
      cryptoAsymmetricEngine.inspectAsymmetricKey(keyText);

  /// Reads only the bounded key wrapper fields needed for UI resource
  /// preflight. Full key and curve validation still occurs in the worker.
  ToolboxCryptoAsymmetricAlgorithm inspectAsymmetricKeyAlgorithm(
    String keyText,
  ) => cryptoAsymmetricEngine.inspectAsymmetricKeyAlgorithm(keyText);

  /// Reads only the bounded cipher wrapper algorithm for UI output admission.
  ToolboxCryptoAsymmetricAlgorithm inspectAsymmetricCipherAlgorithm(
    String cipherText,
  ) {
    return cryptoAsymmetricEngine.inspectAsymmetricCipherAlgorithm(cipherText);
  }

  ToolboxCryptoAsymmetricSignatureResult signBytesWithNativeKey({
    required Uint8List bytes,
    required CryptoNativeAsymmetricKey key,
  }) => cryptoAsymmetricEngine.signBytesWithNativeKey(bytes: bytes, key: key);

  Uint8List decryptBytesWithNativeKey({
    required String cipherText,
    required CryptoNativeAsymmetricKey key,
  }) => cryptoAsymmetricEngine.decryptBytesWithNativeKey(
    cipherText: cipherText,
    key: key,
  );

  ToolboxCryptoAsymmetricVerifyResult verifyBytes({
    required Uint8List bytes,
    required String publicKeyText,
    required String signatureText,
  }) {
    return cryptoAsymmetricEngine.verifyBytes(
      bytes: bytes,
      publicKeyText: publicKeyText,
      signatureText: signatureText,
    );
  }

  ToolboxCryptoAsymmetricCipherResult encryptBytesWithPublicKey({
    required Uint8List plainBytes,
    required String publicKeyText,
  }) {
    return cryptoAsymmetricEngine.encryptBytesWithPublicKey(
      plainBytes: plainBytes,
      publicKeyText: publicKeyText,
    );
  }
}
