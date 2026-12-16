import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_service.dart';

final class NativeAsymmetricKeyTestFixture {
  const NativeAsymmetricKeyTestFixture._({
    required this.key,
    required this.algorithm,
    required this.publicKeyText,
    required this.publicKeyFingerprint,
  });

  factory NativeAsymmetricKeyTestFixture.generate({
    required ToolboxCryptoAsymmetricAlgorithm algorithm,
    ToolboxCryptoEcCurve curve = ToolboxCryptoEcCurve.p256,
  }) {
    final nativeAlgorithm = switch (algorithm) {
      ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
        CryptoNativeAsymmetricAlgorithm.mlDsa65,
      ToolboxCryptoAsymmetricAlgorithm.ec => switch (curve) {
        ToolboxCryptoEcCurve.p256 => CryptoNativeAsymmetricAlgorithm.p256,
        ToolboxCryptoEcCurve.p384 => CryptoNativeAsymmetricAlgorithm.p384,
        ToolboxCryptoEcCurve.p521 => CryptoNativeAsymmetricAlgorithm.p521,
        ToolboxCryptoEcCurve.sm2p256v1 => throw ArgumentError.value(
          curve,
          'curve',
          'SM2 requires the SM2 algorithm.',
        ),
      },
      ToolboxCryptoAsymmetricAlgorithm.sm2 =>
        CryptoNativeAsymmetricAlgorithm.sm2,
    };
    final key = CryptoNative.generateAsymmetricKey(algorithm: nativeAlgorithm);
    final publicBytes = key.exportPublicKeyPem();
    final fingerprintBytes = key.fingerprint();
    try {
      return NativeAsymmetricKeyTestFixture._(
        key: key,
        algorithm: algorithm,
        publicKeyText: utf8.decode(publicBytes, allowMalformed: false),
        publicKeyFingerprint: _hex(fingerprintBytes),
      );
    } catch (_) {
      key.dispose();
      rethrow;
    } finally {
      publicBytes.fillRange(0, publicBytes.length, 0);
      fingerprintBytes.fillRange(0, fingerprintBytes.length, 0);
    }
  }

  final CryptoNativeAsymmetricKey key;
  final ToolboxCryptoAsymmetricAlgorithm algorithm;
  final String publicKeyText;
  final String publicKeyFingerprint;

  Uint8List exportPrivateKeyToFile({
    required String path,
    CryptoNativeCredentialHandle? passphrase,
  }) => key.exportPrivateKeyToFile(path: path, passphrase: passphrase);

  void dispose() => key.dispose();

  static String _hex(Uint8List bytes) {
    final output = StringBuffer();
    for (final byte in bytes) {
      output.write(byte.toRadixString(16).padLeft(2, '0'));
    }
    return output.toString();
  }
}
