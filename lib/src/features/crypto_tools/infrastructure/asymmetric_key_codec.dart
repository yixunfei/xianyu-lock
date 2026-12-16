import 'dart:convert';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';

import '../../../core/crypto/crypto_types.dart';
import '../../../services/crypto_native/crypto_native.dart';
import 'asymmetric_key_material.dart';

const int _maxPemCharacters = 96 * 1024;

final class AsymmetricKeyCodec {
  const AsymmetricKeyCodec();

  AsymmetricKeyMaterial parsePublicKey(String pem) {
    final material = _parse(pem, passphrase: null);
    if (material.isPrivate) {
      material.wipe();
      throw const ToolboxCryptoException(
        'An X.509 SubjectPublicKeyInfo public key is required.',
      );
    }
    return material;
  }

  AsymmetricKeyMaterial _parse(
    String pem, {
    required CryptoNativeCredentialHandle? passphrase,
  }) {
    if (pem.isEmpty || pem.length > _maxPemCharacters) {
      throw const ToolboxCryptoException('Key text is invalid.');
    }
    final pemBytes = Uint8List.fromList(utf8.encode(pem));
    try {
      return AsymmetricKeyMaterial(
        CryptoNative.parseAsymmetricKey(pem: pemBytes, passphrase: passphrase),
      );
    } on CryptoNativeException catch (error) {
      if (error.isAuthenticationFailure) {
        throw const ToolboxCryptoException(
          'Private key passphrase is incorrect or the key is damaged.',
        );
      }
      throw const ToolboxCryptoException('Key text is invalid or unsupported.');
    } finally {
      wipeSensitiveListBestEffort(pemBytes);
    }
  }

  String encodePublicKey(AsymmetricKeyMaterial material) {
    return _decodePem(encodePublicKeyBytes(material));
  }

  Uint8List encodePublicKeyBytes(AsymmetricKeyMaterial material) {
    return material.nativeKey.exportPublicKeyPem();
  }

  String fingerprint(AsymmetricKeyMaterial material) {
    final bytes = material.nativeKey.fingerprint();
    try {
      final buffer = StringBuffer();
      for (final byte in bytes) {
        buffer.write(byte.toRadixString(16).padLeft(2, '0'));
      }
      return buffer.toString();
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  String _decodePem(Uint8List encoded) {
    try {
      return utf8.decode(encoded, allowMalformed: false);
    } on FormatException {
      throw const ToolboxCryptoException('Native key export is invalid.');
    } finally {
      wipeSensitiveListBestEffort(encoded);
    }
  }
}
