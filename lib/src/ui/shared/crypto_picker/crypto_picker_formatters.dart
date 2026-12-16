import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_sha256.dart';

import '../../../services/toolbox_crypto_extra_service.dart';
import '../../../services/toolbox_crypto_service.dart';

String formatCryptoBytes(int bytes) {
  if (bytes < 1024) {
    return '$bytes B';
  }
  final units = <String>['KB', 'MB', 'GB'];
  var value = bytes / 1024.0;
  var unit = units.first;
  for (var index = 1; index < units.length && value >= 1024; index += 1) {
    value /= 1024.0;
    unit = units[index];
  }
  return '${value.toStringAsFixed(value >= 10 ? 1 : 2)} $unit';
}

String cryptoSha256Short(Uint8List bytes) {
  final digest = sha256.convert(bytes).toString();
  return digest.substring(0, 16);
}

String cryptoAlgorithmKey(ToolboxCryptoAlgorithm algorithm) {
  return switch (algorithm) {
    ToolboxCryptoAlgorithm.aesGcm => 'toolbox.crypto.algorithm.aes_gcm',
    ToolboxCryptoAlgorithm.xchacha20Poly1305 =>
      'toolbox.crypto.algorithm.xchacha20_poly1305',
    ToolboxCryptoAlgorithm.twofishGcm => 'toolbox.crypto.algorithm.twofish_gcm',
    ToolboxCryptoAlgorithm.camelliaGcm =>
      'toolbox.crypto.algorithm.camellia_gcm',
    ToolboxCryptoAlgorithm.serpentGcm => 'toolbox.crypto.algorithm.serpent_gcm',
    ToolboxCryptoAlgorithm.kuznyechikGcm =>
      'toolbox.crypto.algorithm.kuznyechik_gcm',
    ToolboxCryptoAlgorithm.aesXchacha20Poly1305 =>
      'toolbox.crypto.algorithm.aes_xchacha20',
    ToolboxCryptoAlgorithm.sm4Gcm => 'toolbox.crypto.algorithm.sm4_gcm',
    ToolboxCryptoAlgorithm.aesTwofishGcm =>
      'toolbox.crypto.algorithm.aes_twofish',
    ToolboxCryptoAlgorithm.aesCamelliaGcm =>
      'toolbox.crypto.algorithm.aes_camellia',
    ToolboxCryptoAlgorithm.aesTwofishCamelliaGcm =>
      'toolbox.crypto.algorithm.aes_twofish_camellia',
    ToolboxCryptoAlgorithm.aesSerpentKuznyechikGcm =>
      'toolbox.crypto.algorithm.aes_serpent_kuznyechik',
    ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikGcm =>
      'toolbox.crypto.algorithm.full_five_cascade',
    ToolboxCryptoAlgorithm.aesSm4Gcm => 'toolbox.crypto.algorithm.aes_sm4',
    ToolboxCryptoAlgorithm.sm4SerpentKuznyechikGcm =>
      'toolbox.crypto.algorithm.sm4_serpent_kuznyechik',
    ToolboxCryptoAlgorithm.aesTwofishCamelliaSerpentKuznyechikSm4Gcm =>
      'toolbox.crypto.algorithm.full_six_cascade',
    ToolboxCryptoAlgorithm.aesXchacha20TwofishCamelliaSerpentKuznyechikSm4Gcm =>
      'toolbox.crypto.algorithm.full_seven_cascade',
    ToolboxCryptoAlgorithm.customCascade =>
      'toolbox.crypto.algorithm.custom_cascade',
  };
}

String cryptoStrengthKey(ToolboxCryptoStrength strength) {
  return switch (strength) {
    ToolboxCryptoStrength.standard => 'toolbox.crypto.strength.standard',
    ToolboxCryptoStrength.strong => 'toolbox.crypto.strength.strong',
    ToolboxCryptoStrength.extreme => 'toolbox.crypto.strength.extreme',
  };
}

String cryptoKeyBitsKey(ToolboxCryptoKeyBits keyBits) {
  return switch (keyBits) {
    ToolboxCryptoKeyBits.bits256 => 'toolbox.crypto.key_bits.256',
    ToolboxCryptoKeyBits.bits512 => 'toolbox.crypto.key_bits.512',
    ToolboxCryptoKeyBits.bits1024 => 'toolbox.crypto.key_bits.1024',
    ToolboxCryptoKeyBits.bits2048 => 'toolbox.crypto.key_bits.2048',
    ToolboxCryptoKeyBits.bits4096 => 'toolbox.crypto.key_bits.4096',
  };
}

String cryptoCascadeKey(ToolboxCryptoCascadeCipher cipher) {
  return switch (cipher) {
    ToolboxCryptoCascadeCipher.aes => 'toolbox.crypto.algorithm.aes_gcm',
    ToolboxCryptoCascadeCipher.xchacha20 =>
      'toolbox.crypto.algorithm.xchacha20_poly1305',
    ToolboxCryptoCascadeCipher.twofish =>
      'toolbox.crypto.algorithm.twofish_gcm',
    ToolboxCryptoCascadeCipher.camellia =>
      'toolbox.crypto.algorithm.camellia_gcm',
    ToolboxCryptoCascadeCipher.serpent =>
      'toolbox.crypto.algorithm.serpent_gcm',
    ToolboxCryptoCascadeCipher.kuznyechik =>
      'toolbox.crypto.algorithm.kuznyechik_gcm',
    ToolboxCryptoCascadeCipher.sm4 => 'toolbox.crypto.algorithm.sm4_gcm',
  };
}

String cryptoAsymmetricAlgorithmKey(
  ToolboxCryptoAsymmetricAlgorithm algorithm,
) {
  return switch (algorithm) {
    ToolboxCryptoAsymmetricAlgorithm.mlDsa65 =>
      'toolbox.crypto.asymmetric.algorithm.ml_dsa_65',
    ToolboxCryptoAsymmetricAlgorithm.ecP256 =>
      'toolbox.crypto.asymmetric.algorithm.ec_p256',
    ToolboxCryptoAsymmetricAlgorithm.sm2P256v1 =>
      'toolbox.crypto.asymmetric.algorithm.sm2_p256v1',
  };
}

String cryptoHmacAlgorithmKey(ToolboxCryptoHmacAlgorithm algorithm) {
  return switch (algorithm) {
    ToolboxCryptoHmacAlgorithm.sha1 => 'toolbox.crypto.hash.algorithm.sha1',
    ToolboxCryptoHmacAlgorithm.sha256 => 'toolbox.crypto.hash.algorithm.sha256',
    ToolboxCryptoHmacAlgorithm.sha512 => 'toolbox.crypto.hash.algorithm.sha512',
    ToolboxCryptoHmacAlgorithm.sm3 => 'toolbox.crypto.hash.algorithm.sm3',
  };
}
