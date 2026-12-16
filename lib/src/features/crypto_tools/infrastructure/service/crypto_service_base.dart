import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

import '../asymmetric_crypto_engine.dart';
import '../root_key_derivation.dart';

const String cryptoKeyFileBundleDomain = 'cipher_vault_keyfile_bundle_v1';
const int cryptoMaxProtectedMetadataBytes = 64 * 1024;
const int cryptoMaxProtectedMetadataCipherBytes =
    cryptoMaxProtectedMetadataBytes + 32;
const int cryptoMaxStageCount = 8;
const int cryptoMaxSaltBytes = 64;
const int cryptoOpaqueSaltBytes = 16;
const int cryptoOpaqueMetadataNonceBytes = 12;
const int cryptoGcmTagBytes = 16;
const int cryptoMinimumPayloadPaddingBytes = 16;
const int cryptoBaselinePayloadPaddingBytes = 255;
const int cryptoMaximumPayloadPaddingBytes = 1024 * 1024;
const String cryptoPayloadPaddingMode = 'adaptive-random-v1';
final math.Random cryptoSecureRandom = CryptoNativeRandom();
final Uint8List cryptoOpaqueEnvelopeMagic = Uint8List.fromList(
  utf8.encode('CVTENC01'),
);

String cryptoGenerateDerivationSaltText() {
  final bytes = Uint8List(16);
  try {
    for (var index = 0; index < bytes.length; index += 1) {
      bytes[index] = cryptoSecureRandom.nextInt(256);
    }
    return base64UrlEncode(bytes).replaceAll('=', '');
  } finally {
    wipeSensitiveListBestEffort(bytes);
  }
}

@internal
abstract class CryptoServiceBase {
  CryptoServiceBase({
    this.onArgon2idInvocation,
    this.onKeyFileBundleAllocation,
    this.onSensitiveBytesWiped,
  });

  final void Function()? onArgon2idInvocation;
  final void Function(int bytes)? onKeyFileBundleAllocation;
  final void Function(String label, Uint8List bytes)? onSensitiveBytesWiped;

  late final RootKeyDerivation cryptoKdf = RootKeyDerivation(
    onArgon2idInvocation: onArgon2idInvocation,
  );

  @internal
  RootKeyDerivation get fileCryptoRootKeyDerivation => cryptoKdf;

  late final AsymmetricCryptoEngine cryptoAsymmetricEngine =
      AsymmetricCryptoEngine(onSensitiveBytesWiped: onSensitiveBytesWiped);

  @internal
  AsymmetricCryptoEngine get fileCryptoAsymmetricEngine =>
      cryptoAsymmetricEngine;
}
