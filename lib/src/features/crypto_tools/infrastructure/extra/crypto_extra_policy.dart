import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native_random.dart';

const int cryptoExtraMaxHmacInputBytes = 8 * 1024 * 1024;
const int cryptoExtraMaxHmacKeyBytes = 64 * 1024;
const int cryptoExtraMaxShamirSecretBytes = 64 * 1024;
const int cryptoExtraMaxShamirPasswordUtf8Bytes = 16 * 1024;
const int cryptoExtraMaxShamirSaltUtf8Bytes = 4 * 1024;
const int cryptoExtraMinShamirThreshold = 2;
const int cryptoExtraMaxShamirThreshold = 10;
const int cryptoExtraMaxShamirShareCount = 16;
const int cryptoExtraMaxPasswordBatchCount = 50;
const int cryptoExtraRecommendedMaxPasswordBatchCount = 10;
const int cryptoExtraMinPasswordLength = 1;
const int cryptoExtraMaxPasswordLength = 128;
const int cryptoExtraRecommendedMinPasswordLength = 16;
const int cryptoExtraRecommendedMinPasswordSymbolSpace = 26;
const int cryptoExtraMaxPasswordCustomCharacterSetUtf8Bytes = 4 * 1024;
const int cryptoExtraMaxPasswordExcludedCharactersUtf8Bytes = 4 * 1024;
const int cryptoExtraMaxPassphraseSeparatorUtf8Bytes = 64;
const int cryptoExtraMinPassphraseWordCount = 1;
const int cryptoExtraMaxPassphraseWordCount = 20;
// [L-07] Increased from 13 to 14 words. With a 70-word list (log₂(70) ≈
// 6.13 bits/word), 13 words gives only ~79.7 bits of entropy — just below
// the 80-bit threshold claimed by cryptoExtraRecommendedPassphraseEntropyBits.
// 14 words gives ~85.8 bits, comfortably exceeding it.
const int cryptoExtraDefaultPassphraseWordCount = 14;
const double cryptoExtraRecommendedPassphraseEntropyBits = 80;
const double cryptoExtraRecommendedPasswordEntropyBits = 80;
// New salted-password definitions use the mobile standard Argon2id v1.3
// profile. There is intentionally no PBKDF2 compatibility reader.
const int cryptoExtraSaltedPasswordMemoryKib = 64 * 1024;
const int cryptoExtraSaltedPasswordIterations = 3;
const int cryptoExtraSaltedPasswordParallelism = 1;
const int cryptoExtraSaltedPasswordMinimumSaltBytes = 16;
const String cryptoExtraDefaultPasswordExcludedCharacters = '0Ool1I|';
const int cryptoExtraMinOtpDigits = 6;
const int cryptoExtraMaxOtpDigits = 8;
const int cryptoExtraMinOtpSecretBytes = 1;
const int cryptoExtraMinimumRfcOtpSecretBytes = 16;
const int cryptoExtraRecommendedOtpSecretBytes = 20;
const int cryptoExtraMinOtpPeriodSeconds = 1;
const int cryptoExtraRecommendedMinOtpPeriodSeconds = 10;
const int cryptoExtraMaxOtpPeriodSeconds = 300;
const int cryptoExtraMaxOtpSecretCharacters = 1024;
const int cryptoExtraMaxOtpAuthUriCharacters = 8192;
const int cryptoExtraMaxOtpCounter = 0x7fffffffffffffff;
const String cryptoExtraBase32Alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const String cryptoExtraShamirPrefix = 'vss1';
const List<int> cryptoExtraShamirWrappedSecretMagic = <int>[
  0x43,
  0x56,
  0x54,
  0x53,
  0x53,
  0x31,
];
const int cryptoExtraShamirSetIdBytes = 16;
const int cryptoExtraShamirNonceBytes = 16;
const int cryptoExtraShamirTagBytes = 32;
const int cryptoExtraShamirLengthBytes = 4;
const int cryptoExtraMaxShamirSharePayloadBytes =
    cryptoExtraMaxShamirSecretBytes +
    6 +
    1 +
    cryptoExtraShamirSetIdBytes +
    cryptoExtraShamirNonceBytes +
    cryptoExtraShamirLengthBytes +
    cryptoExtraShamirTagBytes;
const int cryptoExtraMaxShamirSharePayloadCharacters =
    ((cryptoExtraMaxShamirSharePayloadBytes + 2) ~/ 3) * 4;
const int cryptoExtraMaxShamirShareTextCharacters =
    51 + cryptoExtraMaxShamirSharePayloadCharacters;
const int cryptoExtraMaxShamirRecoveryInputLines =
    cryptoExtraMaxShamirShareCount;
const int cryptoExtraMaxShamirRecoveryInputCharacters =
    cryptoExtraMaxShamirShareTextCharacters *
        cryptoExtraMaxShamirRecoveryInputLines +
    (cryptoExtraMaxShamirRecoveryInputLines - 1) * 2;
const int cryptoExtraMaxShamirDecodedShareBytes =
    cryptoExtraMaxShamirSharePayloadBytes * cryptoExtraMaxShamirShareCount;
const int cryptoExtraMaxShamirRecoveryWorkUnits = 16 * 1024 * 1024;
const int cryptoExtraMaxShamirRecoveryCombinations = 512;
const String cryptoExtraSaltedPasswordPrefix = 'vspwd1';
final math.Random cryptoExtraSecureRandom = CryptoNativeRandom();

String cryptoExtraGenerateSaltText({int bytes = 16, math.Random? random}) {
  final normalizedBytes = bytes.clamp(8, 64).toInt();
  final rng = random ?? cryptoExtraSecureRandom;
  final saltBytes = Uint8List(normalizedBytes);
  try {
    for (var index = 0; index < saltBytes.length; index += 1) {
      saltBytes[index] = rng.nextInt(256);
    }
    return base64UrlEncode(saltBytes).replaceAll('=', '');
  } finally {
    wipeSensitiveListBestEffort(saltBytes);
  }
}
