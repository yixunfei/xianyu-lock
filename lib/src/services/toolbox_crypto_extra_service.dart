import 'dart:math' as math;

import '../features/crypto_tools/infrastructure/extra/crypto_extra_hmac.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_otp.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_password.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_policy.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_primitives.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_shamir.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_shamir_codec.dart';
import '../features/crypto_tools/infrastructure/extra/crypto_extra_shamir_math.dart';

export '../features/crypto_tools/infrastructure/extra/crypto_extra_contracts.dart';

class ToolboxCryptoExtraService extends CryptoExtraPrimitives
    with
        CryptoExtraHmac,
        CryptoExtraPassword,
        CryptoExtraOtp,
        CryptoExtraShamirMath,
        CryptoExtraShamirCodec,
        CryptoExtraShamir {
  static const int maxHmacInputBytes = cryptoExtraMaxHmacInputBytes;
  static const int maxHmacKeyBytes = cryptoExtraMaxHmacKeyBytes;
  static const int maxShamirSecretBytes = cryptoExtraMaxShamirSecretBytes;
  static const int maxShamirPasswordUtf8Bytes =
      cryptoExtraMaxShamirPasswordUtf8Bytes;
  static const int maxShamirSaltUtf8Bytes = cryptoExtraMaxShamirSaltUtf8Bytes;
  static const int minShamirThreshold = cryptoExtraMinShamirThreshold;
  static const int maxShamirThreshold = cryptoExtraMaxShamirThreshold;
  static const int maxShamirShareCount = cryptoExtraMaxShamirShareCount;
  static const int maxPasswordBatchCount = cryptoExtraMaxPasswordBatchCount;
  static const int recommendedMaxPasswordBatchCount =
      cryptoExtraRecommendedMaxPasswordBatchCount;
  static const int minPasswordLength = cryptoExtraMinPasswordLength;
  static const int maxPasswordLength = cryptoExtraMaxPasswordLength;
  static const int recommendedMinPasswordLength =
      cryptoExtraRecommendedMinPasswordLength;
  static const int recommendedMinPasswordSymbolSpace =
      cryptoExtraRecommendedMinPasswordSymbolSpace;
  static const int maxPasswordCustomCharacterSetUtf8Bytes =
      cryptoExtraMaxPasswordCustomCharacterSetUtf8Bytes;
  static const int maxPasswordExcludedCharactersUtf8Bytes =
      cryptoExtraMaxPasswordExcludedCharactersUtf8Bytes;
  static const int maxPassphraseSeparatorUtf8Bytes =
      cryptoExtraMaxPassphraseSeparatorUtf8Bytes;
  static const int minPassphraseWordCount = cryptoExtraMinPassphraseWordCount;
  static const int maxPassphraseWordCount = cryptoExtraMaxPassphraseWordCount;
  static const int defaultPassphraseWordCount =
      cryptoExtraDefaultPassphraseWordCount;
  static const double recommendedPassphraseEntropyBits =
      cryptoExtraRecommendedPassphraseEntropyBits;
  static const double recommendedPasswordEntropyBits =
      cryptoExtraRecommendedPasswordEntropyBits;
  static const int saltedPasswordMemoryKib = cryptoExtraSaltedPasswordMemoryKib;
  static const int saltedPasswordIterations =
      cryptoExtraSaltedPasswordIterations;
  static const int saltedPasswordParallelism =
      cryptoExtraSaltedPasswordParallelism;
  static const int saltedPasswordMinimumSaltBytes =
      cryptoExtraSaltedPasswordMinimumSaltBytes;
  static const String defaultPasswordExcludedCharacters =
      cryptoExtraDefaultPasswordExcludedCharacters;
  static const int minOtpDigits = cryptoExtraMinOtpDigits;
  static const int maxOtpDigits = cryptoExtraMaxOtpDigits;
  static const int minOtpSecretBytes = cryptoExtraMinOtpSecretBytes;
  static const int minimumRfcOtpSecretBytes =
      cryptoExtraMinimumRfcOtpSecretBytes;
  static const int recommendedOtpSecretBytes =
      cryptoExtraRecommendedOtpSecretBytes;
  static const int minOtpPeriodSeconds = cryptoExtraMinOtpPeriodSeconds;
  static const int recommendedMinOtpPeriodSeconds =
      cryptoExtraRecommendedMinOtpPeriodSeconds;
  static const int maxOtpPeriodSeconds = cryptoExtraMaxOtpPeriodSeconds;
  static const int maxOtpSecretCharacters = cryptoExtraMaxOtpSecretCharacters;
  static const int maxOtpAuthUriCharacters = cryptoExtraMaxOtpAuthUriCharacters;
  static const int maxOtpCounter = cryptoExtraMaxOtpCounter;
  static const int maxShamirSharePayloadBytes =
      cryptoExtraMaxShamirSharePayloadBytes;
  static const int maxShamirSharePayloadCharacters =
      cryptoExtraMaxShamirSharePayloadCharacters;
  static const int maxShamirShareTextCharacters =
      cryptoExtraMaxShamirShareTextCharacters;
  static const int maxShamirRecoveryInputLines =
      cryptoExtraMaxShamirRecoveryInputLines;
  static const int maxShamirRecoveryInputCharacters =
      cryptoExtraMaxShamirRecoveryInputCharacters;
  static const int maxShamirDecodedShareBytes =
      cryptoExtraMaxShamirDecodedShareBytes;
  static const int maxShamirRecoveryWorkUnits =
      cryptoExtraMaxShamirRecoveryWorkUnits;

  static String generateSaltText({int bytes = 16, math.Random? random}) {
    return cryptoExtraGenerateSaltText(bytes: bytes, random: random);
  }
}
