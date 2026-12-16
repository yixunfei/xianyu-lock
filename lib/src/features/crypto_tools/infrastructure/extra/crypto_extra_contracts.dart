import 'dart:convert';
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';
import '../../../../services/crypto_native/crypto_native.dart';

enum ToolboxCryptoHmacAlgorithm { sha1, sha256, sha512, sm3 }

extension ToolboxCryptoHmacAlgorithmInfo on ToolboxCryptoHmacAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoHmacAlgorithm.sha1 => 'sha1',
      ToolboxCryptoHmacAlgorithm.sha256 => 'sha256',
      ToolboxCryptoHmacAlgorithm.sha512 => 'sha512',
      ToolboxCryptoHmacAlgorithm.sm3 => 'sm3',
    };
  }
}

enum ToolboxCryptoPasswordMode { password, passphrase, derivation }

enum ToolboxCryptoOtpAlgorithm { sha1, sha256, sha512 }

enum ToolboxOtpAuthType { totp, hotp }

extension ToolboxCryptoOtpAlgorithmInfo on ToolboxCryptoOtpAlgorithm {
  String get id {
    return switch (this) {
      ToolboxCryptoOtpAlgorithm.sha1 => 'sha1',
      ToolboxCryptoOtpAlgorithm.sha256 => 'sha256',
      ToolboxCryptoOtpAlgorithm.sha512 => 'sha512',
    };
  }
}

class ToolboxCryptoExtraException implements Exception {
  const ToolboxCryptoExtraException(this.message);

  final String message;

  @override
  String toString() => message;
}

class ToolboxCryptoHmacResult {
  const ToolboxCryptoHmacResult({
    required this.algorithm,
    required this.hex,
    required this.base64,
    required this.inputBytes,
    required this.keyBytes,
  });

  final ToolboxCryptoHmacAlgorithm algorithm;
  final String hex;
  final String base64;
  final int inputBytes;
  final int keyBytes;
}

class ToolboxCryptoPasswordResult {
  const ToolboxCryptoPasswordResult({
    required this.mode,
    required this.value,
    required this.entropyBits,
    required this.symbolSpace,
  });

  final ToolboxCryptoPasswordMode mode;
  final String value;
  final double entropyBits;
  final int symbolSpace;
}

enum ToolboxCryptoPasswordTextField {
  customCharacterSet,
  excludedCharacters,
  separator,
}

enum ToolboxCryptoPasswordTextIssue { tooLarge, malformedUnicode, emptyPool }

/// A stable, non-localized validation outcome for password-generator text.
///
/// UI code can localize [field] and [issue] without exposing an arbitrary
/// platform exception. The exception is also a [ToolboxCryptoExtraException]
/// so existing callers that only need a closed application error keep working.
class ToolboxCryptoPasswordInputException extends ToolboxCryptoExtraException {
  const ToolboxCryptoPasswordInputException({required this.issue, this.field})
    : super('Password generator input is invalid.');

  final ToolboxCryptoPasswordTextField? field;
  final ToolboxCryptoPasswordTextIssue issue;
}

class ToolboxCryptoPasswordGenerationEstimate {
  const ToolboxCryptoPasswordGenerationEstimate({
    required this.mode,
    required this.entropyBits,
    required this.symbolSpace,
  });

  final ToolboxCryptoPasswordMode mode;
  final double entropyBits;
  final int symbolSpace;
}

class ToolboxCryptoOtpResult {
  const ToolboxCryptoOtpResult({
    required this.algorithm,
    required this.code,
    required this.counter,
    required this.digits,
    this.secondsRemaining,
  });

  final ToolboxCryptoOtpAlgorithm algorithm;
  final String code;
  final int counter;
  final int digits;
  final int? secondsRemaining;
}

class ToolboxCryptoHotpBatchInput {
  const ToolboxCryptoHotpBatchInput({
    required this.secretBytes,
    required this.counter,
    required this.digits,
    required this.algorithm,
  });

  /// Caller-owned secret. The synchronous batch call does not retain it; the
  /// caller remains responsible for wiping it after the call returns.
  final Uint8List secretBytes;
  final int counter;
  final int digits;
  final ToolboxCryptoOtpAlgorithm algorithm;
}

class ToolboxOtpAuthUri {
  const ToolboxOtpAuthUri({
    required this.type,
    required this.secret,
    required this.accountName,
    required this.algorithm,
    required this.digits,
    required this.issuer,
    required this.periodSeconds,
    required this.counter,
    required this.unknownParameters,
  });

  final ToolboxOtpAuthType type;
  final String secret;
  final String accountName;
  final ToolboxCryptoOtpAlgorithm algorithm;
  final int digits;
  final String? issuer;
  final int? periodSeconds;
  final int? counter;
  final Map<String, String> unknownParameters;
}

class ToolboxCryptoShamirShare {
  const ToolboxCryptoShamirShare({
    required this.threshold,
    required this.index,
    required this.bytes,
    required this.text,
    required this.fingerprint,
    required this.setId,
  });

  final int threshold;
  final int index;
  final Uint8List bytes;
  final String text;
  final String fingerprint;
  final String setId;
}

class ToolboxCryptoShamirSplitResult {
  const ToolboxCryptoShamirSplitResult({
    required this.threshold,
    required this.shareCount,
    required this.secretBytes,
    required this.shares,
    required this.setId,
  });

  final int threshold;
  final int shareCount;
  final int secretBytes;
  final List<ToolboxCryptoShamirShare> shares;
  final String setId;
}

class ToolboxCryptoShamirRecoverResult {
  const ToolboxCryptoShamirRecoverResult({
    required this.threshold,
    required this.usedShares,
    required this.secretBytes,
    required this.setId,
  });

  final int threshold;
  final int usedShares;
  final Uint8List secretBytes;
  final String setId;

  String? get utf8Text {
    try {
      return utf8.decode(secretBytes);
    } on FormatException {
      return null;
    }
  }

  String get base64 => base64Encode(secretBytes);
}

class ToolboxCryptoSaltedPasswordDefinition {
  const ToolboxCryptoSaltedPasswordDefinition({
    required this.definitionBytes,
    required this.memoryKib,
    required this.iterations,
    required this.parallelism,
    required this.fingerprint,
    required this.workspaceProtection,
  });

  final Uint8List definitionBytes;
  final int memoryKib;
  final int iterations;
  final int parallelism;
  final String fingerprint;
  final CryptoNativeMemoryProtection workspaceProtection;

  void dispose() => wipeSensitiveBytes(definitionBytes);
}
