import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';
import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';
import 'crypto_extra_primitives.dart';

@internal
mixin CryptoExtraOtp on CryptoExtraPrimitives {
  String generateOtpSecret({int bytes = 20, math.Random? random}) {
    if (bytes < cryptoExtraMinOtpSecretBytes || bytes > 64) {
      throw const ToolboxCryptoExtraException(
        'OTP secret byte length is outside the supported range.',
      );
    }
    final rng = random ?? cryptoExtraSecureRandom;
    final secretBytes = Uint8List(bytes);
    try {
      for (var index = 0; index < secretBytes.length; index += 1) {
        secretBytes[index] = rng.nextInt(256);
      }
      return encodeBase32(secretBytes);
    } finally {
      wipeSensitiveListBestEffort(secretBytes);
    }
  }

  String encodeBase32(Uint8List bytes) {
    if (bytes.isEmpty) {
      throw const ToolboxCryptoExtraException('OTP secret is empty.');
    }
    final buffer = StringBuffer();
    var bitBuffer = 0;
    var bitCount = 0;
    for (final byte in bytes) {
      bitBuffer = (bitBuffer << 8) | (byte & 0xff);
      bitCount += 8;
      while (bitCount >= 5) {
        final index = (bitBuffer >> (bitCount - 5)) & 31;
        buffer.write(cryptoExtraBase32Alphabet[index]);
        bitCount -= 5;
      }
    }
    if (bitCount > 0) {
      final index = (bitBuffer << (5 - bitCount)) & 31;
      buffer.write(cryptoExtraBase32Alphabet[index]);
    }
    return buffer.toString();
  }

  Uint8List decodeBase32Secret(String secret) {
    if (secret.length > cryptoExtraMaxOtpSecretCharacters) {
      throw const ToolboxCryptoExtraException('OTP secret is too large.');
    }
    final normalized = secret.toUpperCase().replaceAll(RegExp(r'[\s\-=]'), '');
    if (normalized.isEmpty) {
      throw const ToolboxCryptoExtraException('OTP secret is required.');
    }
    if (normalized.length > cryptoExtraMaxOtpSecretCharacters) {
      throw const ToolboxCryptoExtraException('OTP secret is too large.');
    }
    var bitBuffer = 0;
    var bitCount = 0;
    final output = <int>[];
    for (final codeUnit in normalized.codeUnits) {
      final char = String.fromCharCode(codeUnit);
      final value = cryptoExtraBase32Alphabet.indexOf(char);
      if (value < 0) {
        throw const ToolboxCryptoExtraException('OTP secret is not Base32.');
      }
      bitBuffer = (bitBuffer << 5) | value;
      bitCount += 5;
      while (bitCount >= 8) {
        output.add((bitBuffer >> (bitCount - 8)) & 0xff);
        bitCount -= 8;
      }
    }
    if (output.isEmpty) {
      throw const ToolboxCryptoExtraException('OTP secret has no full byte.');
    }
    return Uint8List.fromList(output);
  }

  ToolboxCryptoOtpResult hotp({
    required String secret,
    required int counter,
    required int digits,
    required ToolboxCryptoOtpAlgorithm algorithm,
  }) {
    _validateOtpDigits(digits);
    if (counter < 0 || counter > cryptoExtraMaxOtpCounter) {
      throw const ToolboxCryptoExtraException('HOTP counter is out of range.');
    }
    final secretBytes = decodeBase32Secret(secret);
    try {
      return hotpBytes(
        secretBytes: secretBytes,
        counter: counter,
        digits: digits,
        algorithm: algorithm,
      );
    } finally {
      wipeSensitiveListBestEffort(secretBytes);
    }
  }

  /// Calculates HOTP directly from caller-owned bytes without creating an
  /// immutable Base32 String. The caller remains responsible for wiping the
  /// secret buffer after this synchronous call returns.
  ToolboxCryptoOtpResult hotpBytes({
    required Uint8List secretBytes,
    required int counter,
    required int digits,
    required ToolboxCryptoOtpAlgorithm algorithm,
  }) {
    _validateOtpDigits(digits);
    if (secretBytes.isEmpty ||
        secretBytes.length > cryptoExtraMaxOtpSecretCharacters) {
      throw const ToolboxCryptoExtraException(
        'OTP secret byte length is invalid.',
      );
    }
    if (counter < 0 || counter > cryptoExtraMaxOtpCounter) {
      throw const ToolboxCryptoExtraException('HOTP counter is out of range.');
    }
    final code = _otpCode(
      secretBytes: secretBytes,
      counter: counter,
      digits: digits,
      algorithm: algorithm,
    );
    return ToolboxCryptoOtpResult(
      algorithm: algorithm,
      code: code,
      counter: counter,
      digits: digits,
    );
  }

  List<ToolboxCryptoOtpResult> hotpBatchBytes(
    List<ToolboxCryptoHotpBatchInput> inputs,
  ) {
    if (inputs.isEmpty) {
      return const <ToolboxCryptoOtpResult>[];
    }
    if (inputs.length > 500) {
      throw const ToolboxCryptoExtraException('OTP batch is too large.');
    }
    for (final input in inputs) {
      _validateOtpDigits(input.digits);
      if (input.secretBytes.isEmpty ||
          input.secretBytes.length > cryptoExtraMaxOtpSecretCharacters ||
          input.counter < 0 ||
          input.counter > cryptoExtraMaxOtpCounter) {
        throw const ToolboxCryptoExtraException('OTP batch input is invalid.');
      }
    }
    try {
      final codes = CryptoNative.hotpBatch(
        inputs
            .map(
              (input) => CryptoNativeHotpInput(
                algorithm: _nativeOtpAlgorithm(input.algorithm),
                secret: input.secretBytes,
                counter: input.counter,
                digits: input.digits,
              ),
            )
            .toList(growable: false),
      );
      return List<ToolboxCryptoOtpResult>.unmodifiable(
        List<ToolboxCryptoOtpResult>.generate(
          inputs.length,
          (index) => ToolboxCryptoOtpResult(
            algorithm: inputs[index].algorithm,
            code: codes[index].toString().padLeft(inputs[index].digits, '0'),
            counter: inputs[index].counter,
            digits: inputs[index].digits,
          ),
          growable: false,
        ),
      );
    } on Object {
      throw const ToolboxCryptoExtraException('OTP calculation failed.');
    }
  }

  ToolboxCryptoOtpResult totp({
    required String secret,
    required DateTime timestamp,
    required int periodSeconds,
    required int digits,
    required ToolboxCryptoOtpAlgorithm algorithm,
  }) {
    final secretBytes = decodeBase32Secret(secret);
    try {
      return totpBytes(
        secretBytes: secretBytes,
        timestamp: timestamp,
        periodSeconds: periodSeconds,
        digits: digits,
        algorithm: algorithm,
      );
    } finally {
      wipeSensitiveListBestEffort(secretBytes);
    }
  }

  /// Calculates TOTP directly from caller-owned bytes. See [hotpBytes].
  ToolboxCryptoOtpResult totpBytes({
    required Uint8List secretBytes,
    required DateTime timestamp,
    required int periodSeconds,
    required int digits,
    required ToolboxCryptoOtpAlgorithm algorithm,
  }) {
    _validateOtpDigits(digits);
    if (periodSeconds < cryptoExtraMinOtpPeriodSeconds ||
        periodSeconds > cryptoExtraMaxOtpPeriodSeconds) {
      throw const ToolboxCryptoExtraException('TOTP period is out of range.');
    }
    if (timestamp.microsecondsSinceEpoch < 0) {
      throw ArgumentError.value(timestamp, 'timestamp');
    }
    final unixSeconds = timestamp.toUtc().millisecondsSinceEpoch ~/ 1000;
    final counter = unixSeconds ~/ periodSeconds;
    final result = hotpBytes(
      secretBytes: secretBytes,
      counter: counter,
      digits: digits,
      algorithm: algorithm,
    );
    return ToolboxCryptoOtpResult(
      algorithm: algorithm,
      code: result.code,
      counter: counter,
      digits: digits,
      secondsRemaining: periodSeconds - (unixSeconds % periodSeconds),
    );
  }

  ToolboxOtpAuthUri parseOtpAuthUri(String value) {
    final parsed = _parseOtpAuthUriStructure(value);
    final parameters = parsed.parameters;
    final secret = _takeCanonicalOtpAuthSecret(parameters);
    final label = _parseOtpAuthLabel(
      parsed.rawLabel,
      parameters.remove('issuer'),
    );
    final algorithm = _takeOtpAuthAlgorithm(parameters);
    final digits = _takeOtpAuthDigits(parameters);
    final timing = _takeOtpAuthTiming(parsed.type, parameters);

    return ToolboxOtpAuthUri(
      type: parsed.type,
      secret: secret,
      accountName: label.accountName,
      algorithm: algorithm,
      digits: digits,
      issuer: label.issuer,
      periodSeconds: timing.periodSeconds,
      counter: timing.counter,
      unknownParameters: Map<String, String>.unmodifiable(parameters),
    );
  }

  ({ToolboxOtpAuthType type, String rawLabel, Map<String, String> parameters})
  _parseOtpAuthUriStructure(String value) {
    if (value.length > cryptoExtraMaxOtpAuthUriCharacters) {
      throw const ToolboxCryptoExtraException(
        'OTP Auth URI length is invalid.',
      );
    }
    final input = value.trim();
    if (input.isEmpty || input.length > cryptoExtraMaxOtpAuthUriCharacters) {
      throw const ToolboxCryptoExtraException(
        'OTP Auth URI length is invalid.',
      );
    }
    final uri = Uri.tryParse(input);
    if (uri == null ||
        uri.scheme.toLowerCase() != 'otpauth' ||
        uri.hasFragment ||
        uri.hasPort ||
        uri.userInfo.isNotEmpty) {
      throw const ToolboxCryptoExtraException('OTP Auth URI is invalid.');
    }
    final type = switch (uri.host.toLowerCase()) {
      'totp' => ToolboxOtpAuthType.totp,
      'hotp' => ToolboxOtpAuthType.hotp,
      _ => throw const ToolboxCryptoExtraException(
        'OTP Auth URI type is unsupported.',
      ),
    };
    if (uri.pathSegments.length != 1) {
      throw const ToolboxCryptoExtraException('OTP Auth label is invalid.');
    }
    final rawLabel = uri.pathSegments.single.trim();
    if (rawLabel.isEmpty || rawLabel.length > 512) {
      throw const ToolboxCryptoExtraException('OTP Auth label is invalid.');
    }
    final parameters = <String, String>{};
    for (final entry in uri.queryParametersAll.entries) {
      final name = entry.key.toLowerCase();
      if (entry.value.length != 1 || parameters.containsKey(name)) {
        throw const ToolboxCryptoExtraException(
          'OTP Auth URI contains duplicate parameters.',
        );
      }
      parameters[name] = entry.value.single.trim();
    }
    return (type: type, rawLabel: rawLabel, parameters: parameters);
  }

  String _takeCanonicalOtpAuthSecret(Map<String, String> parameters) {
    final secretInput = parameters.remove('secret') ?? '';
    final secret = secretInput.toUpperCase().replaceAll(RegExp(r'[\s\-=]'), '');
    final secretBytes = decodeBase32Secret(secret);
    try {
      if (encodeBase32(secretBytes) != secret) {
        throw const ToolboxCryptoExtraException(
          'OTP Auth secret is not canonical Base32.',
        );
      }
    } finally {
      wipeSensitiveListBestEffort(secretBytes);
    }
    return secret;
  }

  ({String accountName, String? issuer}) _parseOtpAuthLabel(
    String rawLabel,
    String? queryIssuer,
  ) {
    String? labelIssuer;
    var accountName = rawLabel;
    final separatorIndex = rawLabel.indexOf(':');
    if (separatorIndex >= 0) {
      labelIssuer = rawLabel.substring(0, separatorIndex).trim();
      accountName = rawLabel.substring(separatorIndex + 1).trim();
      if (labelIssuer.isEmpty) {
        labelIssuer = null;
      }
    }
    if (accountName.isEmpty) {
      throw const ToolboxCryptoExtraException('OTP Auth account is required.');
    }
    if (labelIssuer != null &&
        queryIssuer != null &&
        queryIssuer.isNotEmpty &&
        labelIssuer != queryIssuer) {
      throw const ToolboxCryptoExtraException(
        'OTP Auth issuer does not match the label.',
      );
    }
    final issuer = (queryIssuer == null || queryIssuer.isEmpty)
        ? labelIssuer
        : queryIssuer;
    return (accountName: accountName, issuer: issuer);
  }

  ToolboxCryptoOtpAlgorithm _takeOtpAuthAlgorithm(
    Map<String, String> parameters,
  ) {
    final algorithmText = (parameters.remove('algorithm') ?? 'SHA1')
        .toUpperCase()
        .replaceAll('-', '');
    return switch (algorithmText) {
      'SHA1' => ToolboxCryptoOtpAlgorithm.sha1,
      'SHA256' => ToolboxCryptoOtpAlgorithm.sha256,
      'SHA512' => ToolboxCryptoOtpAlgorithm.sha512,
      _ => throw const ToolboxCryptoExtraException(
        'OTP Auth algorithm is unsupported.',
      ),
    };
  }

  int _takeOtpAuthDigits(Map<String, String> parameters) {
    final digits = int.tryParse(parameters.remove('digits') ?? '6');
    if (digits == null ||
        digits < cryptoExtraMinOtpDigits ||
        digits > cryptoExtraMaxOtpDigits) {
      throw const ToolboxCryptoExtraException(
        'OTP Auth digits are out of range.',
      );
    }
    return digits;
  }

  ({int? periodSeconds, int? counter}) _takeOtpAuthTiming(
    ToolboxOtpAuthType type,
    Map<String, String> parameters,
  ) {
    int? periodSeconds;
    int? counter;
    if (type == ToolboxOtpAuthType.totp) {
      periodSeconds = int.tryParse(parameters.remove('period') ?? '30');
      if (periodSeconds == null ||
          periodSeconds < cryptoExtraMinOtpPeriodSeconds ||
          periodSeconds > cryptoExtraMaxOtpPeriodSeconds) {
        throw const ToolboxCryptoExtraException(
          'OTP Auth period is out of range.',
        );
      }
      if (parameters.containsKey('counter')) {
        throw const ToolboxCryptoExtraException(
          'TOTP Auth URI must not contain a counter.',
        );
      }
    } else {
      final counterText = parameters.remove('counter');
      counter = counterText == null ? null : int.tryParse(counterText);
      if (counter == null ||
          counter < 0 ||
          counter > cryptoExtraMaxOtpCounter) {
        throw const ToolboxCryptoExtraException(
          'HOTP Auth URI counter is out of range.',
        );
      }
      if (parameters.containsKey('period')) {
        throw const ToolboxCryptoExtraException(
          'HOTP Auth URI must not contain a period.',
        );
      }
    }
    return (periodSeconds: periodSeconds, counter: counter);
  }

  String _otpCode({
    required Uint8List secretBytes,
    required int counter,
    required int digits,
    required ToolboxCryptoOtpAlgorithm algorithm,
  }) {
    final counterBytes = _uint64Bytes(counter);
    Uint8List? digest;
    try {
      digest = _otpHmacBytes(
        algorithm: algorithm,
        key: secretBytes,
        bytes: counterBytes,
      );
      final offset = digest.last & 0x0f;
      final binary =
          ((digest[offset] & 0x7f) << 24) |
          ((digest[offset + 1] & 0xff) << 16) |
          ((digest[offset + 2] & 0xff) << 8) |
          (digest[offset + 3] & 0xff);
      final modulo = math.pow(10, digits).toInt();
      return (binary % modulo).toString().padLeft(digits, '0');
    } finally {
      wipeSensitiveListBestEffort(counterBytes);
      wipeSensitiveListBestEffort(digest);
    }
  }

  Uint8List _otpHmacBytes({
    required ToolboxCryptoOtpAlgorithm algorithm,
    required Uint8List key,
    required Uint8List bytes,
  }) {
    final hmacAlgorithm = switch (algorithm) {
      ToolboxCryptoOtpAlgorithm.sha1 => ToolboxCryptoHmacAlgorithm.sha1,
      ToolboxCryptoOtpAlgorithm.sha256 => ToolboxCryptoHmacAlgorithm.sha256,
      ToolboxCryptoOtpAlgorithm.sha512 => ToolboxCryptoHmacAlgorithm.sha512,
    };
    return cryptoExtraHmacBytes(
      algorithm: hmacAlgorithm,
      key: key,
      bytes: bytes,
    );
  }

  CryptoNativeHmacAlgorithm _nativeOtpAlgorithm(
    ToolboxCryptoOtpAlgorithm algorithm,
  ) {
    return switch (algorithm) {
      ToolboxCryptoOtpAlgorithm.sha1 => CryptoNativeHmacAlgorithm.sha1,
      ToolboxCryptoOtpAlgorithm.sha256 => CryptoNativeHmacAlgorithm.sha256,
      ToolboxCryptoOtpAlgorithm.sha512 => CryptoNativeHmacAlgorithm.sha512,
    };
  }

  void _validateOtpDigits(int digits) {
    if (digits < cryptoExtraMinOtpDigits || digits > cryptoExtraMaxOtpDigits) {
      throw const ToolboxCryptoExtraException('OTP digits must be 6 to 8.');
    }
  }

  Uint8List _uint64Bytes(int value) {
    var active = value;
    final bytes = Uint8List(8);
    for (var index = 7; index >= 0; index -= 1) {
      bytes[index] = active & 0xff;
      active = active >> 8;
    }
    return bytes;
  }
}
