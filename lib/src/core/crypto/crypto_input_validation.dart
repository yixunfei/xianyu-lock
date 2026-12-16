import 'dart:math' as math;

import 'crypto_types.dart';
import 'strict_utf8_validation.dart';

/// Resource-first validation for untrusted crypto text inputs.
///
/// These checks run before trim, UTF-8 allocation, JSON parsing, KDF request
/// construction or isolate transfer. The service facade retains its public API
/// and delegates here so every feature uses one bounded Unicode scanner.
abstract final class CryptoInputValidation {
  static const int maxEnvelopeBytes = 384 * 1024 * 1024;
  static const int maxSm2PlainBytes = 32 * 1024;
  static const int maxPassphraseUtf8Bytes = 16 * 1024;
  static const int maxDerivationSaltUtf8Bytes = 4 * 1024;
  static const int maxKeyFileNameCodeUnits = 255;
  static const int maxKeyFileNameUtf8Bytes = 255;
  static const int maxAsymmetricJsonCharacters = 64 * 1024;
  static const int maxAsymmetricJsonUtf8Bytes = maxAsymmetricJsonCharacters * 3;
  static const int maxAsymmetricTextUtf8Bytes = 128 * 1024;

  static int validateDerivationSaltResource(String saltText) {
    return validateBoundedUtf8Resource(
      saltText,
      maximumBytes: maxDerivationSaltUtf8Bytes,
      oversizedMessage: 'Key file derivation salt is too large.',
      invalidUnicodeMessage: 'Key file derivation salt is invalid.',
    );
  }

  static int validateKeyFileNameResource(
    String name, {
    int maximumCodeUnits = maxKeyFileNameCodeUnits,
    int maximumUtf8Bytes = maxKeyFileNameUtf8Bytes,
  }) {
    if (maximumCodeUnits <= 0 || maximumCodeUnits > maxKeyFileNameCodeUnits) {
      throw ArgumentError.value(maximumCodeUnits, 'maximumCodeUnits');
    }
    if (maximumUtf8Bytes <= 0 || maximumUtf8Bytes > maxKeyFileNameUtf8Bytes) {
      throw ArgumentError.value(maximumUtf8Bytes, 'maximumUtf8Bytes');
    }
    if (name.isEmpty ||
        name.length > maximumCodeUnits ||
        name == '.' ||
        name == '..') {
      throw const ToolboxCryptoException('Key file name is invalid.');
    }
    final utf8Bytes = validateBoundedUtf8Resource(
      name,
      maximumBytes: maximumUtf8Bytes,
      oversizedMessage: 'Key file name is too large.',
      invalidUnicodeMessage: 'Key file name contains invalid Unicode.',
    );
    for (final rune in name.runes) {
      if (rune <= 0x1f ||
          (rune >= 0x7f && rune <= 0x9f) ||
          rune == 0x2f ||
          rune == 0x5c ||
          (rune >= 0x202a && rune <= 0x202e) ||
          (rune >= 0x2066 && rune <= 0x2069)) {
        throw const ToolboxCryptoException('Key file name is invalid.');
      }
    }
    return utf8Bytes;
  }

  static int validateAsymmetricTextResource(
    String text, {
    int maximumBytes = maxAsymmetricTextUtf8Bytes,
  }) {
    if (maximumBytes <= 0 || maximumBytes > maxAsymmetricTextUtf8Bytes) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    if (text.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    return validateBoundedUtf8Resource(
      text,
      maximumBytes: maximumBytes,
      oversizedMessage: 'Input text is too large.',
      invalidUnicodeMessage: 'Input text contains invalid Unicode.',
    );
  }

  static int validateAsymmetricEncryptionPlainTextResource(
    String text, {
    required ToolboxCryptoAsymmetricAlgorithm algorithm,
    int? maximumBytes,
  }) {
    // Public-key operations use a hybrid envelope. The asymmetric primitive
    // protects only a random content secret, so all supported key families can
    // safely encrypt the same bounded application payload size.
    if (!algorithm.supportsRecipient) {
      throw const ToolboxCryptoException(
        'A recipient encryption key is required.',
      );
    }
    final algorithmMaximum = maxAsymmetricTextUtf8Bytes;
    final effectiveMaximum = maximumBytes == null
        ? algorithmMaximum
        : math.min(maximumBytes, algorithmMaximum);
    if (effectiveMaximum <= 0) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    if (text.isEmpty) {
      throw const ToolboxCryptoException('Input bytes are empty.');
    }
    return validateBoundedUtf8Resource(
      text,
      maximumBytes: effectiveMaximum,
      oversizedMessage:
          'Asymmetric hybrid encryption supports up to 128 KiB per message.',
      invalidUnicodeMessage: 'Input text contains invalid Unicode.',
    );
  }

  static int validateAsymmetricJsonResource(
    String text, {
    int maximumCharacters = maxAsymmetricJsonCharacters,
  }) {
    if (maximumCharacters <= 0 ||
        maximumCharacters > maxAsymmetricJsonCharacters) {
      throw ArgumentError.value(maximumCharacters, 'maximumCharacters');
    }
    if (text.isEmpty) {
      throw const ToolboxCryptoException('JSON payload is invalid.');
    }
    if (text.length > maximumCharacters) {
      throw const ToolboxCryptoException('JSON payload is too large.');
    }
    return validateBoundedUtf8Resource(
      text,
      maximumBytes: maximumCharacters * 3,
      oversizedMessage: 'JSON payload is too large.',
      invalidUnicodeMessage: 'JSON payload contains invalid Unicode.',
    );
  }

  static int validateBoundedUtf8Resource(
    String value, {
    required int maximumBytes,
    required String oversizedMessage,
    required String invalidUnicodeMessage,
  }) {
    try {
      return StrictUtf8Validation.encodedLength(
        value,
        maximumBytes: maximumBytes,
      );
    } on StrictUtf8ResourceLimitException {
      throw ToolboxCryptoException(oversizedMessage);
    } on MalformedUtf16Exception {
      throw ToolboxCryptoException(invalidUnicodeMessage);
    }
  }
}
