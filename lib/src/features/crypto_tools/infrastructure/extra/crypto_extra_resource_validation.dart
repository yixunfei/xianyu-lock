import 'package:meta/meta.dart';

import 'crypto_extra_base.dart';
import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';

@internal
mixin CryptoExtraResourceValidation on CryptoExtraBase {
  /// Validates text-mode HMAC input before UTF-8 encoding or isolate transfer.
  ///
  /// The code-unit check is O(1) and rejects inputs that cannot possibly fit.
  /// Only inputs that pass it are scanned for their exact UTF-8 length, and
  /// that scan stops at the first code point that would exceed the byte budget.
  int validateHmacInputTextResource(String input) {
    return cryptoExtraValidateBoundedUtf8Resource(
      input,
      maximumBytes: cryptoExtraMaxHmacInputBytes,
      emptyMessage: 'Input bytes are empty.',
      oversizedMessage: 'Input is too large for HMAC.',
      invalidUnicodeMessage: 'Input contains invalid Unicode.',
    );
  }

  /// Validates an HMAC key before UTF-8 encoding or isolate transfer.
  int validateHmacKeyTextResource(String secret) {
    return cryptoExtraValidateBoundedUtf8Resource(
      secret,
      maximumBytes: cryptoExtraMaxHmacKeyBytes,
      emptyMessage: 'HMAC key is required.',
      oversizedMessage: 'HMAC key is too large.',
      invalidUnicodeMessage: 'HMAC key contains invalid Unicode.',
    );
  }

  int validateShamirSecretTextResource(
    String secret, {
    int maximumBytes = cryptoExtraMaxShamirSecretBytes,
  }) {
    _requireTightenedLimit(
      maximumBytes,
      productionMaximum: cryptoExtraMaxShamirSecretBytes,
      name: 'maximumBytes',
    );
    return cryptoExtraValidateBoundedUtf8Resource(
      secret,
      maximumBytes: maximumBytes,
      emptyMessage: 'Secret is empty.',
      oversizedMessage: 'Secret is too large.',
      invalidUnicodeMessage: 'Secret contains invalid Unicode.',
    );
  }

  int validateShamirSaltTextResource(
    String salt, {
    int maximumBytes = cryptoExtraMaxShamirSaltUtf8Bytes,
  }) {
    _requireTightenedLimit(
      maximumBytes,
      productionMaximum: cryptoExtraMaxShamirSaltUtf8Bytes,
      name: 'maximumBytes',
    );
    return cryptoExtraValidateBoundedUtf8Resource(
      salt,
      maximumBytes: maximumBytes,
      emptyMessage: 'Salt is required.',
      oversizedMessage: 'Salt is too large.',
      invalidUnicodeMessage: 'Salt contains invalid Unicode.',
    );
  }

  int validateShamirShareTextResource(
    String shareText, {
    int maximumCharacters = cryptoExtraMaxShamirShareTextCharacters,
  }) {
    _requireTightenedLimit(
      maximumCharacters,
      productionMaximum: cryptoExtraMaxShamirShareTextCharacters,
      name: 'maximumCharacters',
    );
    if (shareText.isEmpty) {
      throw const ToolboxCryptoExtraException('Share format is invalid.');
    }
    if (shareText.length > maximumCharacters) {
      throw const ToolboxCryptoExtraException('Share text is too large.');
    }
    var separators = 0;
    for (var index = 0; index < shareText.length; index += 1) {
      final codeUnit = shareText.codeUnitAt(index);
      if (codeUnit > 0x7e || codeUnit < 0x21) {
        throw const ToolboxCryptoExtraException('Share format is invalid.');
      }
      if (codeUnit == 0x3a) {
        separators += 1;
      }
    }
    if (separators != 5) {
      throw const ToolboxCryptoExtraException('Share format is invalid.');
    }
    return shareText.length;
  }

  static void _requireTightenedLimit(
    int value, {
    required int productionMaximum,
    required String name,
  }) {
    if (value <= 0 || value > productionMaximum) {
      throw ArgumentError.value(value, name);
    }
  }

  int cryptoExtraValidateBoundedUtf8Resource(
    String value, {
    required int maximumBytes,
    required String emptyMessage,
    required String oversizedMessage,
    required String invalidUnicodeMessage,
  }) {
    if (value.isEmpty) {
      throw ToolboxCryptoExtraException(emptyMessage);
    }
    // Every UTF-16 code unit requires at least one UTF-8 byte. This O(1)
    // rejection prevents an attacker-controlled giant String from reaching
    // any scan, encoder allocation, copy, or isolate message.
    if (value.length > maximumBytes) {
      throw ToolboxCryptoExtraException(oversizedMessage);
    }

    var utf8Bytes = 0;
    for (var index = 0; index < value.length; index += 1) {
      final codeUnit = value.codeUnitAt(index);
      var encodedBytes = 3;
      if (codeUnit <= 0x7f) {
        encodedBytes = 1;
      } else if (codeUnit <= 0x7ff) {
        encodedBytes = 2;
      } else if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
        if (index + 1 >= value.length) {
          throw ToolboxCryptoExtraException(invalidUnicodeMessage);
        }
        final next = value.codeUnitAt(index + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          throw ToolboxCryptoExtraException(invalidUnicodeMessage);
        }
        encodedBytes = 4;
        index += 1;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        throw ToolboxCryptoExtraException(invalidUnicodeMessage);
      }
      if (utf8Bytes > maximumBytes - encodedBytes) {
        throw ToolboxCryptoExtraException(oversizedMessage);
      }
      utf8Bytes += encodedBytes;
    }
    return utf8Bytes;
  }
}
