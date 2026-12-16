import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import '../../../../core/security/sensitive_bytes.dart';

import 'package:meta/meta.dart';

import '../../../../services/crypto_native/crypto_native.dart';

import 'crypto_extra_contracts.dart';
import 'crypto_extra_policy.dart';
import 'crypto_extra_primitives.dart';

@internal
mixin CryptoExtraPassword on CryptoExtraPrimitives {
  int validatePasswordCustomCharacterSetResource(String value) {
    return _validatePasswordGeneratorTextResource(
      value,
      field: ToolboxCryptoPasswordTextField.customCharacterSet,
      maximumBytes: cryptoExtraMaxPasswordCustomCharacterSetUtf8Bytes,
    );
  }

  int validatePasswordExcludedCharactersResource(String value) {
    return _validatePasswordGeneratorTextResource(
      value,
      field: ToolboxCryptoPasswordTextField.excludedCharacters,
      maximumBytes: cryptoExtraMaxPasswordExcludedCharactersUtf8Bytes,
    );
  }

  int validatePassphraseSeparatorResource(String value) {
    return _validatePasswordGeneratorTextResource(
      value,
      field: ToolboxCryptoPasswordTextField.separator,
      maximumBytes: cryptoExtraMaxPassphraseSeparatorUtf8Bytes,
    );
  }

  ToolboxCryptoPasswordGenerationEstimate estimatePasswordGeneration({
    required int count,
    required int length,
    required bool includeLowercase,
    required bool includeUppercase,
    required bool includeDigits,
    required bool includeSymbols,
    bool avoidAmbiguous = false,
    String customCharacterSet = '',
    String excludedCharacters = '',
  }) {
    _validatePasswordBatchCount(count);
    final plan = _createPasswordGenerationPlan(
      length: length,
      includeLowercase: includeLowercase,
      includeUppercase: includeUppercase,
      includeDigits: includeDigits,
      includeSymbols: includeSymbols,
      avoidAmbiguous: avoidAmbiguous,
      customCharacterSet: customCharacterSet,
      excludedCharacters: excludedCharacters,
    );
    return ToolboxCryptoPasswordGenerationEstimate(
      mode: ToolboxCryptoPasswordMode.password,
      entropyBits: plan.entropyBits,
      symbolSpace: plan.pool.length,
    );
  }

  ToolboxCryptoPasswordGenerationEstimate estimatePassphraseGeneration({
    required int wordCount,
    required String separator,
    required bool appendNumber,
  }) {
    _validatePassphraseWordCount(wordCount);
    validatePassphraseSeparatorResource(separator);
    var entropyBits = wordCount * _log2(_passphraseWords.length);
    if (appendNumber) {
      entropyBits += _log2(100);
    }
    return ToolboxCryptoPasswordGenerationEstimate(
      mode: ToolboxCryptoPasswordMode.passphrase,
      entropyBits: entropyBits,
      symbolSpace: _passphraseWords.length,
    );
  }

  ToolboxCryptoPasswordResult generatePassword({
    required int length,
    required bool includeLowercase,
    required bool includeUppercase,
    required bool includeDigits,
    required bool includeSymbols,
    bool avoidAmbiguous = false,
    String customCharacterSet = '',
    String excludedCharacters = '',
    math.Random? random,
  }) {
    final plan = _createPasswordGenerationPlan(
      length: length,
      includeLowercase: includeLowercase,
      includeUppercase: includeUppercase,
      includeDigits: includeDigits,
      includeSymbols: includeSymbols,
      avoidAmbiguous: avoidAmbiguous,
      customCharacterSet: customCharacterSet,
      excludedCharacters: excludedCharacters,
    );
    return _generatePasswordFromPlan(plan, random ?? cryptoExtraSecureRandom);
  }

  List<ToolboxCryptoPasswordResult> generatePasswords({
    required int count,
    required int length,
    required bool includeLowercase,
    required bool includeUppercase,
    required bool includeDigits,
    required bool includeSymbols,
    bool avoidAmbiguous = false,
    String customCharacterSet = '',
    String excludedCharacters = '',
    math.Random? random,
  }) {
    _validatePasswordBatchCount(count);
    // Build and validate the bounded character plan once. This avoids scanning
    // and allocating the same custom/excluded sets for every batch item.
    final plan = _createPasswordGenerationPlan(
      length: length,
      includeLowercase: includeLowercase,
      includeUppercase: includeUppercase,
      includeDigits: includeDigits,
      includeSymbols: includeSymbols,
      avoidAmbiguous: avoidAmbiguous,
      customCharacterSet: customCharacterSet,
      excludedCharacters: excludedCharacters,
    );
    final rng = random ?? cryptoExtraSecureRandom;
    return List<ToolboxCryptoPasswordResult>.generate(
      count,
      (_) => _generatePasswordFromPlan(plan, rng),
      growable: false,
    );
  }

  ToolboxCryptoSaltedPasswordDefinition defineSaltedPassword({
    required CryptoNativeCredentialHandle credential,
    required String salt,
  }) {
    final expectedSaltBytes = validateShamirSaltTextResource(salt);
    if (expectedSaltBytes < cryptoExtraSaltedPasswordMinimumSaltBytes) {
      throw const ToolboxCryptoExtraException(
        'Salt must contain at least 16 UTF-8 bytes for Argon2id.',
      );
    }
    Uint8List? saltBytes;
    Uint8List? definitionBytes;
    var completed = false;
    try {
      saltBytes = cryptoExtraEncodeValidatedUtf8Owned(salt, expectedSaltBytes);
      if (saltBytes.length != expectedSaltBytes ||
          saltBytes.length > cryptoExtraMaxShamirSaltUtf8Bytes) {
        throw const ToolboxCryptoExtraException('Salt is too large.');
      }
      if (credential.utf8Length <= 0 ||
          credential.utf8Length > cryptoExtraMaxShamirPasswordUtf8Bytes) {
        throw const ToolboxCryptoExtraException(
          'Protected credential is invalid.',
        );
      }
      final native = CryptoNative.deriveSaltedPasswordDefinition(
        credential: credential,
        saltBytes: saltBytes,
        memoryKib: cryptoExtraSaltedPasswordMemoryKib,
        iterations: cryptoExtraSaltedPasswordIterations,
        parallelism: cryptoExtraSaltedPasswordParallelism,
      );
      definitionBytes = native.bytes;
      final fingerprint = ascii.decode(
        definitionBytes.sublist(definitionBytes.length - 12),
      );
      final result = ToolboxCryptoSaltedPasswordDefinition(
        definitionBytes: definitionBytes,
        memoryKib: cryptoExtraSaltedPasswordMemoryKib,
        iterations: cryptoExtraSaltedPasswordIterations,
        parallelism: cryptoExtraSaltedPasswordParallelism,
        fingerprint: fingerprint,
        workspaceProtection: native.workspaceProtection,
      );
      completed = true;
      return result;
    } finally {
      wipeSensitiveListBestEffort(saltBytes);
      if (!completed) {
        wipeSensitiveListBestEffort(definitionBytes);
      }
    }
  }

  ToolboxCryptoPasswordResult generatePassphrase({
    required int wordCount,
    required String separator,
    required bool capitalizeWords,
    required bool appendNumber,
    math.Random? random,
  }) {
    _validatePassphraseWordCount(wordCount);
    // Validate before selecting any random words. Invalid or hostile pasted
    // separators must not consume randomness or allocate a joined result.
    validatePassphraseSeparatorResource(separator);
    final rng = random ?? cryptoExtraSecureRandom;
    final words = <String>[];
    for (var index = 0; index < wordCount; index += 1) {
      var word = _passphraseWords[rng.nextInt(_passphraseWords.length)];
      if (capitalizeWords) {
        word = '${word.substring(0, 1).toUpperCase()}${word.substring(1)}';
      }
      words.add(word);
    }
    var value = words.join(separator);
    var entropyBits = wordCount * _log2(_passphraseWords.length);
    if (appendNumber) {
      value = '$value${rng.nextInt(100).toString().padLeft(2, '0')}';
      entropyBits += _log2(100);
    }
    return ToolboxCryptoPasswordResult(
      mode: ToolboxCryptoPasswordMode.passphrase,
      value: value,
      entropyBits: entropyBits,
      symbolSpace: _passphraseWords.length,
    );
  }

  void _validatePasswordBatchCount(int count) {
    if (count < 1 || count > cryptoExtraMaxPasswordBatchCount) {
      throw const ToolboxCryptoExtraException(
        'Password batch count is outside the device resource range.',
      );
    }
  }

  void _validatePasswordLength(int length) {
    if (length < cryptoExtraMinPasswordLength ||
        length > cryptoExtraMaxPasswordLength) {
      throw const ToolboxCryptoExtraException(
        'Password length is outside the device resource range.',
      );
    }
  }

  void _validatePassphraseWordCount(int wordCount) {
    if (wordCount < cryptoExtraMinPassphraseWordCount ||
        wordCount > cryptoExtraMaxPassphraseWordCount) {
      throw const ToolboxCryptoExtraException(
        'Passphrase word count is outside the device resource range.',
      );
    }
  }

  static int _validatePasswordGeneratorTextResource(
    String value, {
    required ToolboxCryptoPasswordTextField field,
    required int maximumBytes,
  }) {
    // Every UTF-16 code unit needs at least one UTF-8 byte. Reject impossible
    // inputs in O(1) before any rune iteration, Set construction, or encoding.
    if (value.length > maximumBytes) {
      throw ToolboxCryptoPasswordInputException(
        field: field,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      );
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
          throw ToolboxCryptoPasswordInputException(
            field: field,
            issue: ToolboxCryptoPasswordTextIssue.malformedUnicode,
          );
        }
        final next = value.codeUnitAt(index + 1);
        if (next < 0xdc00 || next > 0xdfff) {
          throw ToolboxCryptoPasswordInputException(
            field: field,
            issue: ToolboxCryptoPasswordTextIssue.malformedUnicode,
          );
        }
        encodedBytes = 4;
        index += 1;
      } else if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
        throw ToolboxCryptoPasswordInputException(
          field: field,
          issue: ToolboxCryptoPasswordTextIssue.malformedUnicode,
        );
      }
      if (utf8Bytes > maximumBytes - encodedBytes) {
        throw ToolboxCryptoPasswordInputException(
          field: field,
          issue: ToolboxCryptoPasswordTextIssue.tooLarge,
        );
      }
      utf8Bytes += encodedBytes;
    }
    return utf8Bytes;
  }

  _PasswordGenerationPlan _createPasswordGenerationPlan({
    required int length,
    required bool includeLowercase,
    required bool includeUppercase,
    required bool includeDigits,
    required bool includeSymbols,
    required bool avoidAmbiguous,
    required String customCharacterSet,
    required String excludedCharacters,
  }) {
    _validatePasswordLength(length);
    validatePasswordCustomCharacterSetResource(customCharacterSet);
    validatePasswordExcludedCharactersResource(excludedCharacters);

    final excluded = <String>{
      if (avoidAmbiguous)
        ..._passwordCharacters(cryptoExtraDefaultPasswordExcludedCharacters),
      ..._passwordCharacters(excludedCharacters),
    };
    final classes =
        <String>[
              if (includeLowercase) 'abcdefghijklmnopqrstuvwxyz',
              if (includeUppercase) 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
              if (includeDigits) '0123456789',
              if (includeSymbols) r'!@#$%^&*()-_=+[]{};:,.?/|~',
              if (customCharacterSet.isNotEmpty) customCharacterSet,
            ]
            .map((value) => _normalizePasswordClass(value, excluded))
            .where((value) => value.isNotEmpty)
            .toList(growable: false);
    if (classes.isEmpty) {
      throw const ToolboxCryptoPasswordInputException(
        issue: ToolboxCryptoPasswordTextIssue.emptyPool,
      );
    }
    final pool = _mergePasswordPool(classes);
    return _PasswordGenerationPlan(
      length: length,
      pool: pool,
      entropyBits: length * _log2(pool.length),
    );
  }

  ToolboxCryptoPasswordResult _generatePasswordFromPlan(
    _PasswordGenerationPlan plan,
    math.Random random,
  ) {
    // Every scalar is sampled independently and uniformly from the exact
    // deduplicated post-exclusion pool. This makes length*log2(pool) the actual
    // generator entropy instead of an overestimate from class-forcing bias.
    final chars = List<String>.generate(
      plan.length,
      (_) => plan.pool[random.nextInt(plan.pool.length)],
      growable: false,
    );
    return ToolboxCryptoPasswordResult(
      mode: ToolboxCryptoPasswordMode.password,
      value: chars.join(),
      entropyBits: plan.entropyBits,
      symbolSpace: plan.pool.length,
    );
  }

  List<String> _passwordCharacters(String value) {
    return value.runes.map(String.fromCharCode).toList(growable: false);
  }

  List<String> _normalizePasswordClass(String value, Set<String> excluded) {
    final seen = <String>{};
    final output = <String>[];
    for (final char in _passwordCharacters(value)) {
      if (excluded.contains(char) || !seen.add(char)) {
        continue;
      }
      output.add(char);
    }
    return output;
  }

  List<String> _mergePasswordPool(List<List<String>> classes) {
    final seen = <String>{};
    final output = <String>[];
    for (final set in classes) {
      for (final char in set) {
        if (seen.add(char)) {
          output.add(char);
        }
      }
    }
    if (output.isEmpty) {
      throw const ToolboxCryptoPasswordInputException(
        issue: ToolboxCryptoPasswordTextIssue.emptyPool,
      );
    }
    return output;
  }

  double _log2(num value) {
    return math.log(value) / math.ln2;
  }
}

class _PasswordGenerationPlan {
  const _PasswordGenerationPlan({
    required this.length,
    required this.pool,
    required this.entropyBits,
  });

  final int length;
  final List<String> pool;
  final double entropyBits;
}

const List<String> _passphraseWords = <String>[
  'anchor',
  'apricot',
  'atlas',
  'aurora',
  'bamboo',
  'beacon',
  'binary',
  'breeze',
  'canvas',
  'cedar',
  'cinder',
  'cipher',
  'cobalt',
  'comet',
  'copper',
  'coral',
  'delta',
  'ember',
  'fable',
  'falcon',
  'fiber',
  'field',
  'fjord',
  'forest',
  'galaxy',
  'garden',
  'glacier',
  'granite',
  'harbor',
  'hazel',
  'helium',
  'horizon',
  'indigo',
  'island',
  'jasmine',
  'kernel',
  'lantern',
  'lattice',
  'linen',
  'lotus',
  'magnet',
  'maple',
  'matrix',
  'meadow',
  'meteor',
  'nebula',
  'nectar',
  'nickel',
  'onyx',
  'orbit',
  'orchid',
  'pebble',
  'plasma',
  'prairie',
  'quartz',
  'radar',
  'ripple',
  'saffron',
  'silver',
  'solace',
  'summit',
  'tensor',
  'timber',
  'topaz',
  'vector',
  'velvet',
  'violet',
  'willow',
  'zenith',
];
