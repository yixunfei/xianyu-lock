import 'dart:math' as math;

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('password generator text resource preflight', () {
    final service = ToolboxCryptoExtraService();

    _registerAcceptsExactUTF8BoundariesAndRejectsMaxPlusOne(service);

    _registerRejectsUnpairedUTF16SurrogatesInsteadOfReplacingThem(service);

    _registerGenerationRechecksTextBeforeRandomnessIsConsumed(service);
  });

  group('password generator pool and hard bounds', () {
    final service = ToolboxCryptoExtraService();

    _registerDeduplicatesUnicodeScalarsAndAppliesExclusionsBeforeEntropy(
      service,
    );

    _registerRejectsAPoolEmptiedByExclusions(service);

    _registerDoesNotClampNumericResourceBounds(service);

    _registerKeepsAnEmptySeparatorInsteadOfReplacingIt(service);
  });
}

void _registerAcceptsExactUTF8BoundariesAndRejectsMaxPlusOne(
  ToolboxCryptoExtraService service,
) {
  test('accepts exact UTF-8 boundaries and rejects max plus one', () {
    final exactCustom = _ascii(
      ToolboxCryptoExtraService.maxPasswordCustomCharacterSetUtf8Bytes,
    );
    final exactExcluded = _repeated(
      '\u00e9',
      ToolboxCryptoExtraService.maxPasswordExcludedCharactersUtf8Bytes ~/ 2,
    );
    final exactSeparator = _repeated(
      '\u00e9',
      ToolboxCryptoExtraService.maxPassphraseSeparatorUtf8Bytes ~/ 2,
    );

    expect(
      service.validatePasswordCustomCharacterSetResource(exactCustom),
      ToolboxCryptoExtraService.maxPasswordCustomCharacterSetUtf8Bytes,
    );
    expect(
      service.validatePasswordExcludedCharactersResource(exactExcluded),
      ToolboxCryptoExtraService.maxPasswordExcludedCharactersUtf8Bytes,
    );
    expect(
      service.validatePassphraseSeparatorResource(exactSeparator),
      ToolboxCryptoExtraService.maxPassphraseSeparatorUtf8Bytes,
    );

    expect(
      () => service.validatePasswordCustomCharacterSetResource('$exactCustom!'),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.customCharacterSet,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      ),
    );
    expect(
      () => service.validatePasswordExcludedCharactersResource(
        '$exactExcluded\u00e9',
      ),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.excludedCharacters,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      ),
    );
    expect(
      () =>
          service.validatePassphraseSeparatorResource('$exactSeparator\u00e9'),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.separator,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      ),
    );
  });
}

void _registerRejectsUnpairedUTF16SurrogatesInsteadOfReplacingThem(
  ToolboxCryptoExtraService service,
) {
  test('rejects unpaired UTF-16 surrogates instead of replacing them', () {
    final unpairedHigh = String.fromCharCode(0xd800);
    final unpairedLow = String.fromCharCode(0xdc00);

    expect(
      () => service.validatePasswordCustomCharacterSetResource(unpairedHigh),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.customCharacterSet,
        issue: ToolboxCryptoPasswordTextIssue.malformedUnicode,
      ),
    );
    expect(
      () => service.validatePassphraseSeparatorResource(unpairedLow),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.separator,
        issue: ToolboxCryptoPasswordTextIssue.malformedUnicode,
      ),
    );
  });
}

void _registerGenerationRechecksTextBeforeRandomnessIsConsumed(
  ToolboxCryptoExtraService service,
) {
  test('generation rechecks text before randomness is consumed', () {
    final throwingRandom = _ThrowingRandom();

    expect(
      () => service.generatePassword(
        length: 24,
        includeLowercase: false,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
        customCharacterSet: _ascii(
          ToolboxCryptoExtraService.maxPasswordCustomCharacterSetUtf8Bytes + 1,
        ),
        random: throwingRandom,
      ),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.customCharacterSet,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      ),
    );
    expect(
      () => service.generatePassphrase(
        wordCount: 4,
        separator: _ascii(
          ToolboxCryptoExtraService.maxPassphraseSeparatorUtf8Bytes + 1,
        ),
        capitalizeWords: false,
        appendNumber: false,
        random: throwingRandom,
      ),
      _passwordInputError(
        field: ToolboxCryptoPasswordTextField.separator,
        issue: ToolboxCryptoPasswordTextIssue.tooLarge,
      ),
    );
    expect(throwingRandom.invocations, 0);
  });
}

void _registerDeduplicatesUnicodeScalarsAndAppliesExclusionsBeforeEntropy(
  ToolboxCryptoExtraService service,
) {
  test(
    'deduplicates Unicode scalars and applies exclusions before entropy',
    () {
      final estimate = service.estimatePasswordGeneration(
        count: 1,
        length: 12,
        includeLowercase: false,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
        customCharacterSet: '\ud83d\ude00\ud83d\ude00AAB',
        excludedCharacters: 'B',
      );
      final result = service.generatePassword(
        length: 12,
        includeLowercase: false,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
        customCharacterSet: '\ud83d\ude00\ud83d\ude00AAB',
        excludedCharacters: 'B',
        random: math.Random(7),
      );

      expect(estimate.symbolSpace, 2);
      expect(estimate.entropyBits, closeTo(12, 0.000001));
      expect(result.symbolSpace, estimate.symbolSpace);
      expect(result.entropyBits, estimate.entropyBits);
      expect(result.value.runes, hasLength(12));
      expect(
        result.value.runes.every(
          (scalar) => scalar == 0x1f600 || scalar == 0x41,
        ),
        isTrue,
      );
    },
  );
}

void _registerRejectsAPoolEmptiedByExclusions(
  ToolboxCryptoExtraService service,
) {
  test('rejects a pool emptied by exclusions', () {
    expect(
      () => service.estimatePasswordGeneration(
        count: 1,
        length: 12,
        includeLowercase: false,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
        customCharacterSet: 'AAAA',
        excludedCharacters: 'A',
      ),
      _passwordInputError(issue: ToolboxCryptoPasswordTextIssue.emptyPool),
    );
  });
}

void _registerDoesNotClampNumericResourceBounds(
  ToolboxCryptoExtraService service,
) {
  test('does not clamp numeric resource bounds', () {
    expect(
      () => service.estimatePasswordGeneration(
        count: ToolboxCryptoExtraService.maxPasswordBatchCount + 1,
        length: 24,
        includeLowercase: true,
        includeUppercase: true,
        includeDigits: true,
        includeSymbols: true,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.generatePassword(
        length: ToolboxCryptoExtraService.maxPasswordLength + 1,
        includeLowercase: true,
        includeUppercase: true,
        includeDigits: true,
        includeSymbols: true,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.generatePassphrase(
        wordCount: ToolboxCryptoExtraService.minPassphraseWordCount - 1,
        separator: '-',
        capitalizeWords: false,
        appendNumber: false,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerKeepsAnEmptySeparatorInsteadOfReplacingIt(
  ToolboxCryptoExtraService service,
) {
  test('keeps an empty separator instead of replacing it', () {
    final result = service.generatePassphrase(
      wordCount: 2,
      separator: '',
      capitalizeWords: false,
      appendNumber: false,
      random: math.Random(13),
    );

    expect(result.value, isNot(contains('-')));
    expect(result.entropyBits, greaterThan(0));
  });
}

Matcher _passwordInputError({
  ToolboxCryptoPasswordTextField? field,
  required ToolboxCryptoPasswordTextIssue issue,
}) {
  return throwsA(
    isA<ToolboxCryptoPasswordInputException>()
        .having((error) => error.field, 'field', field)
        .having((error) => error.issue, 'issue', issue),
  );
}

String _ascii(int length) =>
    List<String>.filled(length, 'A', growable: false).join();

String _repeated(String value, int count) =>
    List<String>.filled(count, value, growable: false).join();

class _ThrowingRandom implements math.Random {
  int invocations = 0;

  Never _fail() {
    invocations += 1;
    throw StateError('Randomness must not be consumed before validation.');
  }

  @override
  bool nextBool() => _fail();

  @override
  double nextDouble() => _fail();

  @override
  int nextInt(int max) => _fail();
}
