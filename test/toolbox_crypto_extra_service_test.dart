import 'dart:convert';
import 'dart:math' as math;
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/services/crypto_native/crypto_native.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_extra_service.dart';

import 'support/native_credential_test_support.dart';

void main() {
  setUpAll(() => CryptoNative.authorizeUnlockedMemoryForSession(allowed: true));

  group('ToolboxCryptoExtraService', () {
    final service = ToolboxCryptoExtraService();

    _registerCalculatesAndVerifiesHMACSHA256KnownVector(service);

    _registerCalculatesHMACSM3AgainstAnIndependentOpenSSLVector(service);

    _registerRejectsMalformedUTF16BeforeHMACOrShamirUTF8Encoding(service);

    _registerPreflightsASCIIHMACInputAndKeyAtExactByteLimits(service);

    _registerRejectsASCIIHMACMaxPlusOneBeforeEncodingOrHMACWork(service);

    _registerUsesExactUTF8BytesAfterTheO1CodeUnitGuard(service);

    _registerGeneratesPasswordWithRequiredCharacterClasses(service);

    _registerGeneratesPasswordFromCustomCharacterSetAfterExclusions(service);

    _registerGeneratesPasswordBatchesWithSharedConstraints(service);

    _registerRejectsPasswordGenerationWhenExclusionsClearAllSets(service);

    _registerGeneratesPassphraseWithDeterministicTestRandom(service);

    _registerKeepsLowEntropyPassphraseConfigurationsMeasurable(service);

    _registerDefinesSaltedPasswordMaterialWithoutExposingPassword(service);

    _registerGeneratesDeterministicSaltTextForTests(service);

    _registerMatchesRFC4226HOTPVectors(service);

    _registerKeepsGeneratedOTPSecretsStrongButAcceptsLegacySecrets(service);

    _registerPreservesWeakUserSelectedPasswordAndPassphraseLengths(service);

    _registerRejectsOnlyExplicitPasswordGeneratorResourceOverflows(service);

    _registerMatchesRFC6238TOTPVectors(service);

    _registerParsesCanonicalTOTPAndHOTPAuthURIs(service);

    _registerRejectsAmbiguousOrMalformedOTPAuthURIs(service);

    _registerBoundsManuallyEnteredOTPSecretSize(service);

    _registerRejectsHOTPCountersBeyondThePortableIntegerRange(service);

    _registerSplitsAndRecoversShamirShares(service);

    _registerRejectsUnpublishedVss1ShamirShares(service);

    _registerRejectsInsufficientDuplicateAndTamperedShamirShares(service);

    _registerRejectsValidSharesMixedFromDifferentShamirSplitSets(service);

    _registerRejectsVss2PayloadTamperingEvenWithRecomputedShareChecksum(
      service,
    );

    _registerRecoversVss2SecretWhenOneExtraShareIsMalicious(service);

    _registerRecoversAllVss2SharesWithoutExhaustiveCombinationSearch(service);

    _registerBoundsVss2AutomaticRecoveryCombinations(service);
  });
}

void _registerCalculatesAndVerifiesHMACSHA256KnownVector(
  ToolboxCryptoExtraService service,
) {
  test('calculates and verifies HMAC-SHA256 known vector', () {
    final result = service.calculateHmac(
      inputBytes: Uint8List.fromList(
        utf8.encode('what do ya want for nothing?'),
      ),
      secret: 'Jefe',
      algorithm: ToolboxCryptoHmacAlgorithm.sha256,
    );

    expect(
      result.hex,
      '5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843',
    );
    expect(
      service.hmacDigestMatches(
        expected: result.hex.toUpperCase(),
        result: result,
      ),
      isTrue,
    );
    expect(
      service.hmacDigestMatches(expected: result.base64, result: result),
      isTrue,
    );
    expect(
      service.hmacDigestMatches(expected: 'not-a-digest', result: result),
      isFalse,
    );
    expect(service.hmacDigestMatches(expected: '   ', result: result), isNull);
  });
}

void _registerCalculatesHMACSM3AgainstAnIndependentOpenSSLVector(
  ToolboxCryptoExtraService service,
) {
  test('calculates HMAC-SM3 against an independent OpenSSL vector', () {
    final result = service.calculateHmac(
      inputBytes: Uint8List.fromList(
        utf8.encode('what do ya want for nothing?'),
      ),
      secret: 'Jefe',
      algorithm: ToolboxCryptoHmacAlgorithm.sm3,
    );

    expect(
      result.hex,
      '2e87f1d16862e6d964b50a5200bf2b10b764faa9680a296a2405f24bec39f882',
    );
    expect(
      service.hmacDigestMatches(expected: result.hex, result: result),
      isTrue,
    );
  });
}

void _registerRejectsMalformedUTF16BeforeHMACOrShamirUTF8Encoding(
  ToolboxCryptoExtraService service,
) {
  test('rejects malformed UTF-16 before HMAC or Shamir UTF-8 encoding', () {
    for (final malformed in <String>['\ud800', '\udc00', '\ud800a']) {
      expect(
        () => service.validateHmacInputTextResource(malformed),
        throwsA(
          isA<ToolboxCryptoExtraException>().having(
            (error) => error.message,
            'message',
            contains('invalid Unicode'),
          ),
        ),
      );
      expect(
        () => service.validateHmacKeyTextResource(malformed),
        throwsA(isA<ToolboxCryptoExtraException>()),
      );
      expect(
        () => service.validateShamirSecretTextResource(malformed),
        throwsA(isA<ToolboxCryptoExtraException>()),
      );
      expect(
        () => service.validateShamirSaltTextResource(malformed),
        throwsA(isA<ToolboxCryptoExtraException>()),
      );
    }

    expect(service.validateHmacInputTextResource('\ud83d\udd10'), 4);
    expect(service.validateShamirSecretTextResource('\ud83d\udd10'), 4);
  });
}

void _registerPreflightsASCIIHMACInputAndKeyAtExactByteLimits(
  ToolboxCryptoExtraService service,
) {
  test('preflights ASCII HMAC input and key at exact byte limits', () {
    final exactInput = _asciiText(ToolboxCryptoExtraService.maxHmacInputBytes);
    final exactKey = _asciiText(ToolboxCryptoExtraService.maxHmacKeyBytes);

    expect(
      service.validateHmacInputTextResource(exactInput),
      ToolboxCryptoExtraService.maxHmacInputBytes,
    );
    expect(
      service.validateHmacKeyTextResource(exactKey),
      ToolboxCryptoExtraService.maxHmacKeyBytes,
    );
    final result = service.calculateHmac(
      inputBytes: Uint8List.fromList(const <int>[1]),
      secret: exactKey,
      algorithm: ToolboxCryptoHmacAlgorithm.sha256,
    );
    expect(result.keyBytes, ToolboxCryptoExtraService.maxHmacKeyBytes);
  });
}

void _registerRejectsASCIIHMACMaxPlusOneBeforeEncodingOrHMACWork(
  ToolboxCryptoExtraService service,
) {
  test('rejects ASCII HMAC max plus one before encoding or HMAC work', () {
    expect(
      () => service.validateHmacInputTextResource(
        _asciiText(ToolboxCryptoExtraService.maxHmacInputBytes + 1),
      ),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          'Input is too large for HMAC.',
        ),
      ),
    );
    expect(
      () => service.calculateHmac(
        inputBytes: Uint8List.fromList(const <int>[1]),
        secret: _asciiText(ToolboxCryptoExtraService.maxHmacKeyBytes + 1),
        algorithm: ToolboxCryptoHmacAlgorithm.sha256,
      ),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          'HMAC key is too large.',
        ),
      ),
    );
    expect(
      () => service.calculateHmac(
        inputBytes: Uint8List(ToolboxCryptoExtraService.maxHmacInputBytes + 1),
        secret: 'bounded worker key',
        algorithm: ToolboxCryptoHmacAlgorithm.sha256,
      ),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          'Input is too large for HMAC.',
        ),
      ),
    );
  });
}

void _registerUsesExactUTF8BytesAfterTheO1CodeUnitGuard(
  ToolboxCryptoExtraService service,
) {
  test('uses exact UTF-8 bytes after the O(1) code-unit guard', () {
    final exactMultibyteKey = _repeatedCodeUnit(
      0x00e9,
      ToolboxCryptoExtraService.maxHmacKeyBytes ~/ 2,
    );
    final oversizedMultibyteKey = '$exactMultibyteKey\u00e9';

    expect(
      exactMultibyteKey.length,
      lessThan(ToolboxCryptoExtraService.maxHmacKeyBytes),
    );
    expect(
      service.validateHmacKeyTextResource(exactMultibyteKey),
      ToolboxCryptoExtraService.maxHmacKeyBytes,
    );
    expect(
      oversizedMultibyteKey.length,
      lessThan(ToolboxCryptoExtraService.maxHmacKeyBytes),
    );
    expect(
      () => service.validateHmacKeyTextResource(oversizedMultibyteKey),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          'HMAC key is too large.',
        ),
      ),
    );
  });
}

void _registerGeneratesPasswordWithRequiredCharacterClasses(
  ToolboxCryptoExtraService service,
) {
  test('generates password with required character classes', () {
    final result = service.generatePassword(
      length: 24,
      includeLowercase: true,
      includeUppercase: true,
      includeDigits: true,
      includeSymbols: true,
      avoidAmbiguous: true,
      random: math.Random(7),
    );

    expect(result.value.length, 24);
    expect(result.value, matches(RegExp(r'[a-z]')));
    expect(result.value, matches(RegExp(r'[A-Z]')));
    expect(result.value, matches(RegExp(r'[0-9]')));
    expect(result.value, matches(RegExp(r'[!@#\$%\^&*()\-_=+\[\]{};:,.?/|~]')));
    expect(result.value.contains(RegExp(r'[0Ool1I|]')), isFalse);
    expect(result.entropyBits, greaterThan(100));
  });
}

void _registerGeneratesPasswordFromCustomCharacterSetAfterExclusions(
  ToolboxCryptoExtraService service,
) {
  test('generates password from custom character set after exclusions', () {
    final result = service.generatePassword(
      length: 12,
      includeLowercase: false,
      includeUppercase: false,
      includeDigits: false,
      includeSymbols: false,
      customCharacterSet: 'ABCXYZ',
      excludedCharacters: 'XYZ',
      random: math.Random(11),
    );

    expect(result.value.length, 12);
    expect(result.value, matches(RegExp(r'^[ABC]+$')));
    expect(result.symbolSpace, 3);
  });
}

void _registerGeneratesPasswordBatchesWithSharedConstraints(
  ToolboxCryptoExtraService service,
) {
  test('generates password batches with shared constraints', () {
    final results = service.generatePasswords(
      count: 4,
      length: 16,
      includeLowercase: true,
      includeUppercase: false,
      includeDigits: true,
      includeSymbols: false,
      excludedCharacters:
          ToolboxCryptoExtraService.defaultPasswordExcludedCharacters,
      random: math.Random(17),
    );

    expect(results, hasLength(4));
    for (final result in results) {
      expect(result.value.length, 16);
      expect(result.value, matches(RegExp(r'[a-z]')));
      expect(result.value, matches(RegExp(r'[0-9]')));
      expect(result.value.contains(RegExp(r'[0Ool1I|]')), isFalse);
    }
  });
}

void _registerRejectsPasswordGenerationWhenExclusionsClearAllSets(
  ToolboxCryptoExtraService service,
) {
  test('rejects password generation when exclusions clear all sets', () {
    expect(
      () => service.generatePassword(
        length: 12,
        includeLowercase: false,
        includeUppercase: false,
        includeDigits: true,
        includeSymbols: false,
        excludedCharacters: '0123456789',
        random: math.Random(5),
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerGeneratesPassphraseWithDeterministicTestRandom(
  ToolboxCryptoExtraService service,
) {
  test('generates passphrase with deterministic test random', () {
    final result = service.generatePassphrase(
      wordCount: ToolboxCryptoExtraService.defaultPassphraseWordCount,
      separator: '-',
      capitalizeWords: true,
      appendNumber: true,
      random: math.Random(3),
    );

    expect(
      result.value.split('-'),
      hasLength(ToolboxCryptoExtraService.defaultPassphraseWordCount),
    );
    expect(result.value, matches(RegExp(r'\d{2}$')));
    expect(
      result.entropyBits,
      greaterThanOrEqualTo(
        ToolboxCryptoExtraService.recommendedPassphraseEntropyBits,
      ),
    );
  });
}

void _registerKeepsLowEntropyPassphraseConfigurationsMeasurable(
  ToolboxCryptoExtraService service,
) {
  test('keeps low-entropy passphrase configurations measurable', () {
    final result = service.generatePassphrase(
      wordCount: ToolboxCryptoExtraService.minPassphraseWordCount,
      separator: '-',
      capitalizeWords: false,
      appendNumber: false,
      random: math.Random(4),
    );

    expect(
      result.entropyBits,
      lessThan(ToolboxCryptoExtraService.recommendedPassphraseEntropyBits),
    );
  });
}

void _registerDefinesSaltedPasswordMaterialWithoutExposingPassword(
  ToolboxCryptoExtraService service,
) {
  test('defines salted password material without exposing password', () {
    const password = 'correct horse battery staple';
    final credential = createAutoDisposedNativeTestCredential(password);
    final definition = service.defineSaltedPassword(
      credential: credential,
      salt: 'NaCl-argon2-salt',
    );
    try {
      final definitionText = utf8.decode(definition.definitionBytes);
      expect(definitionText, startsWith('vspwd1:argon2id-v19:65536:3:1:'));
      expect(definitionText.contains(password), isFalse);
      expect(
        definition.memoryKib,
        ToolboxCryptoExtraService.saltedPasswordMemoryKib,
      );
      expect(
        definition.iterations,
        ToolboxCryptoExtraService.saltedPasswordIterations,
      );
      expect(
        definition.parallelism,
        ToolboxCryptoExtraService.saltedPasswordParallelism,
      );
      expect(definition.fingerprint, matches(RegExp(r'^[0-9a-f]{12}$')));
      expect(
        definition.workspaceProtection,
        anyOf(
          CryptoNativeMemoryProtection.locked,
          CryptoNativeMemoryProtection.unlockedWithSessionConsent,
        ),
      );

      final split = service.splitShamirSecret(
        secretBytes: definition.definitionBytes,
        threshold: 2,
        shareCount: 3,
        random: math.Random(19),
      );
      final recovered = service.recoverShamirSecret(
        shareTexts: <String>[split.shares[0].text, split.shares[2].text],
      );
      try {
        expect(recovered.secretBytes, definition.definitionBytes);
      } finally {
        recovered.secretBytes.fillRange(0, recovered.secretBytes.length, 0);
      }
    } finally {
      definition.dispose();
    }
    expect(definition.definitionBytes, everyElement(0));
  });
}

void _registerGeneratesDeterministicSaltTextForTests(
  ToolboxCryptoExtraService service,
) {
  test('generates deterministic salt text for tests', () {
    final salt = ToolboxCryptoExtraService.generateSaltText(
      bytes: 8,
      random: math.Random(23),
    );

    expect(salt, isNotEmpty);
    expect(salt.contains('='), isFalse);
  });
}

void _registerMatchesRFC4226HOTPVectors(ToolboxCryptoExtraService service) {
  test('matches RFC 4226 HOTP vectors', () {
    final secret = service.encodeBase32(
      Uint8List.fromList(utf8.encode('12345678901234567890')),
    );

    expect(
      service
          .hotp(
            secret: secret,
            counter: 0,
            digits: 6,
            algorithm: ToolboxCryptoOtpAlgorithm.sha1,
          )
          .code,
      '755224',
    );
    expect(
      service
          .hotp(
            secret: secret,
            counter: 1,
            digits: 6,
            algorithm: ToolboxCryptoOtpAlgorithm.sha1,
          )
          .code,
      '287082',
    );
  });
}

void _registerKeepsGeneratedOTPSecretsStrongButAcceptsLegacySecrets(
  ToolboxCryptoExtraService service,
) {
  test('TOTP rejects every instant before the epoch and rolls over at 30s', () {
    ToolboxCryptoOtpResult at(int micros) => service.totp(
      secret: 'AA',
      timestamp: DateTime.fromMicrosecondsSinceEpoch(micros),
      periodSeconds: 30,
      digits: 6,
      algorithm: ToolboxCryptoOtpAlgorithm.sha1,
    );
    for (final micros in [-1, -1000, -1000000]) {
      expect(() => at(micros), throwsArgumentError);
    }
    expect(at(0).counter, 0);
    expect(at(30000000).counter, 1);
  });
  test('keeps generated OTP secrets strong but accepts legacy secrets', () {
    expect(
      service.decodeBase32Secret(service.generateOtpSecret(bytes: 1)).length,
      greaterThanOrEqualTo(ToolboxCryptoExtraService.minOtpSecretBytes),
    );
    expect(service.decodeBase32Secret('AA'), <int>[0]);
    expect(
      service
          .hotp(
            secret: 'AA',
            counter: 0,
            digits: 6,
            algorithm: ToolboxCryptoOtpAlgorithm.sha1,
          )
          .code,
      hasLength(6),
    );
    expect(
      service
          .totp(
            secret: 'AA',
            timestamp: DateTime.fromMillisecondsSinceEpoch(0, isUtc: true),
            periodSeconds: 30,
            digits: 6,
            algorithm: ToolboxCryptoOtpAlgorithm.sha1,
          )
          .code,
      hasLength(6),
    );
  });
}

void _registerPreservesWeakUserSelectedPasswordAndPassphraseLengths(
  ToolboxCryptoExtraService service,
) {
  test('preserves weak user-selected password and passphrase lengths', () {
    final password = service.generatePassword(
      length: 1,
      includeLowercase: true,
      includeUppercase: false,
      includeDigits: false,
      includeSymbols: false,
      random: math.Random(7),
    );
    final passphrase = service.generatePassphrase(
      wordCount: 1,
      separator: '-',
      capitalizeWords: false,
      appendNumber: false,
      random: math.Random(7),
    );

    expect(password.value, hasLength(1));
    expect(password.entropyBits, lessThan(8));
    expect(passphrase.value, isNotEmpty);
    expect(
      passphrase.entropyBits,
      lessThan(ToolboxCryptoExtraService.recommendedPassphraseEntropyBits),
    );
  });
}

void _registerRejectsOnlyExplicitPasswordGeneratorResourceOverflows(
  ToolboxCryptoExtraService service,
) {
  test('rejects only explicit password generator resource overflows', () {
    expect(
      () => service.generatePassword(
        length: ToolboxCryptoExtraService.maxPasswordLength + 1,
        includeLowercase: true,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.generatePasswords(
        count: ToolboxCryptoExtraService.maxPasswordBatchCount + 1,
        length: 12,
        includeLowercase: true,
        includeUppercase: false,
        includeDigits: false,
        includeSymbols: false,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerMatchesRFC6238TOTPVectors(ToolboxCryptoExtraService service) {
  test('matches RFC 6238 TOTP vectors', () {
    final timestamp = DateTime.fromMillisecondsSinceEpoch(
      59 * 1000,
      isUtc: true,
    );
    final sha1Secret = service.encodeBase32(
      Uint8List.fromList(utf8.encode('12345678901234567890')),
    );
    final sha256Secret = service.encodeBase32(
      Uint8List.fromList(utf8.encode('12345678901234567890123456789012')),
    );
    final sha512Secret = service.encodeBase32(
      Uint8List.fromList(
        utf8.encode(
          '1234567890123456789012345678901234567890123456789012345678901234',
        ),
      ),
    );

    expect(
      service
          .totp(
            secret: sha1Secret,
            timestamp: timestamp,
            periodSeconds: 30,
            digits: 8,
            algorithm: ToolboxCryptoOtpAlgorithm.sha1,
          )
          .code,
      '94287082',
    );
    expect(
      service
          .totp(
            secret: sha256Secret,
            timestamp: timestamp,
            periodSeconds: 30,
            digits: 8,
            algorithm: ToolboxCryptoOtpAlgorithm.sha256,
          )
          .code,
      '46119246',
    );
    expect(
      service
          .totp(
            secret: sha512Secret,
            timestamp: timestamp,
            periodSeconds: 30,
            digits: 8,
            algorithm: ToolboxCryptoOtpAlgorithm.sha512,
          )
          .code,
      '90693936',
    );
  });
}

void _registerParsesCanonicalTOTPAndHOTPAuthURIs(
  ToolboxCryptoExtraService service,
) {
  test('parses canonical TOTP and HOTP Auth URIs', () {
    final totp = service.parseOtpAuthUri(
      'otpauth://totp/Example:alice%40example.com'
      '?secret=JBSWY3DPEHPK3PXP&issuer=Example'
      '&algorithm=SHA256&digits=8&period=45&image=ignored',
    );
    final hotp = service.parseOtpAuthUri(
      'otpauth://hotp/Counter%20account'
      '?secret=JBSWY3DPEHPK3PXP&counter=42',
    );

    expect(totp.type, ToolboxOtpAuthType.totp);
    expect(totp.accountName, 'alice@example.com');
    expect(totp.issuer, 'Example');
    expect(totp.algorithm, ToolboxCryptoOtpAlgorithm.sha256);
    expect(totp.digits, 8);
    expect(totp.periodSeconds, 45);
    expect(totp.unknownParameters, <String, String>{'image': 'ignored'});
    expect(hotp.type, ToolboxOtpAuthType.hotp);
    expect(hotp.counter, 42);
    expect(hotp.periodSeconds, isNull);
  });
}

void _registerRejectsAmbiguousOrMalformedOTPAuthURIs(
  ToolboxCryptoExtraService service,
) {
  test('rejects ambiguous or malformed OTP Auth URIs', () {
    final invalid = <String>[
      'https://totp/Example?secret=JBSWY3DPEHPK3PXP',
      'otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP&secret=AA',
      'otpauth://totp/One:alice?secret=JBSWY3DPEHPK3PXP&issuer=Two',
      'otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP',
      'otpauth://totp/alice?secret=JBSWY3DPEHPK3PXP&counter=1',
      'otpauth://hotp/alice?secret=JBSWY3DPEHPK3PXP&counter=-1',
    ];

    for (final uri in invalid) {
      expect(
        () => service.parseOtpAuthUri(uri),
        throwsA(isA<ToolboxCryptoExtraException>()),
        reason: uri,
      );
    }
  });
}

void _registerBoundsManuallyEnteredOTPSecretSize(
  ToolboxCryptoExtraService service,
) {
  test('bounds manually entered OTP secret size', () {
    expect(
      () => service.decodeBase32Secret(
        'A' * (ToolboxCryptoExtraService.maxOtpSecretCharacters + 1),
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerRejectsHOTPCountersBeyondThePortableIntegerRange(
  ToolboxCryptoExtraService service,
) {
  test('rejects HOTP counters beyond the portable integer range', () {
    expect(
      () => service.hotp(
        secret: 'JBSWY3DPEHPK3PXP',
        counter: ToolboxCryptoExtraService.maxOtpCounter + 1,
        digits: 6,
        algorithm: ToolboxCryptoOtpAlgorithm.sha1,
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerSplitsAndRecoversShamirShares(ToolboxCryptoExtraService service) {
  test('splits and recovers Shamir shares', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(
        utf8.encode('correct horse battery staple'),
      ),
      threshold: 3,
      shareCount: 5,
      random: math.Random(42),
    );

    expect(split.shares, hasLength(5));
    expect(split.setId, isNotNull);
    expect(
      split.shares.every((share) => share.text.startsWith('vss1:')),
      isTrue,
    );
    expect(split.shares.every((share) => share.setId == split.setId), isTrue);
    final recovered = service.recoverShamirSecret(
      shareTexts: <String>[
        split.shares[0].text,
        split.shares[2].text,
        split.shares[4].text,
      ],
    );
    expect(recovered.threshold, 3);
    expect(recovered.setId, split.setId);
    expect(recovered.utf8Text, 'correct horse battery staple');
  });
}

void _registerRejectsUnpublishedVss1ShamirShares(
  ToolboxCryptoExtraService service,
) {
  test('rejects incomplete five-field Shamir shares', () {
    expect(
      () => service.recoverShamirSecret(
        shareTexts: const <String>[
          'vss1:2:1:QA==:2c96418a89ad',
          'vss1:2:2:Qw==:dc0ba63386d8',
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerRejectsInsufficientDuplicateAndTamperedShamirShares(
  ToolboxCryptoExtraService service,
) {
  test('rejects insufficient, duplicate, and tampered Shamir shares', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('seed phrase')),
      threshold: 3,
      shareCount: 4,
      random: math.Random(9),
    );

    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[split.shares[0].text, split.shares[1].text],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          split.shares[0].text,
          split.shares[0].text,
          split.shares[1].text,
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
    final tampered = split.shares[0].text;
    final replacement = tampered.endsWith('0') ? '1' : '0';
    final badChecksum =
        '${tampered.substring(0, tampered.length - 1)}$replacement';
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          badChecksum,
          split.shares[1].text,
          split.shares[2].text,
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerRejectsValidSharesMixedFromDifferentShamirSplitSets(
  ToolboxCryptoExtraService service,
) {
  test('rejects valid shares mixed from different Shamir split sets', () {
    final first = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('alpha secret')),
      threshold: 3,
      shareCount: 4,
      random: math.Random(101),
    );
    final second = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('bravo secret')),
      threshold: 3,
      shareCount: 4,
      random: math.Random(202),
    );

    expect(first.setId, isNot(second.setId));
    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          first.shares[0].text,
          first.shares[1].text,
          second.shares[2].text,
        ],
      ),
      throwsA(isA<ToolboxCryptoExtraException>()),
    );
  });
}

void _registerRejectsVss2PayloadTamperingEvenWithRecomputedShareChecksum(
  ToolboxCryptoExtraService service,
) {
  test(
    'rejects vss1 payload tampering even with recomputed share checksum',
    () {
      final split = service.splitShamirSecret(
        secretBytes: Uint8List.fromList(utf8.encode('integrity protected')),
        threshold: 3,
        shareCount: 4,
        random: math.Random(303),
      );
      final tamperedShare = _rewriteVss2SharePayload(split.shares[0].text);

      expect(
        () => service.recoverShamirSecret(
          shareTexts: <String>[
            tamperedShare,
            split.shares[1].text,
            split.shares[2].text,
          ],
        ),
        throwsA(isA<ToolboxCryptoExtraException>()),
      );
    },
  );
}

void _registerRecoversVss2SecretWhenOneExtraShareIsMalicious(
  ToolboxCryptoExtraService service,
) {
  test('recovers vss1 secret when one extra share is malicious', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('quorum survives noise')),
      threshold: 3,
      shareCount: 5,
      random: math.Random(404),
    );
    final tamperedShare = _rewriteVss2SharePayload(split.shares[0].text);

    final recovered = service.recoverShamirSecret(
      shareTexts: <String>[
        tamperedShare,
        split.shares[1].text,
        split.shares[2].text,
        split.shares[3].text,
      ],
    );

    expect(recovered.utf8Text, 'quorum survives noise');
    expect(recovered.setId, split.setId);
  });
}

void _registerRecoversAllVss2SharesWithoutExhaustiveCombinationSearch(
  ToolboxCryptoExtraService service,
) {
  test('recovers all vss1 shares without exhaustive combination search', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('wide quorum')),
      threshold: 8,
      shareCount: 16,
      random: math.Random(505),
    );

    final recovered = service.recoverShamirSecret(
      shareTexts: split.shares.map((share) => share.text).toList(),
    );

    expect(recovered.utf8Text, 'wide quorum');
    expect(recovered.setId, split.setId);
  });
}

void _registerBoundsVss2AutomaticRecoveryCombinations(
  ToolboxCryptoExtraService service,
) {
  test('bounds vss1 automatic recovery combinations', () {
    final split = service.splitShamirSecret(
      secretBytes: Uint8List.fromList(utf8.encode('bounded quorum')),
      threshold: 8,
      shareCount: 16,
      random: math.Random(606),
    );
    final tamperedShare = _rewriteVss2SharePayload(split.shares[0].text);

    expect(
      () => service.recoverShamirSecret(
        shareTexts: <String>[
          tamperedShare,
          for (final share in split.shares.skip(1)) share.text,
        ],
      ),
      throwsA(
        isA<ToolboxCryptoExtraException>().having(
          (error) => error.message,
          'message',
          contains('Too many share combinations'),
        ),
      ),
    );
  });
}

String _asciiText(int length) {
  final bytes = Uint8List(length);
  bytes.fillRange(0, bytes.length, 0x61);
  return String.fromCharCodes(bytes);
}

String _repeatedCodeUnit(int codeUnit, int length) {
  final codeUnits = Uint16List(length);
  codeUnits.fillRange(0, codeUnits.length, codeUnit);
  return String.fromCharCodes(codeUnits);
}

String _rewriteVss2SharePayload(String shareText) {
  final parts = shareText.split(':');
  final payloadBytes = Uint8List.fromList(base64Url.decode(parts[4]));
  payloadBytes[0] ^= 0x01;
  final payload = base64UrlEncode(payloadBytes);
  final fingerprint = crypto.sha256
      .convert(utf8.encode('vss1:${parts[1]}:${parts[2]}:${parts[3]}:$payload'))
      .toString()
      .substring(0, 16);
  return 'vss1:${parts[1]}:${parts[2]}:${parts[3]}:$payload:$fingerprint';
}
