import 'package:cipher_vault_toolbox/src/core/encoding/canonical_base64.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('canonicalBase64DecodedLength', () {
    test('accepts canonical padded standard Base64', () {
      expect(canonicalBase64DecodedLength('AA==', maximumDecodedBytes: 3), 1);
      expect(canonicalBase64DecodedLength('AAA=', maximumDecodedBytes: 3), 2);
      expect(canonicalBase64DecodedLength('AAAA', maximumDecodedBytes: 3), 3);
    });

    test('rejects noncanonical standard Base64 tails and padding', () {
      for (final value in <String>[
        'AB==',
        'AAB=',
        'AA=',
        'AA===',
        '=AAA',
        'AA=A',
        'AA==\n',
        'AA-_',
      ]) {
        expect(
          () => canonicalBase64DecodedLength(value, maximumDecodedBytes: 8),
          throwsA(isA<CanonicalBase64Exception>()),
          reason: value,
        );
      }
    });

    test('accepts canonical unpadded URL-safe Base64', () {
      expect(
        canonicalBase64DecodedLength(
          'AA',
          maximumDecodedBytes: 3,
          alphabet: CanonicalBase64Alphabet.urlSafe,
          padding: CanonicalBase64Padding.forbidden,
        ),
        1,
      );
      expect(
        canonicalBase64DecodedLength(
          'AAA',
          maximumDecodedBytes: 3,
          alphabet: CanonicalBase64Alphabet.urlSafe,
          padding: CanonicalBase64Padding.forbidden,
        ),
        2,
      );
    });

    test('rejects invalid URL-safe alphabet and unused bits', () {
      for (final value in <String>['AB', 'AAB', 'AA==', 'AA+/']) {
        expect(
          () => canonicalBase64DecodedLength(
            value,
            maximumDecodedBytes: 8,
            alphabet: CanonicalBase64Alphabet.urlSafe,
            padding: CanonicalBase64Padding.forbidden,
          ),
          throwsA(isA<CanonicalBase64Exception>()),
          reason: value,
        );
      }
    });

    test('reports encoded and decoded resource limits separately', () {
      expect(
        () => canonicalBase64DecodedLength('AAAAAA==', maximumDecodedBytes: 1),
        throwsA(
          isA<CanonicalBase64Exception>().having(
            (error) => error.failure,
            'failure',
            CanonicalBase64Failure.encodedLengthExceeded,
          ),
        ),
      );
      expect(
        () => canonicalBase64DecodedLength('AAA=', maximumDecodedBytes: 1),
        throwsA(
          isA<CanonicalBase64Exception>().having(
            (error) => error.failure,
            'failure',
            CanonicalBase64Failure.decodedLengthExceeded,
          ),
        ),
      );
    });
  });
}
