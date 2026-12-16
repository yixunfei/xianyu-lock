import 'package:cipher_vault_toolbox/src/core/encoding/bounded_hex.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('bounded hex', () {
    test('decodes mixed-case bytes within an exact bound', () {
      expect(
        decodeBoundedHex(
          '00aBfF',
          maximumDecodedBytes: 3,
          exactDecodedBytes: 3,
        ),
        <int>[0x00, 0xab, 0xff],
      );
    });

    test('rejects input before allocation with stable failure reasons', () {
      _expectFailure('', BoundedHexFailure.empty);
      _expectFailure('000000', BoundedHexFailure.encodedLengthExceeded);
      _expectFailure('0', BoundedHexFailure.invalidLength);
      _expectFailure('0g', BoundedHexFailure.invalidCharacter);
      _expectFailure(
        '00',
        BoundedHexFailure.decodedLengthMismatch,
        exactDecodedBytes: 2,
      );
    });

    test('can require canonical lowercase and map format failures to null', () {
      expect(
        tryDecodeBoundedHex(
          'a0ff',
          maximumDecodedBytes: 2,
          exactDecodedBytes: 2,
          letterCase: BoundedHexCase.lowercase,
        ),
        <int>[0xa0, 0xff],
      );
      expect(
        tryDecodeBoundedHex(
          'A0ff',
          maximumDecodedBytes: 2,
          exactDecodedBytes: 2,
          letterCase: BoundedHexCase.lowercase,
        ),
        isNull,
      );
    });

    test('encodes lowercase and rejects values outside one byte', () {
      expect(encodeLowerHex(<int>[0, 10, 255]), '000aff');
      expect(() => encodeLowerHex(<int>[256]), throwsArgumentError);
    });
  });
}

void _expectFailure(
  String value,
  BoundedHexFailure failure, {
  int? exactDecodedBytes,
}) {
  expect(
    () => decodeBoundedHex(
      value,
      maximumDecodedBytes: 2,
      exactDecodedBytes: exactDecodedBytes,
    ),
    throwsA(
      isA<BoundedHexException>().having(
        (error) => error.failure,
        'failure',
        failure,
      ),
    ),
  );
}
