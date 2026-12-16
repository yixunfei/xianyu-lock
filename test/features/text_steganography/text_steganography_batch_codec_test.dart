import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/crypto/strict_utf8_validation.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_batch_codec.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  test('length-prefixed mixed-language carrier batch round trips', () {
    final carriers = <String>['fix(api): 修复 API边界逻辑', 'API、SDK：接口状态已经完成验证。'];

    final wire = TextSteganographyBatchCodec.encode(carriers);
    final view = ByteData.sublistView(wire);

    expect(wire.sublist(0, 8), <int>[
      0x43,
      0x56,
      0x54,
      0x54,
      0x42,
      0x31,
      0x30,
      0x31,
    ]);
    expect(view.getUint32(8, Endian.little), carriers.length);
    expect(view.getUint32(12, Endian.little), 0);
    final decoded = TextSteganographyBatchCodec.decode(wire);
    expect(decoded, carriers);
    expect(() => decoded.add('不可修改 API载体'), throwsUnsupportedError);
  });

  test('batch decoder rejects framing damage and trailing bytes', () {
    final wire = TextSteganographyBatchCodec.encode(<String>[
      'fix(api): 修复 API边界逻辑',
    ]);
    final badMagic = Uint8List.fromList(wire)..[0] ^= 1;
    final badReserved = Uint8List.fromList(wire)..[12] = 1;
    final trailing = Uint8List(wire.length + 1)..setAll(0, wire);

    expect(
      () => TextSteganographyBatchCodec.decode(badMagic),
      throwsFormatException,
    );
    expect(
      () => TextSteganographyBatchCodec.decode(badReserved),
      throwsFormatException,
    );
    expect(
      () => TextSteganographyBatchCodec.decode(trailing),
      throwsFormatException,
    );
  });

  test('batch encoder rejects malformed UTF-16 and oversized carriers', () {
    expect(
      () => TextSteganographyBatchCodec.encode(<String>['API修复\ud800边界']),
      throwsA(isA<MalformedUtf16Exception>()),
    );
    expect(
      () => TextSteganographyBatchCodec.encode(<String>['A' * 401]),
      throwsA(isA<StrictUtf8ResourceLimitException>()),
    );
    expect(
      () => TextSteganographyBatchCodec.encode(const <String>[]),
      throwsArgumentError,
    );
  });

  test('fixed bucket boundaries match the native protocol', () {
    expect(
      TextSteganographyBucket.forPayloadLength(0),
      TextSteganographyBucket.small,
    );
    expect(
      TextSteganographyBucket.forPayloadLength(18),
      TextSteganographyBucket.small,
    );
    expect(
      TextSteganographyBucket.forPayloadLength(19),
      TextSteganographyBucket.medium,
    );
    expect(
      TextSteganographyBucket.forPayloadLength(68),
      TextSteganographyBucket.medium,
    );
    expect(
      TextSteganographyBucket.forPayloadLength(69),
      TextSteganographyBucket.large,
    );
    expect(
      TextSteganographyBucket.forPayloadLength(118),
      TextSteganographyBucket.large,
    );
    expect(
      () => TextSteganographyBucket.forPayloadLength(119),
      throwsArgumentError,
    );
    expect(TextSteganographyBucket.small.requiredCarriers, 7680);
    expect(TextSteganographyBucket.medium.requiredCarriers, 12800);
    expect(TextSteganographyBucket.large.requiredCarriers, 17920);
  });
}
