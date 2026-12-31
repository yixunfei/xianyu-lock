import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/dense_text/domain/dense_text_models.dart';
import 'package:cipher_vault_toolbox/src/features/dense_text/infrastructure/dense_text_codec.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  _registerRoundTrips();
  test('rejects an overlapping marker at a cover boundary', () {
    for (final first in ['A', '🧪', '\u2063']) {
      for (final suffix in ['\u2060\u2063', '\u2061\u2063']) {
        expect(
          () => DenseTextCodec.encode(
            Uint8List.fromList([42]),
            DenseTextEncoding.invisible,
            cover: '$first$suffix!',
          ),
          throwsA(isA<DenseTextException>()),
        );
      }
    }
  });
  _registerMalformedInputs();
  _registerLimits();
}

void _registerRoundTrips() {
  final allBytes = Uint8List.fromList(List.generate(256, (index) => index));
  for (final encoding in DenseTextEncoding.values) {
    test('${encoding.name}: every byte round trips with Unicode cover', () {
      const cover = '🧪中文测试\nEnglish text ☀️';
      final text = DenseTextCodec.encode(allBytes, encoding, cover: cover);
      final (bytes, detected) = DenseTextCodec.decode(text);
      expect(bytes, allBytes);
      expect(detected, encoding);
      if (encoding == DenseTextEncoding.invisible) {
        final start = text.indexOf(DenseTextCodec.invisibleStart);
        final end = text.indexOf(DenseTextCodec.invisibleEnd);
        expect(
          text.substring(0, start) +
              text.substring(end + DenseTextCodec.invisibleEnd.length),
          cover,
        );
      }
    });

    test('${encoding.name}: maximum envelope and maximum cover round trip', () {
      final data = Uint8List(DenseTextLimits.envelopeBytes)
        ..fillRange(0, DenseTextLimits.envelopeBytes, 255);
      final text = DenseTextCodec.encode(
        data,
        encoding,
        cover: 'x' * DenseTextLimits.coverBytes,
      );
      expect(
        utf8.encode(text).length,
        lessThanOrEqualTo(DenseTextLimits.inputBytes),
      );
      expect(DenseTextCodec.decode(text).$1, data);
    });
  }
}

void _registerMalformedInputs() {
  final allBytes = Uint8List.fromList(List.generate(256, (index) => index));
  test('visible wrapping is tolerated, other mutations are rejected', () {
    final text = DenseTextCodec.encode(allBytes, DenseTextEncoding.visible);
    final wrapped = '${text.substring(0, 40)}\r\n ${text.substring(40)}';
    expect(DenseTextCodec.decode(wrapped).$1, allBytes);
    for (final invalid in [
      '$text!',
      '$text$text',
      text.replaceFirst('CVT64:', 'OTHER:'),
      'CVT64:AB==',
    ]) {
      expect(
        () => DenseTextCodec.decode(invalid),
        throwsA(isA<DenseTextException>()),
      );
    }
  });

  test(
    'invisible deletion, insertion, duplicate blocks and removed markers fail',
    () {
      final text = DenseTextCodec.encode(
        allBytes,
        DenseTextEncoding.invisible,
        cover: 'Hello',
      );
      for (final invalid in [
        text.replaceFirst(DenseTextCodec.invisibleStart, ''),
        text.replaceFirst(DenseTextCodec.invisibleEnd, ''),
        text.replaceFirst('\ufe00', 'a'),
        text.replaceFirst('\ufe00', '\u200b'),
        '$text$text',
        '${DenseTextCodec.invisibleEnd}$text',
      ]) {
        expect(
          () => DenseTextCodec.decode(invalid),
          throwsA(isA<DenseTextException>()),
        );
      }
    },
  );

  test('cover cannot contain existing encoded blocks', () {
    for (final cover in [
      '',
      '  \n',
      'x${DenseTextCodec.invisibleStart}',
      DenseTextCodec.invisibleEnd,
    ]) {
      expect(
        () => DenseTextCodec.encode(
          allBytes,
          DenseTextEncoding.invisible,
          cover: cover,
        ),
        throwsA(isA<DenseTextException>()),
      );
    }
  });
}

void _registerLimits() {
  test('limits count UTF-8 bytes and reject malformed UTF-16', () {
    expect(DenseTextLimits.textBytes('中文🧪', 10), 10);
    for (final invalid in ['中文🧪x', '\ud800']) {
      expect(
        () => DenseTextLimits.textBytes(invalid, 10),
        throwsA(isA<DenseTextException>()),
      );
    }
    expect(
      () => DenseTextCodec.decode('x' * (DenseTextLimits.inputBytes + 1)),
      throwsA(isA<DenseTextException>()),
    );
    expect(
      () => DenseTextCodec.encode(
        Uint8List(DenseTextLimits.envelopeBytes + 1),
        DenseTextEncoding.visible,
      ),
      throwsA(isA<DenseTextException>()),
    );
  });
}
