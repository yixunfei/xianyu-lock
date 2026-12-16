import 'dart:async';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_text_importer.dart';
import 'package:flutter_test/flutter_test.dart';

const _importer = BoundedTextSteganographyCarrierTextImporter();

void main() {
  test(
    'text input uses the same conservative carrier cleaning rules',
    () async {
      const source =
          '\ufeff first  carrier \r\n\t\rsecond\tvalue\nsecond\tvalue';

      final result = await _importer.read(
        const TextSteganographyCarrierTextImportRequest(
          text: source,
          displayName: 'Manual input',
        ),
        cancellation: TextSteganographyCancellationSignal(),
      );

      expect(result.carriers, <String>[
        'first  carrier',
        'second\tvalue',
        'second\tvalue',
      ]);
      expect(result.sourceBytes, greaterThan(source.length));
      expect(result.adjustments.bomRemoved, isTrue);
      expect(result.adjustments.blankLinesRemoved, 1);
      expect(result.adjustments.boundaryWhitespaceTrimmedLines, 1);
      expect(result.adjustments.normalizedLineEndings, 2);
    },
  );

  test('enforces the exact selected UTF-8 text budget', () async {
    final multibyte = List<String>.filled(
      TextSteganographyCarrierPoolBudget.defaultBudget.maximumSourceBytes ~/ 3 +
          1,
      '\u754c',
    ).join();

    await expectLater(
      _importer.read(
        TextSteganographyCarrierTextImportRequest(
          text: multibyte,
          displayName: 'Manual input',
        ),
        cancellation: TextSteganographyCancellationSignal(),
      ),
      _importFailure(TextSteganographyCarrierImportErrorCode.carrierLimit),
    );
  });

  test('rejects malformed UTF-16 instead of encoding a replacement', () async {
    await expectLater(
      _importer.read(
        const TextSteganographyCarrierTextImportRequest(
          text: '\ud800',
          displayName: 'Manual input',
        ),
        cancellation: TextSteganographyCancellationSignal(),
      ),
      _importFailure(TextSteganographyCarrierImportErrorCode.malformedUtf8),
    );
  });

  test('observes cancellation between bounded text chunks', () async {
    final source = List<String>.filled(20000, 'carrier').join('\n');
    final cancellation = TextSteganographyCancellationSignal();

    final operation = _importer.read(
      TextSteganographyCarrierTextImportRequest(
        text: source,
        displayName: 'Manual input',
      ),
      cancellation: cancellation,
    );
    scheduleMicrotask(cancellation.cancel);

    await expectLater(
      operation,
      _importFailure(TextSteganographyCarrierImportErrorCode.cancelled),
    );
  });
}

Matcher _importFailure(TextSteganographyCarrierImportErrorCode code) => throwsA(
  isA<TextSteganographyCarrierImportException>().having(
    (error) => error.code,
    'code',
    code,
  ),
);
