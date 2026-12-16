import 'dart:convert';
import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/text_steganography/application/text_steganography_ports.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_carrier_importer.dart';
import 'package:flutter_test/flutter_test.dart';

late Directory _temporaryDirectory;
const _importer = StreamingTextSteganographyCarrierImporter();

void main() {
  setUp(() async {
    _temporaryDirectory = await Directory.systemTemp.createTemp(
      'cvt-text-stego-import-',
    );
  });

  tearDown(() async {
    await _temporaryDirectory.delete(recursive: true);
  });

  _registerTextSteganographyCarrierCleaningTests();
  _registerTextSteganographyCarrierLimitTests();
  _registerTextSteganographyAdaptivePoolTests();
}

void _registerTextSteganographyCarrierCleaningTests() {
  test('conservatively cleans framing and preserves carrier content', () async {
    const decomposed = 'cafe\u0301  value';
    const nonBreakingBoundary = '\u00a0edge\u00a0';
    final bytes = <int>[
      0xef,
      0xbb,
      0xbf,
      ...utf8.encode(
        '\tfirst  line\t\r\n'
        '   \r'
        '$decomposed\r'
        '\t\t\n'
        '$nonBreakingBoundary\n'
        'duplicate\tinside\r\n'
        'duplicate\tinside\n',
      ),
    ];
    final file = await _writeBytes('carriers.txt', bytes);

    final result = await _importer.read(
      _request(file, bytes.length),
      cancellation: TextSteganographyCancellationSignal(),
    );

    expect(result.carriers, <String>[
      'first  line',
      'caf\u00e9  value',
      nonBreakingBoundary,
      'duplicate\tinside',
      'duplicate\tinside',
    ]);
    expect(result.sourceBytes, bytes.length);
    expect(result.adjustments.bomRemoved, isTrue);
    expect(result.adjustments.blankLinesRemoved, 2);
    expect(result.adjustments.boundaryWhitespaceTrimmedLines, 1);
    expect(result.adjustments.nfcNormalizedLines, 1);
    expect(result.adjustments.normalizedLineEndings, 4);
  });

  test('accepts a final terminator and rejects an all-blank batch', () async {
    final accepted = await _writeText('terminated.txt', 'one\ntwo\n');
    expect(
      (await _importer.read(
        _request(accepted, await accepted.length()),
        cancellation: TextSteganographyCancellationSignal(),
      )).carriers,
      <String>['one', 'two'],
    );

    final blank = await _writeText('blank.txt', '\n \t\r\n');
    await _expectImportFailure(
      _request(blank, await blank.length()),
      TextSteganographyCarrierImportErrorCode.emptyCarrier,
    );
  });

  test('rejects malformed UTF-8 after optional BOM handling', () async {
    final malformed = await _writeBytes('malformed.txt', <int>[
      0xef,
      0xbb,
      0xbf,
      0xc3,
      0x28,
    ]);
    await _expectImportFailure(
      _request(malformed, await malformed.length()),
      TextSteganographyCarrierImportErrorCode.malformedUtf8,
    );
  });
}

void _registerTextSteganographyCarrierLimitTests() {
  test('applies the per-entry limit after conservative cleaning', () async {
    final maximum = List<String>.filled(
      TextSteganographyProfile.maximumCarrierUtf8Bytes,
      'a',
    ).join();
    final accepted = await _writeText('boundary.txt', ' \t$maximum\t ');
    final result = await _importer.read(
      _request(accepted, await accepted.length()),
      cancellation: TextSteganographyCancellationSignal(),
    );
    expect(result.carriers.single, maximum);
    expect(result.adjustments.boundaryWhitespaceTrimmedLines, 1);

    final overlong = await _writeText('overlong.txt', '${maximum}a');
    final overlongResult = await _importer.read(
      _request(overlong, await overlong.length()),
      cancellation: TextSteganographyCancellationSignal(),
    );
    expect(overlongResult.oversizedCarrierCount, 1);
  });

  test(
    'accepts extra carriers and rejects an oversized declared file',
    () async {
      final tooMany = await _writeText(
        'too-many.txt',
        List<String>.filled(
          TextSteganographyProfile.maximumCarriers + 1,
          'a',
        ).join('\n'),
      );
      final tooManyResult = await _importer.read(
        TextSteganographyCarrierImportRequest(
          path: tooMany.path,
          displayName: 'too-many.txt',
          declaredBytes: await tooMany.length(),
          poolBudget: TextSteganographyCarrierPoolBudget.sixteenMiB,
        ),
        cancellation: TextSteganographyCancellationSignal(),
      );
      expect(
        tooManyResult.carriers.length,
        TextSteganographyProfile.maximumCarriers + 1,
      );

      await _expectImportFailure(
        TextSteganographyCarrierImportRequest(
          path: tooMany.path,
          displayName: 'too-many.txt',
          declaredBytes: TextSteganographyProfile.maximumCarrierFileBytes + 1,
        ),
        TextSteganographyCarrierImportErrorCode.carrierLimit,
      );
    },
  );

  test('rejects picker length drift and pre-cancelled import', () async {
    final file = await _writeText('changed.txt', 'carrier');
    await _expectImportFailure(
      _request(file, (await file.length()) + 1),
      TextSteganographyCarrierImportErrorCode.fileChanged,
    );

    final cancellation = TextSteganographyCancellationSignal()..cancel();
    await expectLater(
      _importer.read(
        _request(file, await file.length()),
        cancellation: cancellation,
      ),
      _importFailure(TextSteganographyCarrierImportErrorCode.cancelled),
    );
  });
}

void _registerTextSteganographyAdaptivePoolTests() {
  test('freezes the selectable public pool resource budgets', () {
    expect(
      TextSteganographyCarrierPoolBudget.values.map(
        (budget) => budget.maximumSourceBytes,
      ),
      <int>[8 * 1024 * 1024, 16 * 1024 * 1024, 32 * 1024 * 1024],
    );
    expect(
      TextSteganographyCarrierPoolBudget.values.map(
        (budget) => budget.maximumEntries,
      ),
      <int>[131072, 262144, 524288],
    );
    expect(
      TextSteganographyCarrierPoolBudget.defaultBudget,
      TextSteganographyCarrierPoolBudget.eightMiB,
    );
  });

  test('accepts a long public pool and records oversized entries', () async {
    final source = List<String>.generate(
      TextSteganographyProfile.maximumCarriers + 8,
      (index) =>
          index == 3 ? List<String>.filled(401, 'x').join() : 'carrier $index',
    ).join('\n');
    final file = await _writeText('adaptive.txt', source);
    final result = await _importer.read(
      TextSteganographyCarrierImportRequest(
        path: file.path,
        displayName: 'adaptive.txt',
        declaredBytes: await file.length(),
        poolBudget: TextSteganographyCarrierPoolBudget.sixteenMiB,
      ),
      cancellation: TextSteganographyCancellationSignal(),
    );
    expect(
      result.carriers.length,
      TextSteganographyProfile.maximumCarriers + 8,
    );
    expect(result.oversizedCarrierCount, 1);
  });
}

Future<File> _writeText(String name, String value) async {
  final file = File('${_temporaryDirectory.path}/$name');
  await file.writeAsString(value, flush: true);
  return file;
}

Future<File> _writeBytes(String name, List<int> value) async {
  final file = File('${_temporaryDirectory.path}/$name');
  await file.writeAsBytes(value, flush: true);
  return file;
}

TextSteganographyCarrierImportRequest _request(File file, int declaredBytes) {
  return TextSteganographyCarrierImportRequest(
    path: file.path,
    displayName: file.uri.pathSegments.last,
    declaredBytes: declaredBytes,
  );
}

Future<void> _expectImportFailure(
  TextSteganographyCarrierImportRequest request,
  TextSteganographyCarrierImportErrorCode code,
) async {
  await expectLater(
    _importer.read(
      request,
      cancellation: TextSteganographyCancellationSignal(),
    ),
    _importFailure(code),
  );
}

Matcher _importFailure(TextSteganographyCarrierImportErrorCode code) => throwsA(
  isA<TextSteganographyCarrierImportException>().having(
    (error) => error.code,
    'code',
    code,
  ),
);
