import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/domain/steganography_models.dart';
import 'package:cipher_vault_toolbox/src/features/steganography/infrastructure/steganography_bounded_file_reader.dart';

void main() {
  late Directory temporaryDirectory;

  setUp(() async {
    temporaryDirectory = await Directory.systemTemp.createTemp(
      'cvt-stego-bounded-reader-',
    );
  });

  tearDown(() async {
    await temporaryDirectory.delete(recursive: true);
  });

  test('reads exactly the picker-bound file length', () async {
    final file = File('${temporaryDirectory.path}/carrier.wav');
    await file.writeAsBytes(<int>[1, 2, 3, 4, 5], flush: true);

    final bytes = await readSteganographyFileExactBounded(
      path: file.path,
      expectedBytes: 5,
      maximumBytes: 8,
    );

    expect(bytes, <int>[1, 2, 3, 4, 5]);
  });

  test('rejects a file whose length changed after picker admission', () async {
    final file = File('${temporaryDirectory.path}/changed.wav');
    await file.writeAsBytes(<int>[1, 2, 3, 4, 5], flush: true);

    await expectLater(
      readSteganographyFileExactBounded(
        path: file.path,
        expectedBytes: 4,
        maximumBytes: 8,
      ),
      throwsA(
        isA<ToolboxSteganographyException>()
            .having(
              (error) => error.code,
              'code',
              ToolboxSteganographyErrorCode.invalidFormat,
            )
            .having((error) => error.message, 'message', contains('changed')),
      ),
    );
  });

  test('rejects an oversized file before allocating its body buffer', () async {
    final file = File('${temporaryDirectory.path}/oversized.wav');
    await file.writeAsBytes(<int>[1, 2, 3, 4, 5], flush: true);

    await expectLater(
      readSteganographyFileExactBounded(
        path: file.path,
        expectedBytes: 5,
        maximumBytes: 4,
      ),
      throwsA(
        isA<ToolboxSteganographyException>().having(
          (error) => error.code,
          'code',
          ToolboxSteganographyErrorCode.resourceLimit,
        ),
      ),
    );
  });
}
