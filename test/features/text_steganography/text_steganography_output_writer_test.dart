import 'dart:io';

import 'package:cipher_vault_toolbox/src/features/text_steganography/domain/text_steganography_application_models.dart';
import 'package:cipher_vault_toolbox/src/features/text_steganography/infrastructure/text_steganography_output_writer.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  late Directory temporaryDirectory;

  setUp(() async {
    temporaryDirectory = await Directory.systemTemp.createTemp(
      'cvt-text-stego-output-',
    );
  });

  tearDown(() async {
    await temporaryDirectory.delete(recursive: true);
  });

  test('writes one public carrier per LF-delimited line', () async {
    final target = File('${temporaryDirectory.path}/encoded.txt');
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
    );

    final saved = await writer.save(<String>['first', '第二条', 'last']);

    expect(saved, target.absolute.path);
    expect(await target.readAsString(), 'first\n第二条\nlast');
    expect(File('${target.path}.cvt-pending').existsSync(), isFalse);
  });

  test('does not replace an existing destination', () async {
    final target = File('${temporaryDirectory.path}/existing.txt');
    await target.writeAsString('original', flush: true);
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
    );

    await expectLater(
      writer.save(<String>['replacement']),
      throwsA(isA<TextSteganographyCarrierImportException>()),
    );
    expect(await target.readAsString(), 'original');
  });

  test('returns null when the save destination is cancelled', () async {
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => null,
    );

    expect(await writer.save(<String>['carrier']), isNull);
  });
}
