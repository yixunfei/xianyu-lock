import 'dart:convert';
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

  _registerOutputLimits(() => temporaryDirectory);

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

  test('keeps the first publication when two saves overlap', () async {
    final target = File('${temporaryDirectory.path}/shared.txt');
    final winner = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
    );
    final delayed = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
      beforeCommitForTesting: () async {
        expect(await winner.save(['done']), target.absolute.path);
        expect(await target.readAsBytes(), utf8.encode('done'));
      },
    );

    await expectLater(
      delayed.save(['replacement']),
      throwsA(isA<TextSteganographyCarrierImportException>()),
    );
    expect(await target.readAsBytes(), utf8.encode('done'));
    expect(temporaryDirectory.listSync(), hasLength(1));
  });

  test(
    'an interrupted save neither blocks a retry nor loses its file',
    () async {
      final target = File('${temporaryDirectory.path}/encoded.txt');
      final legacy = await File('${target.path}.cvt-pending').writeAsBytes([8]);
      final writer = TextSteganographyFileOutputWriter(
        choosePath: () async => target.path,
      );

      expect(await writer.save(['retry']), target.absolute.path);
      expect(await target.readAsString(), 'retry');
      expect(await legacy.readAsBytes(), [8]);
      expect(temporaryDirectory.listSync(), hasLength(2));
    },
  );

  test('failure cleans up only the file created for this save', () async {
    final target = File('${temporaryDirectory.path}/encoded.txt');
    late File unrelated;
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
      beforeCommitForTesting: () async {
        final staging = temporaryDirectory.listSync().single as Directory;
        unrelated = await File('${staging.path}/other').writeAsBytes([9]);
        throw const FileSystemException('Interrupted save');
      },
    );

    await expectLater(
      writer.save(['unfinished']),
      throwsA(isA<TextSteganographyCarrierImportException>()),
    );
    expect(await target.exists(), isFalse);
    expect(await unrelated.readAsBytes(), [9]);
    expect(unrelated.parent.listSync(), hasLength(1));
  });

  test('returns null when the save destination is cancelled', _cancelSave);
}

Future<void> _cancelSave() async {
  final writer = TextSteganographyFileOutputWriter(
    choosePath: () async => null,
  );

  expect(await writer.save(<String>['carrier']), isNull);
}

void _registerOutputLimits(Directory Function() directory) {
  test('writes one public carrier per LF-delimited line', () async {
    final target = File('${directory().path}/encoded.txt');
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
    );

    final saved = await writer.save(<String>['first', '第二条', 'last']);

    expect(saved, target.absolute.path);
    expect(await target.readAsString(), 'first\n第二条\nlast');
    expect(directory().listSync(), hasLength(1));
  });

  test('a full-width space expansion can cross the import budget', () async {
    final target = File('${directory().path}/expanded.txt');
    final writer = TextSteganographyFileOutputWriter(
      choosePath: () async => target.path,
    );
    const limit = 8 * 1024 * 1024;
    await writer.save(['a' * (limit - 3), '　']);
    expect(await target.length(), limit + 1);
  });
}
