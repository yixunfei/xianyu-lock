import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/services/toolbox_crypto_hash_stream_service.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('ToolboxCryptoHashStreamService', () {
    final service = ToolboxCryptoHashStreamService();

    _registerMatchesStandardAbcVectorsForEveryExposedAlgorithm(service);

    _registerHashesANativeFileUsingBoundedFixedSizeReads(service);

    _registerFailsClosedWhenFileMetadataChangesDuringReading(service);

    _registerRejectsDeclaredLengthMismatchBeforeAcceptingADigest(service);

    _registerEnforcesStreamEventSizeAndCountBudgets(service);

    _registerEnforcesCancellationAndAWallClockDeadline(service);

    _registerCancellationInterruptsAStalledProviderAndBoundsHostileCleanup(
      service,
    );

    _registerCancelsARejectedSourceStreamAndHidesPathDetails(service);

    _registerRejectsEmptyOverLimitAndTruncatedStreams(service);
  });
}

void _registerMatchesStandardAbcVectorsForEveryExposedAlgorithm(
  ToolboxCryptoHashStreamService service,
) {
  test('matches standard abc vectors for every exposed algorithm', () async {
    final expected = <ToolboxCryptoStreamHashAlgorithm, String>{
      ToolboxCryptoStreamHashAlgorithm.md5: '900150983cd24fb0d6963f7d28e17f72',
      ToolboxCryptoStreamHashAlgorithm.sha1:
          'a9993e364706816aba3e25717850c26c9cd0d89d',
      ToolboxCryptoStreamHashAlgorithm.sha256:
          'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad',
      ToolboxCryptoStreamHashAlgorithm.sha384:
          'cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed'
          '8086072ba1e7cc2358baeca134c825a7',
      ToolboxCryptoStreamHashAlgorithm.sha512:
          'ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a'
          '2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f',
      ToolboxCryptoStreamHashAlgorithm.sha3_256:
          '3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532',
      ToolboxCryptoStreamHashAlgorithm.sha3_512:
          'b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e'
          '10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0',
      ToolboxCryptoStreamHashAlgorithm.blake2b256:
          'bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319',
      ToolboxCryptoStreamHashAlgorithm.blake2b512:
          'ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d'
          '17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923',
      ToolboxCryptoStreamHashAlgorithm.whirlpool:
          '4e2448a4c6f486bb16b6562c73b4020bf3043e3a731bce721ae1b303d97e6d4c'
          '7181eebdb6c57e277d0e34957114cbd6c797fc9d95d8b582d225292076d4eef5',
      ToolboxCryptoStreamHashAlgorithm.sm3:
          '66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0',
    };

    for (final entry in expected.entries) {
      final result = await service.hashStream(
        Stream<List<int>>.fromIterable(const <List<int>>[
          <int>[0x61],
          <int>[0x62, 0x63],
        ]),
        expectedLength: 3,
        algorithm: entry.key,
      );
      expect(result.hex, entry.value, reason: entry.key.name);
      expect(result.bytesRead, 3);
      expect(base64Decode(result.base64), hasLength(entry.value.length ~/ 2));
    }
  });
}

void _registerHashesANativeFileUsingBoundedFixedSizeReads(
  ToolboxCryptoHashStreamService service,
) {
  test('hashes a native file using bounded fixed-size reads', () async {
    final directory = await Directory.systemTemp.createTemp('cvt_hash_stream_');
    addTearDown(() => directory.delete(recursive: true));
    final bytes = Uint8List.fromList(
      List<int>.generate(4097, (index) => index & 0xff),
    );
    final file = File('${directory.path}${Platform.pathSeparator}input.bin');
    await file.writeAsBytes(bytes, flush: true);
    var chunks = 0;

    final result = await service.hashFile(
      filePath: file.path,
      expectedLength: bytes.length,
      algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
      chunkBytes: 127,
      maxReadEvents: 64,
      afterChunk: (_) => chunks += 1,
    );

    expect(
      result.hex,
      '1e973d029df2b2c66cb42a942c5edb45966f02abaff29fe99410e44d271d0efc',
    );
    expect(chunks, greaterThan(1));
    expect(result.bytesRead, bytes.length);
  });
}

void _registerFailsClosedWhenFileMetadataChangesDuringReading(
  ToolboxCryptoHashStreamService service,
) {
  test('fails closed when file metadata changes during reading', () async {
    final directory = await Directory.systemTemp.createTemp(
      'cvt_hash_changed_',
    );
    addTearDown(() => directory.delete(recursive: true));
    final file = File('${directory.path}${Platform.pathSeparator}input.bin');
    await file.writeAsBytes(Uint8List(4096), flush: true);
    final initialModified = (await file.stat()).modified;
    var changed = false;

    await expectLater(
      service.hashFile(
        filePath: file.path,
        expectedLength: 4096,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        chunkBytes: 128,
        afterChunk: (_) async {
          if (!changed) {
            changed = true;
            await file.setLastModified(
              initialModified.add(const Duration(seconds: 5)),
            );
          }
        },
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.sourceChanged),
    );
  });
}

void _registerRejectsDeclaredLengthMismatchBeforeAcceptingADigest(
  ToolboxCryptoHashStreamService service,
) {
  test('rejects declared length mismatch before accepting a digest', () async {
    final directory = await Directory.systemTemp.createTemp('cvt_hash_length_');
    addTearDown(() => directory.delete(recursive: true));
    final file = File('${directory.path}${Platform.pathSeparator}input.bin');
    await file.writeAsBytes(const <int>[1, 2, 3], flush: true);

    await expectLater(
      service.hashFile(
        filePath: file.path,
        expectedLength: 4,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.sourceChanged),
    );
  });
}

void _registerEnforcesStreamEventSizeAndCountBudgets(
  ToolboxCryptoHashStreamService service,
) {
  test('enforces stream event size and count budgets', () async {
    await expectLater(
      service.hashStream(
        Stream<List<int>>.value(Uint8List(5)),
        expectedLength: 5,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        maxStreamEventBytes: 4,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.eventTooLarge),
    );
    await expectLater(
      service.hashStream(
        Stream<List<int>>.fromIterable(const <List<int>>[
          <int>[1],
          <int>[2],
          <int>[3],
        ]),
        expectedLength: 3,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        maxStreamEvents: 2,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.tooManyEvents),
    );
  });
}

void _registerEnforcesCancellationAndAWallClockDeadline(
  ToolboxCryptoHashStreamService service,
) {
  test('enforces cancellation and a wall-clock deadline', () async {
    final cancellation = ToolboxCryptoHashCancellationToken()..cancel();
    await expectLater(
      service.hashStream(
        const Stream<List<int>>.empty(),
        expectedLength: 1,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        cancellationToken: cancellation,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.cancelled),
    );

    final controller = StreamController<List<int>>();
    addTearDown(controller.close);
    await expectLater(
      service.hashStream(
        controller.stream,
        expectedLength: 1,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        maxDuration: const Duration(milliseconds: 20),
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.timedOut),
    );
  });
}

void _registerCancellationInterruptsAStalledProviderAndBoundsHostileCleanup(
  ToolboxCryptoHashStreamService service,
) {
  test(
    'cancellation interrupts a stalled provider and bounds hostile cleanup',
    () async {
      final neverFinishesCleanup = Completer<void>();
      var cancellationRequested = false;
      final controller = StreamController<List<int>>(
        onCancel: () {
          cancellationRequested = true;
          return neverFinishesCleanup.future;
        },
      );
      final cancellation = ToolboxCryptoHashCancellationToken();
      final operation = service.hashStream(
        controller.stream,
        expectedLength: 1,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        cancellationToken: cancellation,
        maxDuration: const Duration(minutes: 1),
        cancellationCleanupTimeout: const Duration(milliseconds: 20),
      );

      await Future<void>.delayed(Duration.zero);
      final elapsed = Stopwatch()..start();
      cancellation.cancel();
      await expectLater(
        operation,
        _throwsCode(ToolboxCryptoHashStreamErrorCode.cancelled),
      );
      elapsed.stop();

      expect(cancellationRequested, isTrue);
      expect(elapsed.elapsed, lessThan(const Duration(seconds: 1)));
    },
  );
}

void _registerCancelsARejectedSourceStreamAndHidesPathDetails(
  ToolboxCryptoHashStreamService service,
) {
  test('cancels a rejected source stream and hides path details', () async {
    var cancelled = false;
    final controller = StreamController<List<int>>(
      onCancel: () => cancelled = true,
    );
    controller.add(Uint8List(8));
    await expectLater(
      service.hashStream(
        controller.stream,
        expectedLength: 8,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        maxStreamEventBytes: 4,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.eventTooLarge),
    );
    expect(cancelled, isTrue);
    expect(
      const ToolboxCryptoHashStreamException(
        ToolboxCryptoHashStreamErrorCode.sourceUnavailable,
      ).toString(),
      isNot(contains(Directory.systemTemp.path)),
    );
    await controller.close();
  });
}

void _registerRejectsEmptyOverLimitAndTruncatedStreams(
  ToolboxCryptoHashStreamService service,
) {
  test('rejects empty, over-limit, and truncated streams', () async {
    await expectLater(
      service.hashStream(
        const Stream<List<int>>.empty(),
        expectedLength: 0,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.empty),
    );
    await expectLater(
      service.hashStream(
        Stream<List<int>>.value(const <int>[1, 2, 3]),
        expectedLength: 3,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
        maxBytes: 2,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.tooLarge),
    );
    await expectLater(
      service.hashStream(
        Stream<List<int>>.value(const <int>[1, 2]),
        expectedLength: 3,
        algorithm: ToolboxCryptoStreamHashAlgorithm.sha256,
      ),
      _throwsCode(ToolboxCryptoHashStreamErrorCode.sourceChanged),
    );
  });
}

Matcher _throwsCode(ToolboxCryptoHashStreamErrorCode code) {
  return throwsA(
    isA<ToolboxCryptoHashStreamException>().having(
      (error) => error.code,
      'code',
      code,
    ),
  );
}
