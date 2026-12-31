import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_download_models.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_error_details.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/domain/public_space_models.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_download_response_policy.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_download_stream_io.dart';
import 'package:cipher_vault_toolbox/src/features/public_space/infrastructure/public_space_error_response_reader.dart';
import 'package:flutter_test/flutter_test.dart';

void main() {
  group('public-space streaming download writer', () {
    test(
      'total deadline also bounds waiting for the end of the stream',
      () async {
        final fixture = await _OutputFixture.create();
        addTearDown(fixture.dispose);
        final controller = StreamController<List<int>>()..add([1, 2, 3]);
        final writer = ToolboxPublicSpaceDownloadStreamWriter(
          stream: controller.stream,
          output: fixture.file,
          maximumBytes: 8,
          expectedLength: null,
          expectedSha256: null,
          deadline: DateTime.now().add(const Duration(milliseconds: 250)),
          cancellationToken: ToolboxPublicShareCancellationToken(),
          onProgress: null,
        );
        await expectLater(
          writer.write(),
          throwsA(
            isA<ToolboxPublicSpaceDownloadException>().having(
              (e) => e.kind,
              'kind',
              ToolboxPublicSpaceDownloadFailureKind.transport,
            ),
          ),
        );
        expect(controller.hasListener, isFalse);
        await controller.close();
      },
    );

    _registerLargeStreamTest();
    _registerStreamLimitTests();
    _registerDeclaredLengthTests();
    _registerIntegrityAndCancellationTests();
    _registerThroughputGuardTest();
  });
  group('public-space response hardening', () {
    _registerResponseMetadataTests();
    _registerBoundedErrorDetailsTest();
  });
}

void _registerLargeStreamTest() {
  test(
    'writes a generated large stream without aggregating it in memory',
    () async {
      const chunkSize = 64 * 1024;
      const chunkCount = 256;
      final chunk = Uint8List(chunkSize)..fillRange(0, chunkSize, 0x5a);
      final fixture = await _OutputFixture.create();
      addTearDown(fixture.dispose);

      final outcome = await _writer(
        fixture,
        stream: () async* {
          for (var index = 0; index < chunkCount; index += 1) {
            yield chunk;
          }
        }(),
        maximumBytes: chunkSize * chunkCount,
        expectedLength: chunkSize * chunkCount,
      ).write();

      expect(outcome.sizeBytes, chunkSize * chunkCount);
      expect(outcome.sha256, matches(RegExp(r'^[0-9a-f]{64}$')));
      expect(await fixture.file.length(), outcome.sizeBytes);
    },
  );
}

void _registerStreamLimitTests() {
  final cases =
      <
        ({
          String name,
          Stream<List<int>> stream,
          int maximumBytes,
          int maximumEvents,
          int maximumChunkBytes,
          int maximumEmptyChunks,
          ToolboxPublicSpaceDownloadFailureKind kind,
        })
      >[
        (
          name: 'total bytes',
          stream: Stream<List<int>>.value(<int>[1, 2, 3]),
          maximumBytes: 2,
          maximumEvents: 10,
          maximumChunkBytes: 10,
          maximumEmptyChunks: 2,
          kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
        ),
        (
          name: 'individual chunk',
          stream: Stream<List<int>>.value(<int>[1, 2, 3]),
          maximumBytes: 10,
          maximumEvents: 10,
          maximumChunkBytes: 2,
          maximumEmptyChunks: 2,
          kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
        ),
        (
          name: 'event count',
          stream: Stream<List<int>>.fromIterable(<List<int>>[
            <int>[1],
            <int>[2],
          ]),
          maximumBytes: 10,
          maximumEvents: 1,
          maximumChunkBytes: 10,
          maximumEmptyChunks: 2,
          kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
        ),
        (
          name: 'consecutive empty chunks',
          stream: Stream<List<int>>.fromIterable(<List<int>>[
            <int>[],
            <int>[],
            <int>[1],
          ]),
          maximumBytes: 10,
          maximumEvents: 10,
          maximumChunkBytes: 10,
          maximumEmptyChunks: 1,
          kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        ),
      ];

  for (final testCase in cases) {
    test('rejects ${testCase.name} abuse', () async {
      final fixture = await _OutputFixture.create();
      addTearDown(fixture.dispose);
      await expectLater(
        _writer(
          fixture,
          stream: testCase.stream,
          maximumBytes: testCase.maximumBytes,
          maximumEvents: testCase.maximumEvents,
          maximumChunkBytes: testCase.maximumChunkBytes,
          maximumEmptyChunks: testCase.maximumEmptyChunks,
        ).write(),
        throwsA(_downloadError(testCase.kind)),
      );
    });
  }
}

void _registerDeclaredLengthTests() {
  for (final testCase in <({String name, int declared, List<int> bytes})>[
    (name: 'short body', declared: 3, bytes: <int>[1, 2]),
    (name: 'surplus body', declared: 2, bytes: <int>[1, 2, 3]),
  ]) {
    test('rejects declared length mismatch: ${testCase.name}', () async {
      final fixture = await _OutputFixture.create();
      addTearDown(fixture.dispose);
      await expectLater(
        _writer(
          fixture,
          stream: Stream<List<int>>.value(testCase.bytes),
          maximumBytes: 10,
          expectedLength: testCase.declared,
        ).write(),
        throwsA(
          _downloadError(ToolboxPublicSpaceDownloadFailureKind.invalidResponse),
        ),
      );
    });
  }
}

void _registerIntegrityAndCancellationTests() {
  test('rejects a SHA-256 mismatch', () async {
    final fixture = await _OutputFixture.create();
    addTearDown(fixture.dispose);
    await expectLater(
      _writer(
        fixture,
        stream: Stream<List<int>>.value(<int>[1, 2, 3]),
        maximumBytes: 3,
        expectedLength: 3,
        expectedSha256: '0' * 64,
      ).write(),
      throwsA(
        _downloadError(ToolboxPublicSpaceDownloadFailureKind.integrityMismatch),
      ),
    );
  });

  test('stops a streaming write after cancellation', () async {
    final fixture = await _OutputFixture.create();
    addTearDown(fixture.dispose);
    final cancellation = ToolboxPublicShareCancellationToken();
    final stream = () async* {
      yield <int>[1];
      cancellation.cancel();
      yield <int>[2];
    }();
    await expectLater(
      _writer(
        fixture,
        stream: stream,
        maximumBytes: 10,
        cancellationToken: cancellation,
      ).write(),
      throwsA(isA<ToolboxPublicShareCancelledException>()),
    );
  });
}

void _registerThroughputGuardTest() {
  test('detects a slow rolling transfer window', () {
    final guard = ToolboxPublicSpaceDownloadThroughputGuard(
      minimumBytesPerSecond: 100,
      measurementWindow: const Duration(seconds: 10),
    );

    expect(
      guard.isTooSlow(receivedBytes: 0, elapsed: const Duration(seconds: 9)),
      isFalse,
    );
    expect(
      guard.isTooSlow(receivedBytes: 999, elapsed: const Duration(seconds: 10)),
      isTrue,
    );
    expect(
      guard.isTooSlow(
        receivedBytes: 1999,
        elapsed: const Duration(seconds: 20),
      ),
      isFalse,
    );
  });
}

void _registerResponseMetadataTests() {
  for (final testCase
      in <
        ({
          String name,
          String? encoding,
          String? range,
          int length,
          ToolboxPublicSpaceDownloadFailureKind kind,
        })
      >[
        (
          name: 'compressed payload',
          encoding: 'gzip',
          range: null,
          length: 3,
          kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        ),
        (
          name: 'partial payload',
          encoding: null,
          range: 'bytes 0-2/10',
          length: 3,
          kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
        ),
        (
          name: 'oversized declaration',
          encoding: null,
          range: null,
          length: 11,
          kind: ToolboxPublicSpaceDownloadFailureKind.downloadLimit,
        ),
      ]) {
    test('rejects ${testCase.name}', () {
      expect(
        () => validatePublicSpaceDownloadPayloadMetadata(
          contentEncoding: testCase.encoding,
          contentRange: testCase.range,
          contentLength: testCase.length,
          maximumBytes: 10,
        ),
        throwsA(_downloadError(testCase.kind)),
      );
    });
  }
}

void _registerBoundedErrorDetailsTest() {
  test('bounds and redacts an error response snippet', () async {
    final prefix = utf8.encode(
      'Authorization: Bearer top-secret\n'
      'Cookie: session=secret-cookie\n'
      'https://example.test/error?token=query-secret\n',
    );
    final response = Uint8List(32 * 1024)..fillRange(0, 32 * 1024, 0x41);
    response.setRange(0, prefix.length, prefix);

    final details = await readPublicSpaceErrorResponseDetails(
      Stream<List<int>>.value(response),
      cancellationToken: null,
    );

    expect(details, contains('responseBodyTruncated=true'));
    expect(
      details!.length,
      lessThanOrEqualTo(ToolboxPublicSpaceErrorDetails.maxDisplayedCharacters),
    );
    expect(details, isNot(contains('top-secret')));
    expect(details, isNot(contains('secret-cookie')));
    expect(details, isNot(contains('query-secret')));
    expect(details, contains('[REDACTED]'));
  });
}

ToolboxPublicSpaceDownloadStreamWriter _writer(
  _OutputFixture fixture, {
  required Stream<List<int>> stream,
  required int maximumBytes,
  int? expectedLength,
  String? expectedSha256,
  ToolboxPublicShareCancellationToken? cancellationToken,
  int maximumEvents = 1000,
  int maximumChunkBytes = 1024 * 1024,
  int maximumEmptyChunks = 4,
}) {
  return ToolboxPublicSpaceDownloadStreamWriter(
    stream: stream,
    output: fixture.file,
    maximumBytes: maximumBytes,
    expectedLength: expectedLength,
    expectedSha256: expectedSha256,
    deadline: DateTime.now().add(const Duration(minutes: 1)),
    cancellationToken:
        cancellationToken ?? ToolboxPublicShareCancellationToken(),
    onProgress: null,
    maximumEvents: maximumEvents,
    maximumChunkBytes: maximumChunkBytes,
    maximumConsecutiveEmptyChunks: maximumEmptyChunks,
    minimumBytesPerSecond: 1,
  );
}

Matcher _downloadError(ToolboxPublicSpaceDownloadFailureKind kind) =>
    isA<ToolboxPublicSpaceDownloadException>().having(
      (error) => error.kind,
      'kind',
      kind,
    );

final class _OutputFixture {
  const _OutputFixture(this.directory, this.file);

  final Directory directory;
  final File file;

  static Future<_OutputFixture> create() async {
    final directory = await Directory.systemTemp.createTemp(
      'public_space_stream_test_',
    );
    final file = File('${directory.path}${Platform.pathSeparator}output.bin');
    await file.create(exclusive: true);
    return _OutputFixture(directory, file);
  }

  Future<void> dispose() async {
    if (await directory.exists()) {
      await directory.delete(recursive: true);
    }
  }
}
