import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';

import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';

void main() {
  group('ToolboxPublicShareService provider contracts', () {
    _registerProviderCatalogTest();
    _registerUguuTest();
    _registerUguuMetadataRejectionTest();
    _registerFilebinTest();
    _registerProviderMetadataRejectionTests();
    _registerFilebinIntegrityRejectionTest();
    _registerPublicUrlBoundaryTests();
  });

  group('ToolboxPublicShareService transport boundaries', () {
    _registerMobileUploadTimeoutTest();
    _registerStreamingPayloadTest();
    _registerCancellationTest();
    _registerRunningCancellationTest();
    _registerEarlyResponseTest();
    _registerStreamLengthDriftTest();
    _registerBoundedResponseCleanupTest();
    _registerRedirectRejectionTest();
    _registerRejectedResponseDetailsTest();
    _registerTransportFailureClassificationTest();
    _registerPayloadValidationTests();
  });
}

void _registerProviderCatalogTest() {
  test('registers only verified direct-upload providers', () {
    final providers = ToolboxPublicShareService.providers;

    expect(
      providers.map((provider) => provider.id),
      orderedEquals(ToolboxPublicShareProviderId.values),
    );
    expect(
      providers.map((provider) => provider.host),
      orderedEquals(<String>['uguu.se', 'filebin.net']),
    );
    expect(providers, everyElement(_hasBoundedProviderPolicy()));
    expect(
      () => ToolboxPublicShareService.providerInfo(
        const ToolboxPublicShareProviderId('tmpfiles'),
      ),
      throwsArgumentError,
    );
  });
}

Matcher _hasBoundedProviderPolicy() {
  return isA<ToolboxPublicShareProviderInfo>()
      .having(
        (provider) => provider.maxUploadBytes,
        'maxUploadBytes',
        isNotNull,
      )
      .having(
        (provider) => provider.maxDownloadBytes,
        'maxDownloadBytes',
        greaterThan(0),
      )
      .having((provider) => provider.expiryHint, 'expiryHint', isNotEmpty)
      .having(
        (provider) => provider.descriptionKey,
        'descriptionKey',
        isNotEmpty,
      )
      .having(
        (provider) => provider.retentionPolicyKey,
        'retentionPolicyKey',
        isNotEmpty,
      )
      .having(
        (provider) => provider.networkNoticeKey,
        'networkNoticeKey',
        isNotEmpty,
      )
      .having((provider) => provider.website.scheme, 'website scheme', 'https');
}

void _registerUguuTest() {
  for (final suffix in ['', '?download=a%2Fb&v=1']) {
    test(
      'uploads Uguu with a randomized name and current response fields $suffix',
      () async {
        final bytes = Uint8List.fromList(<int>[1, 2, 3, 4]);
        final client = MockClient.streaming((request, body) async {
          expect(request.url, Uri.parse('https://uguu.se/upload'));
          expect(request.followRedirects, isFalse);
          final multipart = request as http.MultipartRequest;
          final file = multipart.files.single;
          expect(file.field, 'files[]');
          expect(file.filename, matches(RegExp(r'^[0-9a-f]{32}\.bin$')));
          expect(file.filename, isNot('carrier.bin'));
          expect(file.contentType.toString(), 'application/octet-stream');
          await body.drain<void>();
          return _jsonResponse(<String, Object?>{
            'success': true,
            'files': <Map<String, Object?>>[
              <String, Object?>{
                'filename': 'qtaPCVME.bin',
                'size': bytes.length,
                'hash': '84297c5d939f7517',
                'url': 'https://n.uguu.se/qtaPCVME.bin$suffix',
              },
            ],
          });
        });
        addTearDown(client.close);

        final result = await ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.uguu,
          bytes: bytes,
          fileName: 'carrier.bin',
          mediaType: 'application/octet-stream',
          client: client,
        );

        expect(
          ToolboxPublicShareService.registry
              .resolveDownload(result.url)
              ?.target
              .uri,
          result.url,
        );
        expect(result.url.toString(), 'https://n.uguu.se/qtaPCVME.bin$suffix');
        expect(result.name, 'carrier.bin');
        expect(result.sizeBytes, bytes.length);
        expect(result.hash, '84297c5d939f7517');
      },
    );
  }
}

void _registerUguuMetadataRejectionTest() {
  test('rejects unbound or malformed Uguu file metadata', () async {
    var responseIndex = 0;
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      responseIndex += 1;
      final file = <String, Object?>{
        'filename': responseIndex == 1 ? 'different.bin' : 'file.bin',
        'size': 1,
        'hash': responseIndex == 2 ? 'not-a-hash' : '84297c5d939f7517',
        'url': 'https://n.uguu.se/file.bin',
      };
      return _jsonResponse(<String, Object?>{
        'success': true,
        'files': responseIndex == 3
            ? <Map<String, Object?>>[file, file]
            : <Map<String, Object?>>[file],
      });
    });
    addTearDown(client.close);

    for (var index = 0; index < 3; index += 1) {
      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.uguu,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: 'payload.bin',
          client: client,
        ),
        throwsA(
          isA<ToolboxPublicShareException>().having(
            (error) => error.kind,
            'kind',
            ToolboxPublicShareFailureKind.invalidResponse,
          ),
        ),
      );
    }
  });
}

void _registerFilebinTest() {
  test('validates Filebin upload metadata before returning its URL', () async {
    final client = MockClient.streaming((request, body) async {
      expect(request.method, 'POST');
      expect(request.url.host, 'filebin.net');
      expect(request.url.pathSegments, hasLength(2));
      expect(request.url.pathSegments.first, matches(_hexTokenPattern));
      expect(
        request.url.pathSegments.last,
        matches(RegExp(r'^[0-9a-f]{32}\.mp4$')),
      );
      expect(request.headers['Content-Type'], 'video/mp4');
      expect(await body.toBytes(), <int>[1, 2, 3]);
      return _filebinSuccessResponse(
        request,
        sizeBytes: 3,
        hash: crypto.sha256.convert([1, 2, 3]).toString(),
      );
    });
    addTearDown(client.close);

    final result = await ToolboxPublicShareService.uploadBytes(
      provider: ToolboxPublicShareProviderId.filebin,
      bytes: Uint8List.fromList(<int>[1, 2, 3]),
      fileName: '用户视频.mp4',
      mediaType: 'video/mp4',
      client: client,
    );

    expect(result.url.host, 'filebin.net');
    expect(result.name, '用户视频.mp4');
    expect(result.sizeBytes, 3);
    expect(result.hash, crypto.sha256.convert([1, 2, 3]).toString());
    expect(result.expiry, _validExpiry);
  });
}

void _registerProviderMetadataRejectionTests() {
  test('rejects a Uguu size mismatch', () async {
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      return _jsonResponse(<String, Object?>{
        'success': true,
        'files': <Map<String, Object?>>[
          <String, Object?>{
            'filename': 'file.bin',
            'url': 'https://n.uguu.se/file.bin',
            'size': 99,
            'hash': '84297c5d939f7517',
          },
        ],
      });
    });
    addTearDown(client.close);

    await expectLater(
      ToolboxPublicShareService.uploadBytes(
        provider: ToolboxPublicShareProviderId.uguu,
        bytes: Uint8List.fromList(<int>[1]),
        fileName: 'payload.bin',
        client: client,
      ),
      throwsA(
        _publicShareErrorContaining(
          'mismatched',
          kind: ToolboxPublicShareFailureKind.invalidResponse,
        ),
      ),
    );
  });

  test('rejects mismatched or malformed Filebin metadata', () async {
    var responseIndex = 0;
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      responseIndex += 1;
      if (responseIndex == 1) {
        return _filebinSuccessResponse(
          request,
          sizeBytes: 99,
          hash: _repeatedHash('b'),
        );
      }
      return http.StreamedResponse(
        Stream<List<int>>.value(utf8.encode('<html>not json</html>')),
        201,
      );
    });
    addTearDown(client.close);

    for (final expectedMessage in <String>['mismatched', 'malformed JSON']) {
      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.filebin,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: 'payload.bin',
          client: client,
        ),
        throwsA(
          _publicShareErrorContaining(
            expectedMessage,
            kind: ToolboxPublicShareFailureKind.invalidResponse,
          ),
        ),
      );
    }
  });
}

void _registerFilebinIntegrityRejectionTest() {
  test('rejects invalid Filebin integrity and expiry metadata', () async {
    var responseIndex = 0;
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      responseIndex += 1;
      return _filebinSuccessResponse(
        request,
        sizeBytes: 1,
        hash: responseIndex == 1
            ? 'not-a-sha256'
            : responseIndex == 3
            ? _repeatedHash('0')
            : crypto.sha256.convert([1]).toString(),
        expiry: responseIndex == 2
            ? 'not-a-timestamp'
            : responseIndex == 4
            ? '2001-01-01T00:00:00Z'
            : _validExpiry,
      );
    });
    addTearDown(client.close);

    for (var index = 0; index < 4; index += 1) {
      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.filebin,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: 'payload.bin',
          client: client,
        ),
        throwsA(
          _publicShareErrorContaining(
            'mismatched',
            kind: ToolboxPublicShareFailureKind.invalidResponse,
          ),
        ),
      );
    }
  });
}

void _registerPublicUrlBoundaryTests() {
  test('rejects unsafe URLs returned by a provider', () async {
    final unsafeUrls = <String>[
      'http://uguu.se/files/payload.bin',
      'https://attacker.example/payload.bin',
      'https://uguu.se:444/files/payload.bin',
      'https://user@uguu.se/files/payload.bin',
      'https://uguu.se/',
      'https://uguu.se/files/payload.bin#fragment',
    ];
    var responseIndex = 0;
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      final url = unsafeUrls[responseIndex];
      responseIndex += 1;
      return _jsonResponse(<String, Object?>{
        'success': true,
        'files': <Map<String, Object?>>[
          <String, Object?>{'url': url},
        ],
      });
    });
    addTearDown(client.close);

    for (final _ in unsafeUrls) {
      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.uguu,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: 'payload.bin',
          client: client,
        ),
        throwsA(isA<ToolboxPublicShareException>()),
      );
    }
  });
}

void _registerMobileUploadTimeoutTest() {
  test('scales upload deadline for bounded mobile transfers', () {
    expect(
      ToolboxPublicShareLimits.sendTimeoutForBytes(1024 * 1024),
      ToolboxPublicShareLimits.minimumSendTimeout,
    );
    final oneGibTimeout = ToolboxPublicShareLimits.sendTimeoutForBytes(
      1024 * 1024 * 1024,
    );
    expect(oneGibTimeout, greaterThan(const Duration(minutes: 30)));
    expect(
      oneGibTimeout,
      lessThanOrEqualTo(ToolboxPublicShareLimits.maximumSendTimeout),
    );
  });
}

void _registerStreamingPayloadTest() {
  test('uploads file-backed streams without a second payload buffer', () async {
    final chunks = <List<int>>[
      List<int>.filled(1024, 1),
      List<int>.filled(1024, 2),
    ];
    final client = MockClient.streaming((request, body) async {
      expect(request, isA<http.Abortable>());
      final received = await body.toBytes();
      expect(received.length, 2048);
      expect(received.take(1024), everyElement(1));
      expect(received.skip(1024), everyElement(2));
      return _filebinSuccessResponse(
        request,
        sizeBytes: 2048,
        hash: crypto.sha256.convert(received).toString(),
      );
    });
    addTearDown(client.close);

    final result = await ToolboxPublicShareService.upload(
      provider: ToolboxPublicShareProviderId.filebin,
      payload: ToolboxPublicSharePayload.stream(
        fileName: 'large.bin',
        sizeBytes: 2048,
        stream: () => Stream<List<int>>.fromIterable(chunks),
      ),
      client: client,
    );

    expect(result.sizeBytes, 2048);
  });
}

void _registerCancellationTest() {
  test('does not perform a request after cancellation', () async {
    var requests = 0;
    final client = MockClient.streaming((request, _) async {
      requests += 1;
      throw StateError('cancelled share must not send');
    });
    addTearDown(client.close);
    final cancellation = ToolboxPublicShareCancellationToken()..cancel();

    await expectLater(
      ToolboxPublicShareService.uploadBytes(
        provider: ToolboxPublicShareProviderId.uguu,
        bytes: Uint8List.fromList(<int>[1]),
        fileName: 'payload.bin',
        client: client,
        cancellationToken: cancellation,
      ),
      throwsA(isA<ToolboxPublicShareCancelledException>()),
    );
    expect(requests, 0);
  });
}

void _registerRunningCancellationTest() {
  test(
    'running cancellation aborts without closing an injected client',
    () async {
      for (final provider in <ToolboxPublicShareProviderId>[
        ToolboxPublicShareProviderId.filebin,
        ToolboxPublicShareProviderId.uguu,
      ]) {
        final client = _AbortAwareClient();
        addTearDown(client.close);
        final cancellation = ToolboxPublicShareCancellationToken();
        final pending = ToolboxPublicShareService.uploadBytes(
          provider: provider,
          bytes: Uint8List.fromList(<int>[1, 2, 3]),
          fileName: 'payload.bin',
          client: client,
          cancellationToken: cancellation,
        );

        final request = await client.started.future;
        expect(request, isA<http.Abortable>());
        cancellation.cancel();

        await expectLater(
          pending,
          throwsA(isA<ToolboxPublicShareCancelledException>()),
        );
        expect(client.closed, isFalse, reason: provider.name);
      }
    },
  );
}

void _registerEarlyResponseTest() {
  test('rejects success before the payload stream was consumed', () async {
    var sourceListens = 0;
    final client = MockClient.streaming((request, body) async {
      return http.StreamedResponse(Stream<List<int>>.empty(), 201);
    });
    addTearDown(client.close);

    await expectLater(
      ToolboxPublicShareService.upload(
        provider: ToolboxPublicShareProviderId.filebin,
        payload: ToolboxPublicSharePayload.stream(
          fileName: 'large.bin',
          sizeBytes: 3,
          stream: () => Stream<List<int>>.multi((controller) {
            sourceListens += 1;
            controller.add(<int>[1, 2, 3]);
            controller.close();
          }),
        ),
        client: client,
      ),
      throwsA(
        _publicShareErrorContaining(
          'before the file was sent',
          kind: ToolboxPublicShareFailureKind.transport,
        ),
      ),
    );
    expect(sourceListens, 0);
  });
}

void _registerStreamLengthDriftTest() {
  test('rejects streamed files whose actual length changed', () async {
    for (final chunks in <List<List<int>>>[
      <List<int>>[
        <int>[1, 2],
      ],
      <List<int>>[
        <int>[1, 2, 3, 4],
      ],
    ]) {
      final client = MockClient.streaming((request, body) async {
        await body.drain<void>();
        return http.StreamedResponse(Stream<List<int>>.empty(), 201);
      });
      addTearDown(client.close);

      await expectLater(
        ToolboxPublicShareService.upload(
          provider: ToolboxPublicShareProviderId.filebin,
          payload: ToolboxPublicSharePayload.stream(
            fileName: 'changed.bin',
            sizeBytes: 3,
            stream: () => Stream<List<int>>.fromIterable(chunks),
          ),
          client: client,
        ),
        throwsA(
          _publicShareErrorContaining(
            'changed while it was being uploaded',
            kind: ToolboxPublicShareFailureKind.sourceChanged,
          ),
        ),
      );
    }
  });
}

void _registerBoundedResponseCleanupTest() {
  test('oversized response cleanup remains bounded', () async {
    final cleanupGate = Completer<void>();
    final responseChunk = Uint8List(
      ToolboxPublicShareLimits.maxResponseBytes + 1,
    )..fillRange(0, ToolboxPublicShareLimits.maxResponseBytes + 1, 7);
    late StreamController<List<int>> responseController;
    responseController = StreamController<List<int>>(
      sync: true,
      onListen: () => responseController.add(responseChunk),
      onCancel: () => cleanupGate.future,
    );
    addTearDown(() async {
      if (!cleanupGate.isCompleted) cleanupGate.complete();
      await responseController.close();
    });
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      return http.StreamedResponse(responseController.stream, 200);
    });
    addTearDown(client.close);
    final stopwatch = Stopwatch()..start();

    await expectLater(
      ToolboxPublicShareService.uploadBytes(
        provider: ToolboxPublicShareProviderId.uguu,
        bytes: Uint8List.fromList(<int>[1]),
        fileName: 'payload.bin',
        client: client,
      ).timeout(const Duration(seconds: 5)),
      throwsA(isA<ToolboxPublicShareException>()),
    );

    expect(stopwatch.elapsed, lessThan(const Duration(seconds: 4)));
    expect(responseChunk, everyElement(0));
  });
}

void _registerRedirectRejectionTest() {
  test(
    'rejects provider redirects with an actionable transport error',
    () async {
      final client = MockClient.streaming((request, body) async {
        await body.drain<void>();
        return http.StreamedResponse(
          Stream<List<int>>.empty(),
          301,
          headers: <String, String>{'location': 'https://attacker.example'},
        );
      });
      addTearDown(client.close);

      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.uguu,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: 'payload.bin',
          client: client,
        ),
        throwsA(
          _publicShareErrorContaining(
            'Redirects are rejected',
            kind: ToolboxPublicShareFailureKind.rejected,
          ),
        ),
      );
    },
  );
}

void _registerRejectedResponseDetailsTest() {
  test('retains a bounded sanitized rejected-response detail', () async {
    final responseText =
        'Authorization: Bearer provider-secret\n'
        'upload quota exhausted\n'
        '${'x' * (ToolboxPublicShareLimits.maxErrorResponseBytes * 2)}';
    final client = MockClient.streaming((request, body) async {
      await body.drain<void>();
      return http.StreamedResponse(
        Stream<List<int>>.value(utf8.encode(responseText)),
        429,
        reasonPhrase: 'Too Many Requests',
      );
    });
    addTearDown(client.close);

    ToolboxPublicShareException? failure;
    try {
      await ToolboxPublicShareService.uploadBytes(
        provider: ToolboxPublicShareProviderId.uguu,
        bytes: Uint8List.fromList(<int>[1]),
        fileName: 'payload.bin',
        client: client,
      );
    } on ToolboxPublicShareException catch (error) {
      failure = error;
    }

    expect(failure?.kind, ToolboxPublicShareFailureKind.rejected);
    expect(failure?.statusCode, 429);
    expect(failure?.technicalDetails, contains('Too Many Requests'));
    expect(failure?.technicalDetails, contains('upload quota exhausted'));
    expect(failure?.technicalDetails, contains('responseBodyTruncated=true'));
    expect(failure?.technicalDetails, isNot(contains('provider-secret')));
    expect(
      failure!.technicalDetails!.length,
      lessThanOrEqualTo(ToolboxPublicSpaceErrorDetails.maxDisplayedCharacters),
    );
  });
}

void _registerTransportFailureClassificationTest() {
  test('classifies arbitrary client failures as transport errors', () async {
    final client = MockClient.streaming((request, body) async {
      throw StateError('sensitive platform transport detail');
    });
    addTearDown(client.close);

    ToolboxPublicShareException? failure;
    try {
      await ToolboxPublicShareService.uploadBytes(
        provider: ToolboxPublicShareProviderId.uguu,
        bytes: Uint8List.fromList(<int>[1]),
        fileName: 'payload.bin',
        client: client,
      );
    } on ToolboxPublicShareException catch (error) {
      failure = error;
    }

    expect(failure?.message, contains('network request failed'));
    expect(failure?.kind, ToolboxPublicShareFailureKind.transport);
    expect(failure?.technicalDetails, contains('StateError'));
    expect(
      failure?.technicalDetails,
      contains('sensitive platform transport detail'),
    );
  });
}

void _registerPayloadValidationTests() {
  test('rejects invalid payloads before opening a network request', () async {
    var requestCount = 0;
    final client = MockClient.streaming((request, body) async {
      requestCount += 1;
      throw StateError('invalid payload must not reach the network');
    });
    addTearDown(client.close);

    final invalidNames = <String>['', ' payload.bin', 'a/b.bin', 'a\\b.bin'];
    for (final fileName in invalidNames) {
      await expectLater(
        ToolboxPublicShareService.uploadBytes(
          provider: ToolboxPublicShareProviderId.uguu,
          bytes: Uint8List.fromList(<int>[1]),
          fileName: fileName,
          client: client,
        ),
        throwsA(isA<ToolboxPublicShareException>()),
      );
    }
    await expectLater(
      ToolboxPublicShareService.upload(
        provider: ToolboxPublicShareProviderId.uguu,
        payload: ToolboxPublicSharePayload.stream(
          fileName: 'too-large.bin',
          sizeBytes: ToolboxPublicShareLimits.maxUguuUploadBytes + 1,
          stream: () => const Stream<List<int>>.empty(),
        ),
        client: client,
      ),
      throwsA(
        _publicShareErrorContaining(
          'upload limit',
          kind: ToolboxPublicShareFailureKind.uploadLimit,
        ),
      ),
    );
    expect(requestCount, 0);
  });
}

http.StreamedResponse _jsonResponse(
  Map<String, Object?> value, {
  int status = 200,
}) {
  return http.StreamedResponse(
    Stream<List<int>>.value(utf8.encode(jsonEncode(value))),
    status,
    headers: const <String, String>{'content-type': 'application/json'},
  );
}

http.StreamedResponse _filebinSuccessResponse(
  http.BaseRequest request, {
  required int sizeBytes,
  required String hash,
  String expiry = _validExpiry,
}) {
  final pathSegments = request.url.pathSegments;
  return _jsonResponse(<String, Object?>{
    'bin': <String, Object?>{
      'id': pathSegments.first,
      'expired_at': expiry,
      'expired_at_relative': '6 days from now',
    },
    'file': <String, Object?>{
      'filename': pathSegments.last,
      'bytes': sizeBytes,
      'sha256': hash,
    },
  }, status: 201);
}

Matcher _publicShareErrorContaining(
  String text, {
  ToolboxPublicShareFailureKind? kind,
}) {
  var matcher = isA<ToolboxPublicShareException>().having(
    (error) => error.message,
    'message',
    contains(text),
  );
  if (kind != null) {
    matcher = matcher.having((error) => error.kind, 'kind', kind);
  }
  return matcher;
}

String _repeatedHash(String character) =>
    List<String>.filled(64, character).join();

const String _validExpiry = '2099-08-18T06:17:34Z';
final RegExp _hexTokenPattern = RegExp(r'^[0-9a-f]{32}$');

final class _AbortAwareClient extends http.BaseClient {
  final Completer<http.BaseRequest> started = Completer<http.BaseRequest>();
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    if (!started.isCompleted) started.complete(request);
    if (request case http.Abortable(:final abortTrigger?)) {
      await abortTrigger;
      throw http.RequestAbortedException(request.url);
    }
    throw StateError('Expected an abortable public share request.');
  }

  @override
  void close() {
    closed = true;
  }
}
