import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:http/http.dart' as http;
import 'package:http/testing.dart';
import 'package:cipher_vault_toolbox/src/services/toolbox_image_to_web_service.dart';

void main() {
  group('ToolboxImageToWebService', () {
    test('long inner suffix never exceeds the basename budget', () {
      for (final input in [
        'photo.${'x' * 160}',
        'photo.${'x' * 159}',
        '😀' * 81,
        '${'a' * 155}😀.png',
      ]) {
        final name = ToolboxImageToWebService.safeBaseName(input);
        expect(name.length, inInclusiveRange(1, 160));
        expect(utf8.decode(utf8.encode(name)), name);
      }
      expect(
        ToolboxImageToWebService.safeBaseName('${'a' * 155}😀.png'),
        '${'a' * 155}.png',
      );
    });
    _registerBuildsASingleFileHTMLPageWithEscapedMetadata();

    _registerParsesUguuUploadJSONResponse();

    _registerRejectsNonPublicUguuUploadURLs();

    _registerUploadsPNGWithRandomizedPublicFileNameAndBoundedResponse();

    _registerRejectsUnsafeUploadCandidatesAndOversizedUploadResponses();

    _registerCancelsAnUploadResponseThatExceedsTheTotalDeadline();

    _registerCancelledUploadCreatesNoHTTPRequest();

    _registerRunningCancellationAbortsResponseConsumptionAndWipesChunks();

    _registerBoundsHostileUploadResponseEventCounts();

    _registerDetectsCommonImageMimeTypes();

    _registerSanitizesImagePageAndUploadFileNames();
  });
}

void _registerBuildsASingleFileHTMLPageWithEscapedMetadata() {
  test('builds a single-file HTML page with escaped metadata', () {
    final imageBytes = Uint8List.fromList(<int>[
      0x89,
      0x50,
      0x4E,
      0x47,
      0x0D,
      0x0A,
      0x1A,
      0x0A,
    ]);
    final html = ToolboxImageToWebService.buildHtml(
      ToolboxImageToWebRequest(
        imageBytes: imageBytes,
        fileName: 'cat.png',
        width: 320,
        height: 240,
        title: 'Cat <demo> "quote"',
        altText: 'orange & white "friend"',
        fit: ToolboxImageToWebFit.cover,
        background: ToolboxImageToWebBackground.checker,
      ),
    );

    expect(html, contains('<!doctype html>'));
    expect(html, contains('Cat &lt;demo&gt;'));
    expect(html, contains('&quot;quote&quot;'));
    expect(html, contains('orange &amp; white &quot;friend&quot;'));
    expect(html, contains('Content-Security-Policy'));
    expect(html, contains("script-src 'none'"));
    expect(html, contains('data:image/png;base64,'));
    expect(html, contains(base64Encode(imageBytes)));
    expect(html, contains('fit-cover'));
    expect(html, contains('bg-checker'));
  });
}

void _registerParsesUguuUploadJSONResponse() {
  test('parses Uguu upload JSON response', () {
    final result = ToolboxImageToWebService.parseUguuUploadResponse(
      jsonEncode(<String, Object?>{
        'success': true,
        'files': <Map<String, Object?>>[
          <String, Object?>{
            'hash': 'abc',
            'name': 'cat.png',
            'url': 'https://uguu.se/files/cat.png',
            'size': '1234',
          },
        ],
      }),
    );

    expect(result.url.toString(), 'https://uguu.se/files/cat.png');
    expect(result.name, 'cat.png');
    expect(result.hash, 'abc');
    expect(result.sizeBytes, 1234);
  });
}

void _registerRejectsNonPublicUguuUploadURLs() {
  test('rejects non-public Uguu upload URLs', () {
    String responseFor(String url) {
      return jsonEncode(<String, Object?>{
        'success': true,
        'files': <Map<String, Object?>>[
          <String, Object?>{
            'hash': 'abc',
            'name': 'cat.png',
            'url': url,
            'size': '1234',
          },
        ],
      });
    }

    expect(
      () => ToolboxImageToWebService.parseUguuUploadResponse(
        responseFor('http://files.example.test/cat.png'),
      ),
      throwsFormatException,
    );
    expect(
      () => ToolboxImageToWebService.parseUguuUploadResponse(
        responseFor('https://files.example.test/cat.png'),
      ),
      throwsFormatException,
    );
    expect(
      () => ToolboxImageToWebService.parseUguuUploadResponse(
        responseFor('https://127.0.0.1/cat.png'),
      ),
      throwsFormatException,
    );
    expect(
      () => ToolboxImageToWebService.parseUguuUploadResponse(
        responseFor('https://192.168.1.20/cat.png'),
      ),
      throwsFormatException,
    );
    expect(
      () => ToolboxImageToWebService.parseUguuUploadResponse(
        responseFor('https://[::1]/cat.png'),
      ),
      throwsFormatException,
    );
  });
}

void _registerUploadsPNGWithRandomizedPublicFileNameAndBoundedResponse() {
  test(
    'uploads PNG with randomized public file name and bounded response',
    () async {
      final pngBytes = _pngHeaderOnly(width: 1, height: 1);
      final streamedClient = MockClient.streaming((request, _) async {
        expect(request, isA<http.MultipartRequest>());
        final multipart = request as http.MultipartRequest;
        expect(multipart.followRedirects, isFalse);
        expect(multipart.maxRedirects, 0);
        expect(multipart.headers['User-Agent'], isNull);
        final uploadedFile = multipart.files.single;
        final filename = uploadedFile.filename!;
        expect(uploadedFile.field, 'files[]');
        expect(uploadedFile.contentType.mimeType, 'image/png');
        expect(filename, endsWith('.png'));
        expect(filename, isNot(contains('client_secret')));
        expect(filename, isNot(startsWith('cipher_vault_')));
        final body = jsonEncode(<String, Object?>{
          'success': true,
          'files': <Map<String, Object?>>[
            <String, Object?>{
              'hash': 'abc',
              'name': filename,
              'url': 'https://uguu.se/files/$filename',
              'size': '${pngBytes.length}',
            },
          ],
        });
        return http.StreamedResponse(
          Stream<List<int>>.value(utf8.encode(body)),
          200,
        );
      });
      addTearDown(streamedClient.close);

      final result = await ToolboxImageToWebService.uploadToUguu(
        imageBytes: pngBytes,
        fileName: 'client_secret_project.png',
        client: streamedClient,
      );

      expect(result.name, isNot(startsWith('cipher_vault_')));
      expect(result.url.host, 'uguu.se');
    },
  );
}

void _registerRejectsUnsafeUploadCandidatesAndOversizedUploadResponses() {
  test(
    'rejects unsafe upload candidates and oversized upload responses',
    () async {
      await expectLater(
        ToolboxImageToWebService.uploadToUguu(
          imageBytes: Uint8List.fromList(<int>[1, 2, 3]),
          fileName: 'not_png.jpg',
        ),
        throwsFormatException,
      );
      await expectLater(
        ToolboxImageToWebService.uploadToUguu(
          imageBytes: _pngHeaderOnly(
            width: ToolboxImageToWebService.maxUguuUploadPixels + 1,
            height: 1,
          ),
          fileName: 'too_large.png',
        ),
        throwsFormatException,
      );

      final tooLargeResponse =
          'x' * (ToolboxImageToWebService.maxUguuResponseBytes + 1);
      final client = MockClient.streaming((request, _) async {
        return http.StreamedResponse(
          Stream<List<int>>.value(utf8.encode(tooLargeResponse)),
          200,
        );
      });
      addTearDown(client.close);

      await expectLater(
        ToolboxImageToWebService.uploadToUguu(
          imageBytes: _pngHeaderOnly(width: 1, height: 1),
          fileName: 'source.png',
          client: client,
        ),
        throwsFormatException,
      );
    },
  );
}

void _registerCancelsAnUploadResponseThatExceedsTheTotalDeadline() {
  test('cancels an upload response that exceeds the total deadline', () async {
    final responseStream = StreamController<List<int>>();
    addTearDown(responseStream.close);
    final client = MockClient.streaming((request, _) async {
      return http.StreamedResponse(responseStream.stream, 200);
    });
    addTearDown(client.close);

    await expectLater(
      ToolboxImageToWebService.uploadToUguu(
        imageBytes: _pngHeaderOnly(width: 1, height: 1),
        fileName: 'source.png',
        client: client,
        responseTimeout: const Duration(milliseconds: 20),
      ),
      throwsA(isA<TimeoutException>()),
    );
  });
}

void _registerCancelledUploadCreatesNoHTTPRequest() {
  test('cancelled upload creates no HTTP request', () async {
    var requests = 0;
    final client = MockClient.streaming((request, _) async {
      requests += 1;
      throw StateError('cancelled upload must not send');
    });
    addTearDown(client.close);
    final cancellation = ToolboxImageToWebCancellationToken()..cancel();

    await expectLater(
      ToolboxImageToWebService.uploadToUguu(
        imageBytes: _pngHeaderOnly(width: 1, height: 1),
        fileName: 'source.png',
        client: client,
        cancellationToken: cancellation,
      ),
      throwsA(isA<ToolboxImageToWebCancelledException>()),
    );
    expect(requests, 0);
  });
}

void _registerRunningCancellationAbortsResponseConsumptionAndWipesChunks() {
  test(
    'running cancellation aborts response consumption and wipes chunks',
    () async {
      final responseStream = StreamController<List<int>>();
      addTearDown(responseStream.close);
      final requestStarted = Completer<void>();
      final client = MockClient.streaming((request, _) async {
        requestStarted.complete();
        return http.StreamedResponse(responseStream.stream, 200);
      });
      addTearDown(client.close);
      final cancellation = ToolboxImageToWebCancellationToken();
      final pending = ToolboxImageToWebService.uploadToUguu(
        imageBytes: _pngHeaderOnly(width: 1, height: 1),
        fileName: 'source.png',
        client: client,
        cancellationToken: cancellation,
      );
      await requestStarted.future;
      final chunk = Uint8List.fromList(utf8.encode('{"success":'));
      responseStream.add(chunk);
      await Future<void>.delayed(Duration.zero);
      cancellation.cancel();

      await expectLater(
        pending,
        throwsA(isA<ToolboxImageToWebCancelledException>()),
      );
      expect(chunk, everyElement(0));
    },
  );
}

void _registerBoundsHostileUploadResponseEventCounts() {
  test('bounds hostile upload response event counts', () async {
    final events = List<List<int>>.generate(
      ToolboxImageToWebService.maxUguuResponseEvents + 1,
      (_) => Uint8List.fromList(<int>[0x20]),
    );
    final client = MockClient.streaming((request, _) async {
      return http.StreamedResponse(Stream<List<int>>.fromIterable(events), 200);
    });
    addTearDown(client.close);

    await expectLater(
      ToolboxImageToWebService.uploadToUguu(
        imageBytes: _pngHeaderOnly(width: 1, height: 1),
        fileName: 'source.png',
        client: client,
      ),
      throwsFormatException,
    );
    for (final event in events) {
      expect(event, everyElement(0));
    }
  });
}

void _registerDetectsCommonImageMimeTypes() {
  test('detects common image mime types', () {
    expect(
      ToolboxImageToWebService.detectImageMimeType(
        'photo.jpg',
        Uint8List.fromList(<int>[0xFF, 0xD8, 0xFF, 0xE0]),
      ),
      'image/jpeg',
    );
    expect(
      ToolboxImageToWebService.detectImageMimeType(
        'still.webp',
        Uint8List.fromList(<int>[
          0x52,
          0x49,
          0x46,
          0x46,
          0,
          0,
          0,
          0,
          0x57,
          0x45,
          0x42,
          0x50,
        ]),
      ),
      'image/webp',
    );
    expect(
      () => ToolboxImageToWebService.detectImageMimeType(
        'active.svg',
        Uint8List.fromList(utf8.encode('<svg onload="alert(1)"></svg>')),
      ),
      throwsFormatException,
    );
  });
}

void _registerSanitizesImagePageAndUploadFileNames() {
  test('sanitizes image page and upload file names', () {
    expect(
      ToolboxImageToWebService.safeBaseName(r'..\cat <one>.png'),
      'cat_one.png',
    );
    expect(
      ToolboxImageToWebService.safeBaseName('..', fallback: 'fallback.png'),
      'fallback.png',
    );
    expect(
      ToolboxImageToWebService.suggestedHtmlFileName(r'..\cat?.png'),
      'cat_image_page.html',
    );
    final longName = '${List<String>.filled(200, 'a').join()}.png';
    expect(ToolboxImageToWebService.safeBaseName(longName).length, 160);
  });
}

Uint8List _pngHeaderOnly({required int width, required int height}) {
  final bytes = Uint8List(33);
  bytes.setRange(0, 8, const <int>[137, 80, 78, 71, 13, 10, 26, 10]);
  bytes[11] = 13;
  bytes.setRange(12, 16, ascii.encode('IHDR'));
  _writeUint32(bytes, 16, width);
  _writeUint32(bytes, 20, height);
  bytes[24] = 8;
  bytes[25] = 6;
  return bytes;
}

void _writeUint32(Uint8List bytes, int offset, int value) {
  bytes[offset] = (value >> 24) & 255;
  bytes[offset + 1] = (value >> 16) & 255;
  bytes[offset + 2] = (value >> 8) & 255;
  bytes[offset + 3] = value & 255;
}
