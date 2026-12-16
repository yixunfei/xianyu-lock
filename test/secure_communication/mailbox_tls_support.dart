import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_mailbox_pinned_client.dart';
import 'package:cipher_vault_toolbox/src/features/secure_communication/infrastructure/transport/secure_transport_mailbox.dart';

import 'loopback_tls.dart';

enum LocalMailboxMode { normal, holdHeaders, holdBody, redirect }

final class LocalTlsMailbox {
  LocalTlsMailbox._(this.server, this.certificate, this.objectBytes);
  final HttpServer server;
  final Uint8List certificate;
  final int objectBytes;
  final paths = <String>[];
  Uint8List? stored;
  LocalMailboxMode mode = LocalMailboxMode.normal;
  final waiting = Completer<void>();

  static Future<LocalTlsMailbox> start({int objectBytes = 4}) async {
    final fixtures = loopbackTlsRoot;
    final certificate = await File('$fixtures/localhost_certificate.pem')
        .readAsBytes();
    final context = SecurityContext()
      ..useCertificateChainBytes(certificate)
      ..usePrivateKey('$fixtures/localhost_test_key.pem');
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      context,
    );
    final fixture = LocalTlsMailbox._(server, certificate, objectBytes);
    server.listen((request) => unawaited(fixture._handle(request)));
    return fixture;
  }

  BlindMailboxCapability get capability => BlindMailboxCapability(
    endpoint: Uri.parse('https://localhost/v1/objects'),
    routeTag: Uint8List.fromList(List.filled(16, 23)),
    bucketBytes: objectBytes,
  );

  http.Client client({bool trustServer = true}) => LocalTlsPortClient(
    createSecureMailboxPinnedClient(
      trustAnchorsPem: trustServer ? [certificate] : [],
      connectionTimeout: const Duration(seconds: 2),
    ),
    server.port,
  );

  Future<void> _handle(HttpRequest request) async {
    final response = request.response;
    // Aborted sockets are expected for the cancellation fixtures.
    unawaited(response.done.then<void>((_) {}, onError: (Object _) {}));
    try {
      paths.add(request.uri.path);
      response.headers.set('cache-control', 'no-store');
      if (request.uri.path == '/v1/status') {
        response.statusCode = 204;
        response.headers.set('x-cvt-mailbox-protocol', '1');
        response.headers.set('x-cvt-mailbox-max-object-bytes', '$objectBytes');
      } else if (mode == LocalMailboxMode.redirect) {
        response.statusCode = 307;
        response.headers.set('location', '/redirect-target');
      } else {
        await _objectRequest(request);
        if (mode == LocalMailboxMode.holdHeaders ||
            mode == LocalMailboxMode.holdBody) {
          return;
        }
      }
      await response.close();
    } on IOException {
      // The client owns cancellation of these local test connections.
    }
  }

  Future<void> _objectRequest(HttpRequest request) async {
    final response = request.response;
    final body = BytesBuilder();
    await for (final chunk in request) {
      if (body.length + chunk.length > objectBytes) {
        throw const HttpException('Oversized fixture input');
      }
      body.add(chunk);
    }
    if (mode == LocalMailboxMode.holdHeaders) {
      waiting.complete();
      return;
    }
    if (mode == LocalMailboxMode.holdBody) {
      response.statusCode = 201;
      response.contentLength = 4;
      response.add([0]);
      await response.flush();
      waiting.complete();
      return;
    }
    switch (request.method) {
      case 'PUT':
        if (stored != null || request.headers.value('if-none-match') != '*') {
          response.statusCode = 412;
        } else {
          stored = body.takeBytes();
          response.statusCode = 201;
        }
      case 'GET':
        response.statusCode = stored == null ? 404 : 200;
        response.headers.contentType = ContentType.binary;
        if (stored != null) response.add(stored!);
      case 'DELETE':
        stored = null;
        response.statusCode = 204;
      default:
        response.statusCode = 405;
    }
  }

  Future<void> close() async => server.close(force: true);
}

final class LocalTlsPortClient extends http.BaseClient {
  LocalTlsPortClient(this.inner, this.port);
  final http.Client inner;
  final int port;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    final forwarded =
        http.AbortableRequest(
            request.method,
            request.url.replace(port: port),
            abortTrigger: (request as http.Abortable).abortTrigger,
          )
          ..headers.addAll(request.headers)
          ..followRedirects = request.followRedirects
          ..maxRedirects = request.maxRedirects
          ..persistentConnection = request.persistentConnection
          ..bodyBytes = await request.finalize().toBytes();
    return inner.send(forwarded);
  }

  @override
  void close() => inner.close();
}
