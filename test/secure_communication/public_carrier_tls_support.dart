import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;
import 'package:http/io_client.dart';
import 'package:path/path.dart' as path;
import 'package:cipher_vault_toolbox/src/features/public_space/public_space.dart';
import 'package:cipher_vault_toolbox/src/services/secure_communication_public_space.dart';

import 'loopback_tls.dart';

/// Local Filebin wire fixture. Real TLS and file I/O, with only the provider
/// origin mapped to loopback. No requests leave this test process.
final class PublicCarrierTlsFixture {
  PublicCarrierTlsFixture._(this.server, this.root, this.certificate);
  final HttpServer server;
  final Directory root;
  final Uint8List certificate;
  final objects = <String, Uint8List>{};
  final clients = <_LocalTlsClient>[];
  final uploadArrived = Completer<void>();
  final downloadArrived = Completer<void>();
  bool holdUpload = false;
  bool holdDownload = false;
  bool tamperDownload = false;
  bool retainTempFile = false;
  bool wrongDiskBytes = false;
  bool failBeforeReadback = false;
  int discards = 0;
  int requests = 0;

  static Future<PublicCarrierTlsFixture> start() async {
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
    final root = await Directory.systemTemp.createTemp('cvt-public-carrier-');
    final fixture = PublicCarrierTlsFixture._(server, root, certificate);
    server.listen((request) => unawaited(fixture._handle(request)));
    return fixture;
  }

  SecureCommunicationPublicSpace services() {
    final registry = ToolboxPublicShareService.registry;
    return SecureCommunicationPublicSpace.withServices(
      provider: ToolboxPublicShareProviderId.filebin,
      fileName: 'carrier.png',
      mediaType: 'image/png',
      uploads: ToolboxPublicSpaceUploadService(registry: registry),
      downloads: ToolboxPublicSpaceDownloadService(
        registry: registry,
        gateway: _LocalDownloadGateway(this),
      ),
      createClient: createClient,
    );
  }

  http.Client createClient() {
    final context = SecurityContext(withTrustedRoots: false)
      ..setTrustedCertificatesBytes(certificate);
    final native = HttpClient(context: context)..findProxy = (_) => 'DIRECT';
    final client = _LocalTlsClient(IOClient(native), server.port);
    clients.add(client);
    return client;
  }

  Future<void> _handle(HttpRequest request) async {
    requests++;
    final response = request.response;
    unawaited(response.done.then<void>((_) {}, onError: (Object _) {}));
    try {
      if (request.method == 'POST') {
        final bytes = BytesBuilder();
        await for (final chunk in request) {
          if (bytes.length + chunk.length > 32 * 1024 * 1024) {
            throw const HttpException('Oversized fixture');
          }
          bytes.add(chunk);
        }
        final body = bytes.takeBytes();
        objects[request.uri.path] = body;
        if (!uploadArrived.isCompleted) uploadArrived.complete();
        if (holdUpload) return;
        response.headers.contentType = ContentType.json;
        response.write(
          jsonEncode({
            'bin': {
              'id': request.uri.pathSegments.first,
              'expired_at': '2030-01-01T00:00:00Z',
            },
            'file': {
              'filename': request.uri.pathSegments.last,
              'bytes': body.length,
              'sha256': crypto.sha256.convert(body).toString(),
            },
          }),
        );
      } else if (request.method == 'GET') {
        if (!downloadArrived.isCompleted) downloadArrived.complete();
        if (holdDownload) return;
        final bytes = objects[request.uri.path];
        if (bytes == null) {
          response.statusCode = 404;
        } else {
          final output = Uint8List.fromList(bytes);
          if (tamperDownload) output[0] ^= 1;
          response.headers.contentType = ContentType.binary;
          response.add(output);
        }
      } else {
        response.statusCode = 405;
      }
      await response.close();
    } on IOException {
      // Cancellation cases intentionally close the peer socket.
    }
  }

  Future<void> close() async {
    for (final client in clients) {
      client.close();
    }
    await server.close(force: true);
    await root.delete(recursive: true);
  }
}

final class _LocalTlsClient extends http.BaseClient {
  _LocalTlsClient(this.inner, this.port);
  final http.Client inner;
  final int port;
  bool closed = false;

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) {
    if (request.url.host != 'filebin.net') {
      throw StateError('Unexpected fixture host.');
    }
    final forwarded = _ForwardedRequest(
      request,
      request.url.replace(host: 'localhost', port: port),
    );
    return inner.send(forwarded);
  }

  @override
  void close() {
    closed = true;
    inner.close();
  }
}

final class _ForwardedRequest extends http.BaseRequest with http.Abortable {
  _ForwardedRequest(this.original, Uri uri) : super(original.method, uri) {
    headers.addAll(original.headers);
    followRedirects = original.followRedirects;
    maxRedirects = original.maxRedirects;
    contentLength = original.contentLength;
  }
  final http.BaseRequest original;
  @override
  Future<void>? get abortTrigger => (original as http.Abortable).abortTrigger;
  @override
  http.ByteStream finalize() {
    super.finalize();
    return original.finalize();
  }
}

final class _LocalDownloadGateway implements ToolboxPublicSpaceDownloadGateway {
  _LocalDownloadGateway(this.fixture);
  final PublicCarrierTlsFixture fixture;
  @override
  bool get isSupported => true;
  @override
  bool get requiresExplicitSavePath => false;

  @override
  Future<ToolboxPublicSpaceDownloadResult> download({
    required ToolboxPublicSpaceResolvedDownload resolved,
    required String? expectedSha256,
    required ToolboxPublicShareCancellationToken cancellationToken,
    ToolboxPublicSpaceProgressCallback? onProgress,
  }) async {
    if (fixture.failBeforeReadback) {
      throw const ToolboxPublicSpaceCleanupException();
    }
    final client = fixture.createClient();
    final abort = Completer<void>();
    final unlisten = cancellationToken.listen(() {
      abort.complete();
      client.close();
    });
    try {
      final response = await client.send(
        http.AbortableRequest(
          'GET',
          resolved.target.uri,
          abortTrigger: abort.future,
        ),
      );
      final builder = BytesBuilder();
      await for (final chunk in response.stream) {
        if (builder.length + chunk.length > resolved.target.maxBytes) {
          throw StateError('Oversized download');
        }
        builder.add(chunk);
      }
      cancellationToken.throwIfCancelled();
      final bytes = builder.takeBytes();
      final digest = crypto.sha256.convert(bytes).toString();
      final file = File(
        path.join(fixture.root.path, 'readback-${fixture.requests}.blob'),
      );
      final diskBytes = Uint8List.fromList(bytes);
      if (fixture.wrongDiskBytes) diskBytes[0] ^= 1;
      await file.writeAsBytes(diskBytes, flush: true);
      return ToolboxPublicSpaceDownloadResult(
        connectorId: resolved.target.connectorId,
        fileName: 'carrier.png',
        path: file.path,
        sizeBytes: bytes.length,
        sha256: digest,
      );
    } finally {
      unlisten();
      client.close();
    }
  }

  @override
  Future<void> discard(ToolboxPublicSpaceDownloadResult download) async {
    fixture.discards++;
    if (!fixture.retainTempFile) await File(download.path).delete();
  }

  @override
  Future<ToolboxPublicSpaceExportResult> export({
    required ToolboxPublicSpaceDownloadResult download,
    required String? selectedPath,
    required ToolboxPublicShareCancellationToken cancellationToken,
  }) => throw UnimplementedError();
}
