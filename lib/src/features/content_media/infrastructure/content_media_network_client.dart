import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_public_space_network_interstitial.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../domain/content_media_limits.dart';
import 'content_media_ingress.dart';
import 'content_media_resource_policy.dart';

Future<Uint8List> downloadContentMediaPng(
  Uri initialUri,
  ContentMediaIoAbortHandle abortHandle,
) {
  return ContentMediaNetworkImageClient().downloadPng(initialUri, abortHandle);
}

final class ContentMediaNetworkImageClient {
  Future<Uint8List> downloadPng(
    Uri initialUri,
    ContentMediaIoAbortHandle abortHandle,
  ) async {
    var uri = initialUri;
    var requestCookies = const <Cookie>[];
    final deadline = DateTime.now().add(contentMediaNetworkImageTotalTimeout);
    final resolvedInterstitials = <ToolboxPublicShareInterstitialKind>{};
    final resolvedAddressesByUri = <String, List<InternetAddress>>{};
    final client = _createClient(resolvedAddressesByUri);
    final detachClientAbort = abortHandle.add(() => client.close(force: true));
    try {
      abortHandle.ensureActive();
      for (
        var redirect = 0;
        redirect <= ToolboxContentMediaCodecService.networkImageMaxRedirects;
        redirect += 1
      ) {
        final step = await _fetch(
          client: client,
          uri: uri,
          redirect: redirect,
          deadline: deadline,
          resolvedAddressesByUri: resolvedAddressesByUri,
          abortHandle: abortHandle,
          requestCookies: requestCookies,
        );
        if (step case _NetworkImagePayload(:final bytes)) {
          return bytes;
        }
        final next = step as _NetworkImageRedirect;
        final interstitialKind = next.interstitialKind;
        if (interstitialKind != null &&
            !resolvedInterstitials.add(interstitialKind)) {
          throw const ToolboxContentMediaException(
            'Network image download failed.',
          );
        }
        uri = next.uri;
        requestCookies = next.cookies;
      }
      throw const ToolboxContentMediaException(
        'Network image has too many redirects.',
      );
    } finally {
      detachClientAbort();
      client.close(force: true);
    }
  }

  HttpClient _createClient(
    Map<String, List<InternetAddress>> resolvedAddressesByUri,
  ) {
    final client = HttpClient()
      ..autoUncompress = false
      ..connectionTimeout = const Duration(seconds: 10)
      ..findProxy = (_) => 'DIRECT';
    client.connectionFactory = (uri, proxyHost, proxyPort) {
      if (proxyHost != null || proxyPort != null) {
        return Future<ConnectionTask<Socket>>.error(
          const ToolboxContentMediaException('Network image download failed.'),
        );
      }
      final addresses = resolvedAddressesByUri[_addressKey(uri)];
      if (addresses == null || addresses.isEmpty) {
        return Future<ConnectionTask<Socket>>.error(
          const ToolboxContentMediaException('Network image download failed.'),
        );
      }
      return _createPinnedConnection(uri, addresses);
    };
    return client;
  }

  Future<_NetworkImageStep> _fetch({
    required HttpClient client,
    required Uri uri,
    required int redirect,
    required DateTime deadline,
    required Map<String, List<InternetAddress>> resolvedAddressesByUri,
    required ContentMediaIoAbortHandle abortHandle,
    required List<Cookie> requestCookies,
  }) async {
    final normalizedUri =
        ToolboxContentMediaCodecService.normalizeNetworkImageUri(
          validateContentMediaNetworkUrlResource(uri.toString()),
        );
    abortHandle.ensureActive();
    resolvedAddressesByUri[_addressKey(
      normalizedUri,
    )] = await ToolboxContentMediaCodecService.resolveNetworkImageAddresses(
      normalizedUri.host,
    ).timeout(_remaining(deadline));
    abortHandle.ensureActive();
    final request = await client
        .getUrl(normalizedUri)
        .timeout(_remaining(deadline));
    final detachRequestAbort = abortHandle.add(
      () => request.abort(const ToolboxSecurityWorkCancelledException()),
    );
    request.followRedirects = false;
    request.headers.set(
      HttpHeaders.acceptHeader,
      'image/png,application/octet-stream;q=0.8,*/*;q=0.1',
    );
    request.headers.set(HttpHeaders.acceptEncodingHeader, 'identity');
    request.cookies.addAll(requestCookies);
    final HttpClientResponse response;
    try {
      abortHandle.ensureActive();
      response = await request.close().timeout(_remaining(deadline));
    } finally {
      detachRequestAbort();
    }
    abortHandle.ensureActive();
    if (response.isRedirect) {
      return _followRedirect(
        response: response,
        sourceUri: normalizedUri,
        redirect: redirect,
      );
    }
    if (response.statusCode == HttpStatus.ok &&
        ToolboxPublicShareNetworkInterstitial.isCandidate(
          normalizedUri,
          response.headers.contentType?.mimeType,
        )) {
      return _resolvePublicShareInterstitial(
        response: response,
        sourceUri: normalizedUri,
        deadline: deadline,
        abortHandle: abortHandle,
      );
    }
    await _validateResponse(response);
    final bytes = await readContentMediaNetworkResponseBounded(
      response,
      maxBytes: ToolboxContentMediaCodecService.maxNetworkImageBytes,
      totalTimeout: _remaining(deadline),
      abortHandle: abortHandle,
    );
    return _validatePayload(bytes, abortHandle);
  }

  Future<_NetworkImageRedirect> _resolvePublicShareInterstitial({
    required HttpClientResponse response,
    required Uri sourceUri,
    required DateTime deadline,
    required ContentMediaIoAbortHandle abortHandle,
  }) async {
    final encoding = response.headers
        .value(HttpHeaders.contentEncodingHeader)
        ?.trim()
        .toLowerCase();
    if (encoding != null && encoding.isNotEmpty && encoding != 'identity') {
      await _rejectResponse(response, 'Network image download failed.');
    }
    Uint8List? body;
    try {
      body = await readContentMediaNetworkResponseBounded(
        response,
        maxBytes: ToolboxPublicShareNetworkInterstitial.maxBodyBytes,
        totalTimeout: _remaining(deadline),
        abortHandle: abortHandle,
      );
      final resolution = ToolboxPublicShareNetworkInterstitial.resolve(
        requestUri: sourceUri,
        html: utf8.decode(body),
        responseCookies: response.cookies,
      );
      if (resolution == null) {
        throw const ToolboxContentMediaException(
          'Network image download failed.',
        );
      }
      return _NetworkImageRedirect(
        resolution.uri,
        cookies: resolution.cookies,
        interstitialKind: resolution.kind,
      );
    } on FormatException {
      throw const ToolboxContentMediaException(
        'Network image download failed.',
      );
    } finally {
      wipeSensitiveBytes(body);
    }
  }

  Future<_NetworkImageRedirect> _followRedirect({
    required HttpClientResponse response,
    required Uri sourceUri,
    required int redirect,
  }) async {
    if (redirect >= ToolboxContentMediaCodecService.networkImageMaxRedirects) {
      await _rejectResponse(response, 'Network image has too many redirects.');
    }
    final location = response.headers.value(HttpHeaders.locationHeader);
    await abortContentMediaNetworkResponse(response);
    if (location == null) {
      throw const ToolboxContentMediaException(
        'Network image redirect is invalid.',
      );
    }
    final boundedLocation = validateContentMediaNetworkUrlResource(
      location,
      invalidMessage: 'Network image redirect is invalid.',
      emptyMessage: 'Network image redirect is invalid.',
    );
    final resolvedUrl = validateContentMediaNetworkUrlResource(
      sourceUri.resolve(boundedLocation).toString(),
      invalidMessage: 'Network image redirect is invalid.',
      emptyMessage: 'Network image redirect is invalid.',
    );
    return _NetworkImageRedirect(
      ToolboxContentMediaCodecService.normalizeNetworkImageUri(resolvedUrl),
    );
  }

  Future<void> _validateResponse(HttpClientResponse response) async {
    if (response.statusCode != HttpStatus.ok) {
      await _rejectResponse(response, 'Network image download failed.');
    }
    final contentEncoding = response.headers
        .value(HttpHeaders.contentEncodingHeader)
        ?.trim()
        .toLowerCase();
    if (contentEncoding != null &&
        contentEncoding.isNotEmpty &&
        contentEncoding != 'identity') {
      await _rejectResponse(response, 'Network image response is compressed.');
    }
    if (!ToolboxContentMediaCodecService.allowsNetworkImageContentType(
      response.headers.contentType?.mimeType,
    )) {
      await _rejectResponse(
        response,
        'Network image response is not a PNG image.',
      );
    }
    if (response.contentLength >
        ToolboxContentMediaCodecService.maxNetworkImageBytes) {
      await _rejectResponse(response, 'Network image is too large.');
    }
  }

  _NetworkImagePayload _validatePayload(
    Uint8List bytes,
    ContentMediaIoAbortHandle abortHandle,
  ) {
    try {
      abortHandle.ensureActive();
      if (!ToolboxContentMediaCodecService.hasPngSignature(bytes)) {
        throw const ToolboxContentMediaException(
          'Network image response is not a PNG image.',
        );
      }
      ToolboxContentMediaCodecService.estimateDecodeExtraction(
        mediaBytes: bytes,
        extension: 'png',
      );
      return _NetworkImagePayload(bytes);
    } catch (_) {
      wipeSensitiveBytes(bytes);
      rethrow;
    }
  }

  Duration _remaining(DateTime deadline) {
    final remaining = deadline.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      throw const ToolboxContentMediaException(
        'Network image response timed out.',
      );
    }
    return remaining;
  }
}

Future<Never> _rejectResponse(
  HttpClientResponse response,
  String message,
) async {
  await abortContentMediaNetworkResponse(response);
  throw ToolboxContentMediaException(message);
}

String _addressKey(Uri uri) =>
    '${uri.scheme.toLowerCase()}|${uri.host.toLowerCase()}|${uri.port}';

Future<ConnectionTask<Socket>> _createPinnedConnection(
  Uri uri,
  List<InternetAddress> addresses,
) async {
  ConnectionTask<Socket>? activeTask;
  Socket? activeSocket;
  var cancelled = false;

  Future<Socket> connect() async {
    Object? lastError;
    StackTrace? lastStackTrace;
    for (final address in addresses) {
      if (cancelled) {
        throw const ToolboxContentMediaException(
          'Network image download failed.',
        );
      }
      try {
        final rawTask = await Socket.startConnect(address, uri.port);
        activeTask = rawTask;
        final rawSocket = await rawTask.socket;
        activeTask = null;
        activeSocket = rawSocket;
        _validateRemoteAddress(rawSocket, addresses);
        if (uri.isScheme('https')) {
          final secureSocket = await SecureSocket.secure(
            rawSocket,
            host: uri.host,
          );
          _validateRemoteAddress(secureSocket, addresses);
          activeSocket = null;
          return secureSocket;
        }
        activeSocket = null;
        return rawSocket;
      } on Object catch (error, stackTrace) {
        activeTask = null;
        activeSocket?.destroy();
        activeSocket = null;
        lastError = error;
        lastStackTrace = stackTrace;
      }
    }
    Error.throwWithStackTrace(
      lastError ??
          const ToolboxContentMediaException('Network image download failed.'),
      lastStackTrace ?? StackTrace.current,
    );
  }

  return ConnectionTask.fromSocket<Socket>(connect(), () {
    cancelled = true;
    activeTask?.cancel();
    activeSocket?.destroy();
  });
}

void _validateRemoteAddress(Socket socket, List<InternetAddress> addresses) {
  if (!ToolboxContentMediaCodecService.networkImageAddressMatches(
    socket.remoteAddress,
    addresses,
  )) {
    socket.destroy();
    throw const ToolboxContentMediaException('Network image download failed.');
  }
}

sealed class _NetworkImageStep {
  const _NetworkImageStep();
}

final class _NetworkImageRedirect extends _NetworkImageStep {
  const _NetworkImageRedirect(
    this.uri, {
    this.cookies = const <Cookie>[],
    this.interstitialKind,
  });

  final Uri uri;
  final List<Cookie> cookies;
  final ToolboxPublicShareInterstitialKind? interstitialKind;
}

final class _NetworkImagePayload extends _NetworkImageStep {
  const _NetworkImagePayload(this.bytes);
  final Uint8List bytes;
}
