import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_security_work_admission_controller.dart';
import '../../../services/toolbox_content_media_codec_service.dart';
import '../../../services/toolbox_network_io.dart';
import '../../../services/toolbox_public_space_network_interstitial.dart';
import '../../../services/toolbox_steganography_service.dart';

const int steganographyNetworkImageMaxBytes =
    SteganographyLimits.maxImageCarrierBytes;
const Duration steganographyNetworkImageTotalTimeout = Duration(seconds: 45);

Future<Uint8List> downloadSteganographyNetworkImage(
  Uri initialUri,
  ToolboxNetworkIoAbortHandle abortHandle,
) {
  return SteganographyNetworkImageClient().download(initialUri, abortHandle);
}

final class SteganographyNetworkImageClient {
  Future<Uint8List> download(
    Uri initialUri,
    ToolboxNetworkIoAbortHandle abortHandle,
  ) async {
    final boundedInitialUri = validateToolboxNetworkUrlResource(
      initialUri.toString(),
      invalidMessage: 'Network image URL is invalid.',
      emptyMessage: 'Network image URL is invalid.',
    );
    var uri = ToolboxContentMediaCodecService.normalizeNetworkImageUri(
      boundedInitialUri,
    );
    var requestCookies = const <Cookie>[];
    final deadline = DateTime.now().add(steganographyNetworkImageTotalTimeout);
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
    required ToolboxNetworkIoAbortHandle abortHandle,
    required List<Cookie> requestCookies,
  }) async {
    final normalizedUri =
        ToolboxContentMediaCodecService.normalizeNetworkImageUri(
          uri.toString(),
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
      'image/png,image/jpeg,image/gif,image/webp,application/octet-stream;q=0.8',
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
    final bytes = await readToolboxBoundedByteStream(
      response,
      maxBytes: steganographyNetworkImageMaxBytes,
      maximumAllowedBytes: steganographyNetworkImageMaxBytes,
      maximumEvents: 65536,
      totalTimeout: _remaining(deadline),
      idleTimeout: const Duration(seconds: 6),
      abortHandle: abortHandle,
      emptyMessage: 'Network image response is empty.',
      oversizedMessage: 'Network image is too large.',
      timeoutMessage: 'Network image response timed out.',
    );
    return _NetworkImagePayload(_validatePayload(bytes, abortHandle));
  }

  Future<_NetworkImageRedirect> _resolvePublicShareInterstitial({
    required HttpClientResponse response,
    required Uri sourceUri,
    required DateTime deadline,
    required ToolboxNetworkIoAbortHandle abortHandle,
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
      body = await readToolboxBoundedByteStream(
        response,
        maxBytes: ToolboxPublicShareNetworkInterstitial.maxBodyBytes,
        maximumAllowedBytes: ToolboxPublicShareNetworkInterstitial.maxBodyBytes,
        maximumEvents: 4096,
        totalTimeout: _remaining(deadline),
        idleTimeout: const Duration(seconds: 6),
        abortHandle: abortHandle,
        emptyMessage: 'Network image response is empty.',
        oversizedMessage: 'Network image is too large.',
        timeoutMessage: 'Network image response timed out.',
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
    await abortToolboxNetworkResponse(response);
    if (location == null) {
      throw const ToolboxContentMediaException(
        'Network image redirect is invalid.',
      );
    }
    final boundedLocation = validateToolboxNetworkUrlResource(
      location,
      invalidMessage: 'Network image redirect is invalid.',
      emptyMessage: 'Network image redirect is invalid.',
    );
    final boundedResolved = validateToolboxNetworkUrlResource(
      sourceUri.resolve(boundedLocation).toString(),
      invalidMessage: 'Network image redirect is invalid.',
      emptyMessage: 'Network image redirect is invalid.',
    );
    return _NetworkImageRedirect(
      ToolboxContentMediaCodecService.normalizeNetworkImageUri(boundedResolved),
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
    if (!_allowsImageContentType(response.headers.contentType?.mimeType)) {
      await _rejectResponse(
        response,
        'Network image response is not a supported image.',
      );
    }
    if (response.contentLength > steganographyNetworkImageMaxBytes) {
      await _rejectResponse(response, 'Network image is too large.');
    }
  }

  Uint8List _validatePayload(
    Uint8List bytes,
    ToolboxNetworkIoAbortHandle abortHandle,
  ) {
    try {
      abortHandle.ensureActive();
      ToolboxSteganographyService().estimateImageDecodedPixelBytes(bytes);
      return bytes;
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
  await abortToolboxNetworkResponse(response);
  throw ToolboxContentMediaException(message);
}

bool _allowsImageContentType(String? value) {
  final mime = value?.trim().toLowerCase() ?? '';
  if (mime.isEmpty ||
      mime == 'application/octet-stream' ||
      mime == 'binary/octet-stream') {
    return true;
  }
  return mime == 'image/png' ||
      mime == 'image/jpeg' ||
      mime == 'image/gif' ||
      mime == 'image/webp' ||
      mime == 'image/x-png';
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
