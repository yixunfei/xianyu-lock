import 'dart:async';
import 'dart:convert';
import 'dart:io';

import '../../../core/security/sensitive_bytes.dart';
import '../../../services/toolbox_network_io.dart';
import '../../../services/toolbox_public_space_network_interstitial.dart';
import '../application/public_space_connector_registry.dart';
import '../application/public_space_download_ports.dart';
import '../domain/public_space_download_models.dart';
import '../domain/public_space_error_details.dart';
import '../domain/public_space_limits.dart';
import '../domain/public_space_models.dart';
import 'public_space_download_response_policy.dart';
import 'public_space_download_stream_io.dart';
import 'public_space_error_response_reader.dart';
import 'public_space_interstitial_tracker.dart';

final class ToolboxPublicSpaceHttpDownloader {
  ToolboxPublicSpaceHttpDownloader({
    required this.resolved,
    required this.expectedSha256,
    required this.cancellationToken,
    required this.onProgress,
  });

  final ToolboxPublicSpaceResolvedDownload resolved;
  final String? expectedSha256;
  final ToolboxPublicShareCancellationToken cancellationToken;
  final ToolboxPublicSpaceProgressCallback? onProgress;
  final Map<String, List<InternetAddress>> _addressesByOrigin =
      <String, List<InternetAddress>>{};
  final ToolboxPublicSpaceInterstitialTracker _interstitialTracker =
      ToolboxPublicSpaceInterstitialTracker();
  HttpClientRequest? _activeRequest;
  HttpClient? _client;

  Future<ToolboxPublicSpaceDownloadStreamOutcome> downloadTo(
    File output,
  ) async {
    final deadline = DateTime.now().add(
      ToolboxPublicShareLimits.downloadTimeoutForBytes(
        resolved.target.maxBytes,
      ),
    );
    final client = _createClient();
    _client = client;
    final detachCancellation = cancellationToken.listen(_abortActive);
    try {
      return await _downloadSteps(output, client, deadline);
    } finally {
      detachCancellation();
      _activeRequest = null;
      _client = null;
      client.close(force: true);
    }
  }

  Future<ToolboxPublicSpaceDownloadStreamOutcome> _downloadSteps(
    File output,
    HttpClient client,
    DateTime deadline,
  ) async {
    var current = resolved.target.uri;
    var cookies = const <Cookie>[];
    for (
      var step = 0;
      step <= ToolboxPublicShareLimits.maxDownloadRedirects + 2;
      step += 1
    ) {
      cancellationToken.throwIfCancelled();
      final response = await _fetch(
        client: client,
        uri: current,
        deadline: deadline,
        cookies: cookies,
      );
      if (response.isRedirect) {
        current = await _redirectTarget(response, current, step);
        cookies = const <Cookie>[];
        continue;
      }
      if (response.statusCode != HttpStatus.ok) {
        final bodyDetails = await readPublicSpaceErrorResponseDetails(
          response,
          cancellationToken: cancellationToken,
        );
        throw ToolboxPublicSpaceDownloadException(
          'The public-space host rejected the download.',
          kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
          statusCode: response.statusCode,
          technicalDetails: ToolboxPublicSpaceErrorDetails.sanitize(
            <String>[
              ?_httpReasonDetails(response.reasonPhrase),
              ?bodyDetails,
            ].join('\n'),
          ),
        );
      }
      final interstitial = await _resolveInterstitial(
        response: response,
        requestUri: current,
        deadline: deadline,
      );
      if (interstitial != null) {
        _interstitialTracker.record(interstitial.kind);
        current = _validatedInterstitialTarget(current, interstitial, step);
        cookies = interstitial.cookies;
        continue;
      }
      return _streamPayload(response, output, deadline);
    }
    throw _invalidRedirect('The public-space download redirected too often.');
  }

  HttpClient _createClient() {
    final client = HttpClient()
      ..autoUncompress = false
      ..connectionTimeout = ToolboxPublicShareLimits.downloadConnectionTimeout
      ..findProxy = (_) => 'DIRECT';
    client.connectionFactory = (uri, proxyHost, proxyPort) {
      if (proxyHost != null || proxyPort != null) {
        return Future<ConnectionTask<Socket>>.error(
          _transportFailure(
            'Proxy use is disabled for public-space downloads.',
          ),
        );
      }
      final addresses = _addressesByOrigin[_originKey(uri)];
      if (addresses == null || addresses.isEmpty) {
        return Future<ConnectionTask<Socket>>.error(
          _transportFailure('The download address was not resolved safely.'),
        );
      }
      return toolboxCreatePinnedConnection(
        uri,
        addresses,
        requirePublicAddress:
            resolved.target.networkScope ==
            ToolboxPublicSpaceNetworkScope.publicInternet,
      );
    };
    return client;
  }

  Future<HttpClientResponse> _fetch({
    required HttpClient client,
    required Uri uri,
    required DateTime deadline,
    required List<Cookie> cookies,
  }) async {
    await _resolveAddresses(uri, deadline);
    cancellationToken.throwIfCancelled();
    final request = await client.getUrl(uri).timeout(_remaining(deadline));
    _activeRequest = request;
    request
      ..followRedirects = false
      ..maxRedirects = 0
      ..persistentConnection = false;
    request.headers
      ..set(
        HttpHeaders.acceptHeader,
        'application/octet-stream,text/html;q=0.5,*/*;q=0.1',
      )
      ..set(HttpHeaders.acceptEncodingHeader, 'identity')
      ..set(HttpHeaders.userAgentHeader, 'CipherVaultToolbox/PublicSpace');
    if (_maySendCredentialHeaders(uri)) {
      resolved.target.credentialHeaders.forEach(request.headers.set);
    }
    request.cookies.addAll(cookies);
    try {
      cancellationToken.throwIfCancelled();
      return await request.close().timeout(_remaining(deadline));
    } finally {
      _activeRequest = null;
    }
  }

  Future<void> _resolveAddresses(Uri uri, DateTime deadline) async {
    final requirePublic =
        resolved.target.networkScope ==
        ToolboxPublicSpaceNetworkScope.publicInternet;
    if (requirePublic && toolboxNetworkHostIsLocalOrNumeric(uri.host)) {
      throw _privateAddressFailure();
    }
    final lookedUp = await InternetAddress.lookup(uri.host).timeout(
      _shorter(
        _remaining(deadline),
        ToolboxPublicShareLimits.downloadDnsTimeout,
      ),
    );
    final addresses = <InternetAddress>[];
    final seen = <String>{};
    for (final address in lookedUp) {
      if (seen.add('${address.type.name}:${address.address}')) {
        addresses.add(address);
      }
    }
    if (addresses.isEmpty ||
        addresses.length > toolboxNetworkMaxResolvedAddresses) {
      throw _transportFailure('The download host did not resolve safely.');
    }
    if (requirePublic &&
        addresses.any(
          (address) => !toolboxNetworkAddressIsGloballyRoutable(address),
        )) {
      throw _privateAddressFailure();
    }
    _addressesByOrigin[_originKey(uri)] = addresses;
  }

  Future<Uri> _redirectTarget(
    HttpClientResponse response,
    Uri source,
    int step,
  ) async {
    String? location;
    try {
      location = response.headers.value(HttpHeaders.locationHeader);
    } on Object {
      // Multiple or malformed Location values are rejected below.
    }
    await abortToolboxNetworkResponse(response);
    if (location == null || location.length > 4096) {
      throw _invalidRedirect('The public-space redirect is invalid.');
    }
    Uri? destination;
    try {
      destination = source.resolve(location);
    } on FormatException {
      // Rejected below as an invalid provider redirect.
    }
    if (destination == null ||
        !_isSafeTransferUri(destination) ||
        !resolved.connector.allowsRedirect(
          target: resolved.target,
          source: source,
          destination: destination,
          redirectCount: step + 1,
        )) {
      throw _invalidRedirect('The public-space redirect was not allowed.');
    }
    return destination;
  }

  Future<ToolboxPublicShareInterstitialResolution?> _resolveInterstitial({
    required HttpClientResponse response,
    required Uri requestUri,
    required DateTime deadline,
  }) async {
    if (!ToolboxPublicShareNetworkInterstitial.isCandidate(
      requestUri,
      response.headers.contentType?.mimeType,
    )) {
      return null;
    }
    final encoding = _contentEncoding(response);
    if (encoding != null && encoding != 'identity') {
      await abortToolboxNetworkResponse(response);
      throw _invalidResponse('The confirmation page was compressed.');
    }
    final abortHandle = ToolboxNetworkIoAbortHandle();
    final detachCancellation = cancellationToken.listen(abortHandle.cancel);
    try {
      final body = await readToolboxBoundedByteStream(
        response,
        maxBytes: ToolboxPublicShareNetworkInterstitial.maxBodyBytes,
        maximumAllowedBytes: ToolboxPublicShareNetworkInterstitial.maxBodyBytes,
        maximumEvents: ToolboxPublicShareLimits.maxResponseEvents,
        totalTimeout: _remaining(deadline),
        idleTimeout: ToolboxPublicShareLimits.downloadIdleTimeout,
        abortHandle: abortHandle,
        emptyMessage: 'The confirmation page was empty.',
        oversizedMessage: 'The confirmation page was too large.',
        timeoutMessage: 'The confirmation page timed out.',
      );
      try {
        final resolution = ToolboxPublicShareNetworkInterstitial.resolve(
          requestUri: requestUri,
          html: utf8.decode(body),
          responseCookies: response.cookies,
        );
        if (resolution == null) {
          throw _invalidResponse('The public-space confirmation was invalid.');
        }
        return resolution;
      } on FormatException {
        throw _invalidResponse('The confirmation page was invalid.');
      } finally {
        wipeSensitiveBytes(body);
      }
    } finally {
      detachCancellation();
    }
  }

  Uri _validatedInterstitialTarget(
    Uri source,
    ToolboxPublicShareInterstitialResolution resolution,
    int step,
  ) {
    if (!_isSafeTransferUri(resolution.uri) ||
        !resolved.connector.allowsRedirect(
          target: resolved.target,
          source: source,
          destination: resolution.uri,
          redirectCount: step + 1,
        )) {
      throw _invalidRedirect('The confirmation target was not allowed.');
    }
    return resolution.uri;
  }

  Future<ToolboxPublicSpaceDownloadStreamOutcome> _streamPayload(
    HttpClientResponse response,
    File output,
    DateTime deadline,
  ) async {
    _validatePayloadHeaders(response);
    final expectedLength = response.contentLength >= 0
        ? response.contentLength
        : null;
    _emitProgress(0, expectedLength);
    final payloadDeadline = expectedLength == null
        ? deadline
        : _earlierDeadline(
            deadline,
            DateTime.now().add(
              ToolboxPublicShareLimits.downloadTimeoutForBytes(
                expectedLength > 0 ? expectedLength : 1,
              ),
            ),
          );
    return ToolboxPublicSpaceDownloadStreamWriter(
      stream: response,
      output: output,
      maximumBytes: resolved.target.maxBytes,
      expectedLength: expectedLength,
      expectedSha256: expectedSha256,
      deadline: payloadDeadline,
      cancellationToken: cancellationToken,
      onProgress: onProgress,
    ).write();
  }

  void _validatePayloadHeaders(HttpClientResponse response) {
    String? contentRange;
    try {
      contentRange = response.headers.value(HttpHeaders.contentRangeHeader);
    } on Object {
      throw _invalidResponse('The Content-Range header was malformed.');
    }
    validatePublicSpaceDownloadPayloadMetadata(
      contentEncoding: _contentEncoding(response),
      contentRange: contentRange,
      contentLength: response.contentLength,
      maximumBytes: resolved.target.maxBytes,
    );
  }

  bool _maySendCredentialHeaders(Uri current) {
    final initial = resolved.target.uri;
    return _sameOrigin(initial, current) &&
        (current == initial ||
            resolved.target.retainCredentialHeadersOnSameOriginRedirect);
  }

  void _emitProgress(int received, int? total) {
    onProgress?.call(
      ToolboxPublicSpaceDownloadProgress(
        receivedBytes: received,
        totalBytes: total,
      ),
    );
  }

  void _abortActive() {
    _activeRequest?.abort(const ToolboxPublicShareCancelledException());
    _client?.close(force: true);
  }

  Duration _remaining(DateTime deadline) {
    cancellationToken.throwIfCancelled();
    final remaining = deadline.difference(DateTime.now());
    if (remaining <= Duration.zero) {
      throw _transportFailure('The public-space download timed out.');
    }
    return remaining;
  }

  static String? _contentEncoding(HttpClientResponse response) {
    final value = response.headers
        .value(HttpHeaders.contentEncodingHeader)
        ?.trim()
        .toLowerCase();
    return value == null || value.isEmpty ? null : value;
  }
}

String _originKey(Uri uri) =>
    '${uri.scheme.toLowerCase()}|${uri.host.toLowerCase()}|${uri.port}';

bool _sameOrigin(Uri first, Uri second) =>
    first.scheme.toLowerCase() == second.scheme.toLowerCase() &&
    first.host.toLowerCase() == second.host.toLowerCase() &&
    first.port == second.port;

bool _isSafeTransferUri(Uri uri) {
  try {
    final encoded = uri.toString();
    if (encoded.isEmpty || encoded.length > 4096) {
      return false;
    }
    for (var index = 0; index < encoded.length; index += 1) {
      final unit = encoded.codeUnitAt(index);
      if (unit < 0x21 || unit > 0x7e) {
        return false;
      }
    }
    return uri.scheme == 'https' &&
        uri.host.isNotEmpty &&
        uri.userInfo.isEmpty &&
        uri.fragment.isEmpty &&
        uri.port > 0 &&
        uri.port <= 65535;
  } on Object {
    return false;
  }
}

Duration _shorter(Duration first, Duration second) =>
    first <= second ? first : second;

DateTime _earlierDeadline(DateTime first, DateTime second) =>
    first.isBefore(second) ? first : second;

String? _httpReasonDetails(String? reason) {
  final normalized = reason?.trim();
  return normalized == null || normalized.isEmpty
      ? null
      : 'httpReason=$normalized';
}

ToolboxPublicSpaceDownloadException _privateAddressFailure() =>
    const ToolboxPublicSpaceDownloadException(
      'Public-space downloads cannot connect to a private network address.',
      kind: ToolboxPublicSpaceDownloadFailureKind.privateAddress,
    );

ToolboxPublicSpaceDownloadException _transportFailure(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.transport,
    );

ToolboxPublicSpaceDownloadException _invalidRedirect(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.invalidRedirect,
    );

ToolboxPublicSpaceDownloadException _invalidResponse(String message) =>
    ToolboxPublicSpaceDownloadException(
      message,
      kind: ToolboxPublicSpaceDownloadFailureKind.invalidResponse,
    );
