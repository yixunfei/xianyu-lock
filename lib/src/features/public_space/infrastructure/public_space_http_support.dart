import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:http_parser/http_parser.dart';

import '../../../core/security/sensitive_bytes.dart';
import '../domain/public_space_error_details.dart';
import '../domain/public_space_limits.dart';
import '../domain/public_space_models.dart';
import 'public_space_error_response_reader.dart';

final class ToolboxPublicShareMultipartRequest {
  ToolboxPublicShareMultipartRequest._({
    required this.request,
    required this._abortSignal,
    required this._payloadTracker,
  });

  final http.AbortableMultipartRequest request;
  final _PublicShareAbortSignal _abortSignal;
  final _PublicSharePayloadReadTracker _payloadTracker;

  void abort() => _abortSignal.abort();
  void dispose() => _abortSignal.dispose();
}

final class ToolboxPublicShareHttpSupport {
  const ToolboxPublicShareHttpSupport._();

  static const String userAgent = 'CipherVaultToolbox/PublicShare';

  static ToolboxPublicShareMultipartRequest multipartRequest({
    required Uri endpoint,
    required ToolboxPublicSharePayload payload,
    required String fileField,
    required ToolboxPublicShareCancellationToken? cancellationToken,
    Map<String, String> fields = const <String, String>{},
    Map<String, String> headers = const <String, String>{},
  }) {
    final abortSignal = _PublicShareAbortSignal(cancellationToken);
    final payloadTracker = _PublicSharePayloadReadTracker(
      payload: payload,
      cancellationToken: cancellationToken,
    );
    final request =
        http.AbortableMultipartRequest(
            'POST',
            endpoint,
            abortTrigger: abortSignal.whenAborted,
          )
          ..followRedirects = false
          ..maxRedirects = 0
          ..headers.addAll(<String, String>{
            'Accept': 'application/json,text/plain,*/*',
            'User-Agent': userAgent,
            ...headers,
          })
          ..fields.addAll(fields);
    final mediaType = _mediaType(payload.mediaType);
    request.files.add(
      http.MultipartFile(
        fileField,
        payloadTracker.stream,
        payload.sizeBytes,
        filename: payload.fileName,
        contentType: mediaType,
      ),
    );
    return ToolboxPublicShareMultipartRequest._(
      request: request,
      abortSignal: abortSignal,
      payloadTracker: payloadTracker,
    );
  }

  static Future<String> sendMultipart({
    required ToolboxPublicShareMultipartRequest request,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    return _sendMultipartAndRead(
      request,
      client: client,
      cancellationToken: cancellationToken,
    );
  }

  static Future<http.StreamedResponse> sendMultipartResponse({
    required ToolboxPublicShareMultipartRequest request,
    required http.Client client,
    required ToolboxPublicShareCancellationToken? cancellationToken,
    String diagnosticStage = 'upload_transport',
    bool requirePayloadForRedirects = false,
  }) async {
    try {
      cancellationToken?.throwIfCancelled();
      final response = await client
          .send(request.request)
          .timeout(
            ToolboxPublicShareLimits.sendTimeoutForBytes(
              request._payloadTracker.payload.sizeBytes,
            ),
          );
      cancellationToken?.throwIfCancelled();
      await _ensureAcceptedPayloadWasSent(
        response,
        request._payloadTracker,
        includeRedirects: requirePayloadForRedirects,
      );
      return response;
    } on Object catch (error, stackTrace) {
      request.abort();
      _throwPublicShareUploadFailure(
        error,
        stackTrace,
        cancellationToken,
        stage: diagnosticStage,
      );
    } finally {
      request.dispose();
    }
  }

  static Future<String> sendRaw({
    required Uri endpoint,
    required ToolboxPublicSharePayload payload,
    http.Client? client,
    ToolboxPublicShareCancellationToken? cancellationToken,
    Map<String, String> headers = const <String, String>{},
  }) async {
    final abortSignal = _PublicShareAbortSignal(cancellationToken);
    final payloadTracker = _PublicSharePayloadReadTracker(
      payload: payload,
      cancellationToken: cancellationToken,
    );
    final request =
        _PublicShareRawRequest(
            'POST',
            endpoint,
            payloadTracker.stream,
            abortTrigger: abortSignal.whenAborted,
          )
          ..contentLength = payload.sizeBytes
          ..headers.addAll(<String, String>{
            'Accept': 'application/json,text/plain,*/*',
            'Content-Type': payload.mediaType ?? 'application/octet-stream',
            'User-Agent': userAgent,
            ...headers,
          });
    final activeClient = client ?? http.Client();
    try {
      cancellationToken?.throwIfCancelled();
      final response = await activeClient
          .send(request)
          .timeout(
            ToolboxPublicShareLimits.sendTimeoutForBytes(payload.sizeBytes),
          );
      cancellationToken?.throwIfCancelled();
      await _ensureAcceptedPayloadWasSent(response, payloadTracker);
      return await _readResponseBody(response, cancellationToken);
    } on Object catch (error, stackTrace) {
      abortSignal.abort();
      _throwPublicShareUploadFailure(error, stackTrace, cancellationToken);
    } finally {
      abortSignal.dispose();
      if (client == null) {
        activeClient.close();
      }
    }
  }

  static Future<String> _sendMultipartAndRead(
    ToolboxPublicShareMultipartRequest upload, {
    required http.Client? client,
    required ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    final activeClient = client ?? http.Client();
    try {
      final response = await sendMultipartResponse(
        request: upload,
        client: activeClient,
        cancellationToken: cancellationToken,
      );
      return await _readResponseBody(response, cancellationToken);
    } on Object catch (error, stackTrace) {
      _throwPublicShareUploadFailure(error, stackTrace, cancellationToken);
    } finally {
      if (client == null) {
        activeClient.close();
      }
    }
  }

  static Future<String> _readResponseBody(
    http.StreamedResponse response,
    ToolboxPublicShareCancellationToken? cancellationToken,
  ) async {
    if (response.statusCode < 200 || response.statusCode >= 300) {
      final bodyDetails = await readPublicSpaceErrorResponseDetails(
        response.stream,
        cancellationToken: cancellationToken,
      );
      final redirectHint =
          response.statusCode >= 300 && response.statusCode < 400
          ? ' Redirects are rejected for public-share uploads.'
          : '';
      throw ToolboxPublicShareException(
        'Public share upload failed: HTTP ${response.statusCode}.'
        '$redirectHint',
        kind: ToolboxPublicShareFailureKind.rejected,
        statusCode: response.statusCode,
        technicalDetails: ToolboxPublicSpaceErrorDetails.sanitize(
          <String>[
            ?_httpReasonDetails(response.reasonPhrase),
            ?bodyDetails,
          ].join('\n'),
        ),
      );
    }
    final contentLength = response.contentLength;
    if (contentLength != null &&
        contentLength > ToolboxPublicShareLimits.maxResponseBytes) {
      await discardResponseBody(response.stream);
      throw const ToolboxPublicShareException(
        'Public share response exceeds the size limit.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    return readBoundedResponseBody(
      response,
      cancellationToken: cancellationToken,
    );
  }

  static Future<String> readBoundedResponseBody(
    http.StreamedResponse response, {
    ToolboxPublicShareCancellationToken? cancellationToken,
  }) async {
    final contentLength = response.contentLength;
    if (contentLength != null &&
        contentLength > ToolboxPublicShareLimits.maxResponseBytes) {
      await discardResponseBody(response.stream);
      throw const ToolboxPublicShareException(
        'Public share response exceeds the size limit.',
        kind: ToolboxPublicShareFailureKind.invalidResponse,
      );
    }
    final reader = _BoundedResponseReader(
      stream: response.stream,
      cancellationToken: cancellationToken,
    );
    return reader.read();
  }

  static Future<void> discardResponseBody(Stream<List<int>> stream) async {
    final subscription = stream.listen(wipeSensitiveListBestEffort);
    try {
      await subscription.cancel().timeout(
        ToolboxPublicShareLimits.cleanupTimeout,
      );
    } on Object {
      // Response cleanup is best-effort and deliberately bounded.
    }
  }

  static MediaType? _mediaType(String? value) {
    final normalized = value?.trim();
    if (normalized == null || normalized.isEmpty) {
      return null;
    }
    try {
      return MediaType.parse(normalized);
    } on Object {
      return null;
    }
  }
}

final class _PublicShareAbortSignal {
  _PublicShareAbortSignal(
    ToolboxPublicShareCancellationToken? cancellationToken,
  ) {
    _detachCancellation = cancellationToken?.listen(abort) ?? () {};
  }

  final Completer<void> _completer = Completer<void>();
  late final void Function() _detachCancellation;

  Future<void> get whenAborted => _completer.future;

  void abort() {
    if (!_completer.isCompleted) {
      _completer.complete();
    }
  }

  void dispose() => _detachCancellation();
}

final class _PublicSharePayloadReadTracker {
  _PublicSharePayloadReadTracker({
    required this.payload,
    required this.cancellationToken,
  });

  final ToolboxPublicSharePayload payload;
  final ToolboxPublicShareCancellationToken? cancellationToken;
  bool completedSuccessfully = false;

  Stream<List<int>> get stream => _read();

  Stream<List<int>> _read() async* {
    var total = 0;
    await for (final chunk in payload.openStream()) {
      cancellationToken?.throwIfCancelled();
      if (chunk.length > payload.sizeBytes - total) {
        throw const ToolboxPublicShareException(
          'The file changed while it was being uploaded.',
          kind: ToolboxPublicShareFailureKind.sourceChanged,
        );
      }
      total += chunk.length;
      if (chunk.isNotEmpty) {
        yield chunk;
      }
    }
    cancellationToken?.throwIfCancelled();
    if (total != payload.sizeBytes) {
      throw const ToolboxPublicShareException(
        'The file changed while it was being uploaded.',
        kind: ToolboxPublicShareFailureKind.sourceChanged,
      );
    }
    completedSuccessfully = true;
  }
}

final class _PublicShareRawRequest extends http.BaseRequest
    with http.Abortable {
  _PublicShareRawRequest(
    super.method,
    super.url,
    this._body, {
    required this.abortTrigger,
  });

  final Stream<List<int>> _body;

  @override
  final Future<void>? abortTrigger;

  @override
  http.ByteStream finalize() {
    super.finalize();
    return http.ByteStream(_body);
  }
}

Future<void> _ensureAcceptedPayloadWasSent(
  http.StreamedResponse response,
  _PublicSharePayloadReadTracker tracker, {
  bool includeRedirects = false,
}) async {
  final statusAccepted =
      response.statusCode >= 200 &&
      (response.statusCode < 300 ||
          (includeRedirects && response.statusCode < 400));
  if (statusAccepted && !tracker.completedSuccessfully) {
    await ToolboxPublicShareHttpSupport.discardResponseBody(response.stream);
    throw const ToolboxPublicShareException(
      'Public share endpoint ended before the file was sent.',
      kind: ToolboxPublicShareFailureKind.transport,
    );
  }
}

Never _throwPublicShareUploadFailure(
  Object error,
  StackTrace stackTrace,
  ToolboxPublicShareCancellationToken? cancellationToken, {
  String stage = 'upload_transport',
}) {
  if (cancellationToken?.isCancelled == true) {
    Error.throwWithStackTrace(
      const ToolboxPublicShareCancelledException(),
      stackTrace,
    );
  }
  if (error is ToolboxPublicShareException ||
      error is ToolboxPublicShareCancelledException) {
    Error.throwWithStackTrace(error, stackTrace);
  }
  Error.throwWithStackTrace(
    ToolboxPublicShareException(
      'Public share network request failed.',
      kind: ToolboxPublicShareFailureKind.transport,
      technicalDetails: ToolboxPublicSpaceErrorDetails.describeUnexpected(
        error,
        stage: stage,
      ),
    ),
    stackTrace,
  );
}

String? _httpReasonDetails(String? reason) {
  final normalized = reason?.trim();
  return normalized == null || normalized.isEmpty
      ? null
      : 'httpReason=$normalized';
}

final class _BoundedResponseReader {
  _BoundedResponseReader({
    required this.stream,
    required this.cancellationToken,
  });

  final Stream<List<int>> stream;
  final ToolboxPublicShareCancellationToken? cancellationToken;
  final List<Uint8List> _chunks = <Uint8List>[];
  final Completer<String> _completer = Completer<String>();
  StreamSubscription<List<int>>? _subscription;
  Future<void>? _cancellationCleanup;
  Timer? _totalTimer;
  Timer? _idleTimer;
  var _total = 0;
  var _events = 0;

  Future<String> read() async {
    _totalTimer = Timer(
      ToolboxPublicShareLimits.responseTimeout,
      () => _fail(
        TimeoutException(
          'Public share response exceeded its deadline.',
          ToolboxPublicShareLimits.responseTimeout,
        ),
      ),
    );
    _subscription = stream.listen(
      _onData,
      onError: (Object error, StackTrace stackTrace) =>
          _fail(error, stackTrace),
      onDone: _onDone,
      cancelOnError: false,
    );
    final detachCancellation = cancellationToken?.listen(() {
      _fail(const ToolboxPublicShareCancelledException());
    });
    _armIdleTimer();
    try {
      return await _completer.future;
    } finally {
      detachCancellation?.call();
      _totalTimer?.cancel();
      _idleTimer?.cancel();
      _wipeChunks();
      await _cancelSubscriptionBounded();
    }
  }

  void _onData(List<int> chunk) {
    if (_completer.isCompleted) {
      _wipeBestEffort(chunk);
      return;
    }
    try {
      cancellationToken?.throwIfCancelled();
      _armIdleTimer();
      _events += 1;
      if (_events > ToolboxPublicShareLimits.maxResponseEvents ||
          chunk.length > ToolboxPublicShareLimits.maxResponseBytes - _total) {
        _fail(
          const ToolboxPublicShareException(
            'Public share response exceeds the size limit.',
            kind: ToolboxPublicShareFailureKind.invalidResponse,
          ),
        );
        return;
      }
      if (chunk.isNotEmpty) {
        final owned = Uint8List.fromList(chunk);
        _chunks.add(owned);
        _total += owned.length;
      }
    } on Object catch (error, stackTrace) {
      _fail(error, stackTrace);
    } finally {
      _wipeBestEffort(chunk);
    }
  }

  void _onDone() {
    if (_completer.isCompleted) {
      return;
    }
    try {
      cancellationToken?.throwIfCancelled();
      final body = Uint8List(_total);
      var offset = 0;
      for (final chunk in _chunks) {
        body.setRange(offset, offset + chunk.length, chunk);
        offset += chunk.length;
      }
      try {
        _completer.complete(utf8.decode(body));
      } finally {
        wipeSensitiveListBestEffort(body);
      }
    } on FormatException catch (_, stackTrace) {
      _fail(
        const ToolboxPublicShareException(
          'Public share response is not valid UTF-8.',
          kind: ToolboxPublicShareFailureKind.invalidResponse,
        ),
        stackTrace,
      );
    } on Object catch (error, stackTrace) {
      _fail(error, stackTrace);
    }
  }

  void _fail(Object error, [StackTrace? stackTrace]) {
    if (_completer.isCompleted) {
      return;
    }
    if (stackTrace == null) {
      _completer.completeError(error);
    } else {
      _completer.completeError(error, stackTrace);
    }
  }

  void _armIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(
      ToolboxPublicShareLimits.responseIdleTimeout,
      () => _fail(
        TimeoutException(
          'Public share response exceeded its idle deadline.',
          ToolboxPublicShareLimits.responseIdleTimeout,
        ),
      ),
    );
  }

  void _wipeChunks() {
    for (final chunk in _chunks) {
      wipeSensitiveListBestEffort(chunk);
    }
    _chunks.clear();
    _total = 0;
  }

  Future<void> _cancelSubscriptionBounded() {
    final active = _subscription;
    if (active == null) {
      return Future<void>.value();
    }
    return _cancellationCleanup ??= () async {
      try {
        await active.cancel().timeout(ToolboxPublicShareLimits.cleanupTimeout);
      } on Object {
        // Response cleanup is best-effort and deliberately bounded.
      }
    }();
  }

  static void _wipeBestEffort(List<int> bytes) {
    try {
      wipeSensitiveListBestEffort(bytes);
    } on Object {
      // A provider may reuse an immutable response buffer.
    }
  }
}
