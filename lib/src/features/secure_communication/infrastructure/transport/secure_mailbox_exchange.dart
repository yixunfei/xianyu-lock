import 'dart:async';
import 'dart:io';
import 'dart:math';
import 'dart:typed_data';

import 'package:http/http.dart' as http;

import '../../../../core/security/sensitive_bytes.dart';
import '../../application/transport_ports.dart';
import 'secure_mailbox_http_helpers.dart';
import 'secure_mailbox_models.dart';

/// Owns one request through response consumption and confirmed local cleanup.
/// Aborting a PUT never proves that the remote object was not stored.
final class SecureMailboxExchange {
  static const cleanupBudget = Duration(milliseconds: 200);
  final _abort = Completer<void>();
  final _settled = Completer<void>();
  final _result = Completer<SecureMailboxResponse>();
  final _clock = Stopwatch();
  StreamIterator<List<int>>? _reader;
  Timer? _totalTimer;
  Timer? _idleTimer;
  Future<void>? _cleanup;
  Future<void>? _readerCleanup;
  bool _terminal = false;
  bool _started = false;
  bool _awaitingUpload = false;
  bool abortConfirmed = true;
  Duration _lastActivity = Duration.zero;
  Duration _idleTimeout = Duration.zero;

  Future<SecureMailboxResponse> run({
    required http.Client client,
    required String method,
    required Uri uri,
    required Duration timeout,
    required Duration idleTimeout,
    required Map<String, String> headers,
    required int maximumBytes,
    required void Function(http.StreamedResponse) validate,
    Uint8List? body,
    int? Function(http.StreamedResponse)? exactBytes,
    void Function(int bytesTransferred)? onProgress,
    Future<void>? cancellation,
    bool persistentConnection = false,
  }) {
    if (_started) throw StateError('Mailbox exchange already started.');
    validateSecureMailboxTimeout(timeout);
    validateSecureMailboxIdleTimeout(idleTimeout, timeout);
    if (maximumBytes <= 0 ||
        maximumBytes > SecureMailboxLimits.maxResponseBytes) {
      throw ArgumentError.value(maximumBytes, 'maximumBytes');
    }
    _started = true;
    _idleTimeout = idleTimeout;
    _clock.start();
    _totalTimer = Timer(timeout, _timeout);
    _refreshIdle(idleTimeout);
    if (cancellation != null) {
      unawaited(
        cancellation.then<void>(
          (_) => cancel(),
          onError: (Object error, StackTrace stack) => cancel(),
        ),
      );
    }
    final request =
        http.AbortableRequest(method, uri, abortTrigger: _abort.future)
          ..followRedirects = false
          ..maxRedirects = 0
          ..persistentConnection = persistentConnection;
    request.headers.addAll(headers);
    if (body != null) {
      request.bodyBytes = Uint8List.fromList(body);
      // The client does not expose socket upload progress. The total timer
      // bounds this opaque phase; response consumption uses the idle timer.
      _awaitingUpload = true;
      _idleTimer?.cancel();
    }
    unawaited(
      _perform(
        client,
        request,
        maximumBytes,
        validate,
        exactBytes,
        timeout,
        idleTimeout,
        body?.length,
        onProgress,
      ).then(
        (response) {
          _settled.complete();
          if (_terminal) {
            wipeSensitiveBytes(response.body);
          } else {
            _finish();
            _result.complete(response);
          }
        },
        onError: (Object error, StackTrace stack) {
          _settled.complete();
          if (!_terminal) _fail(_sanitize(error), stack);
        },
      ),
    );
    return _result.future;
  }

  Future<SecureMailboxResponse> _perform(
    http.Client client,
    http.Request request,
    int maximumBytes,
    void Function(http.StreamedResponse) validate,
    int? Function(http.StreamedResponse)? exactBytes,
    Duration timeout,
    Duration idleTimeout,
    int? uploadLength,
    void Function(int bytesTransferred)? onProgress,
  ) async {
    Uint8List? buffer;
    try {
      final response = await client.send(request);
      if (_awaitingUpload) {
        _awaitingUpload = false;
        _markActivity(idleTimeout);
      }
      final reader = _reader = StreamIterator(response.stream);
      // StreamIterator subscribes lazily. Own the response before any header
      // rejection or late-abort path, so cancel also releases an unread body.
      var next = reader.moveNext();
      unawaited(next.then<void>((_) {}, onError: (Object _) {}));
      _checkActive(timeout);
      validateSecureMailboxEncoding(response);
      validate(response);
      final exact = exactBytes?.call(response);
      final limit = exact == null
          ? min(maximumBytes, SecureMailboxLimits.maxStatusBodyBytes)
          : min(maximumBytes, exact);
      _validateLength(response, limit, exact);
      buffer = Uint8List(limit);
      if (uploadLength != null) onProgress?.call(uploadLength);
      var total = 0;
      while (await next) {
        _checkActive(timeout);
        final chunk = reader.current;
        if (chunk.length > limit - total) {
          throw SecureMailboxException(
            chunk.length > maximumBytes - total
                ? SecureMailboxFailureCode.oversized
                : SecureMailboxFailureCode.invalidResponse,
          );
        }
        if (chunk.isNotEmpty) {
          buffer.setRange(total, total + chunk.length, chunk);
          total += chunk.length;
          _markActivity(idleTimeout);
        }
        next = reader.moveNext();
      }
      _checkActive(timeout);
      if (exact != null && total != exact) {
        throw const SecureMailboxException(
          SecureMailboxFailureCode.invalidResponse,
        );
      }
      final output = Uint8List.sublistView(buffer, 0, total);
      buffer = null; // Ownership transfers to the response, including its wipe.
      return SecureMailboxResponse(
        response.statusCode,
        response.headers,
        output,
      );
    } finally {
      // Request owns its copy until the client has finished consuming it.
      wipeSensitiveBytes(request.bodyBytes);
      wipeSensitiveBytes(buffer);
      await _cancelReader();
    }
  }

  Future<void> cancel() {
    if (!_terminal) {
      _fail(
        const SecureMailboxException(SecureMailboxFailureCode.cancelled),
        StackTrace.current,
      );
    }
    return _cleanup ?? Future<void>.value();
  }

  void _timeout() => _fail(
    const SecureMailboxException(SecureMailboxFailureCode.timeout),
    StackTrace.current,
  );

  void _fail(Object error, StackTrace stack) {
    if (_terminal) return;
    _finish();
    abortConfirmed = false;
    _abort.complete();
    _cleanup = _abortAndSettle(error, stack);
  }

  Future<void> _abortAndSettle(Object error, StackTrace stack) async {
    Object failure = error;
    try {
      await Future.wait<void>([_cancelReader(), _settled.future])
          .timeout(cleanupBudget);
      abortConfirmed = true;
    } on Object {
      failure = const SecureTransportIndeterminateException();
    }
    _result.completeError(failure, stack);
  }

  Future<void> _cancelReader() {
    final reader = _reader;
    if (reader == null) return Future<void>.value();
    return _readerCleanup ??= Future<void>.sync(reader.cancel);
  }

  void _refreshIdle(Duration duration) {
    _idleTimer?.cancel();
    if (!_terminal) _idleTimer = Timer(duration, _timeout);
  }

  void _markActivity(Duration duration) {
    _lastActivity = _clock.elapsed;
    _refreshIdle(duration);
  }

  void _checkActive(Duration timeout) {
    if (_terminal ||
        _clock.elapsed >= timeout ||
        (!_awaitingUpload && _clock.elapsed - _lastActivity >= _idleTimeout)) {
      throw const SecureMailboxException(SecureMailboxFailureCode.timeout);
    }
  }

  void _finish() {
    _terminal = true;
    _totalTimer?.cancel();
    _idleTimer?.cancel();
  }

  static void _validateLength(
    http.StreamedResponse response,
    int max,
    int? exact,
  ) {
    final raw = response.headers['content-length'];
    if (raw == null) return;
    final length = parseSecureMailboxContentLength(raw);
    if (length == null || (exact != null && length != exact)) {
      throw const SecureMailboxException(
        SecureMailboxFailureCode.invalidResponse,
      );
    }
    if (length > max) {
      throw const SecureMailboxException(SecureMailboxFailureCode.oversized);
    }
  }

  static Object _sanitize(Object error) {
    if (error is SecureMailboxException) return error;
    // TLS certificate failures (untrusted chain under the pinned anchors)
    // stay distinguishable from socket-level transport failures so rotation
    // drills classify "certificate rejected" separately from "unreachable".
    if (error is HandshakeException || error is CertificateException) {
      return const SecureMailboxException(
        SecureMailboxFailureCode.certificateRejected,
      );
    }
    return const SecureMailboxException(SecureMailboxFailureCode.transport);
  }
}

final class SecureMailboxResponse {
  const SecureMailboxResponse(this.statusCode, this.headers, this.body);
  final int statusCode;
  final Map<String, String> headers;
  final Uint8List body;
}
