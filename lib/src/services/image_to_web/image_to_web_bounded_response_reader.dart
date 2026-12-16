import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import '../../core/security/sensitive_bytes.dart';

import 'image_to_web_models.dart';
import 'image_to_web_uguu_limits.dart';

typedef ImageToWebCancellationListener = void Function() Function(
  void Function() listener,
);

final class ImageToWebBoundedResponseReader {
  ImageToWebBoundedResponseReader({
    required this.stream,
    required this.timeout,
    required this.idleTimeout,
    this.checkCancellation,
    this.listenForCancellation,
  });

  final Stream<List<int>> stream;
  final Duration timeout;
  final Duration idleTimeout;
  final void Function()? checkCancellation;
  final ImageToWebCancellationListener? listenForCancellation;

  final List<Uint8List> _chunks = <Uint8List>[];
  final Completer<String> _completer = Completer<String>();
  late final StreamSubscription<List<int>> _subscription;
  late final Timer _deadline;
  Timer? _idleTimer;
  var _subscriptionStarted = false;
  var _total = 0;
  var _eventCount = 0;

  Future<String> read() async {
    if (timeout <= Duration.zero || idleTimeout <= Duration.zero) {
      throw ArgumentError('Upload response timeouts must be positive.');
    }
    checkCancellation?.call();
    _deadline = Timer(timeout, () {
      _fail(
        TimeoutException('Uguu response exceeded its total deadline.', timeout),
      );
    });
    _subscription = stream.listen(
      _onData,
      onError: _onError,
      onDone: _onDone,
      cancelOnError: true,
    );
    _subscriptionStarted = true;
    final detachCancellation = listenForCancellation?.call(() {
      _fail(const ToolboxImageToWebCancelledException());
      unawaited(_subscription.cancel());
    });
    _armIdleTimer();
    try {
      return await _completer.future;
    } finally {
      detachCancellation?.call();
      _deadline.cancel();
      _idleTimer?.cancel();
      await _subscription.cancel();
      for (final chunk in _chunks) {
        wipeSensitiveListBestEffort(chunk);
      }
    }
  }

  void _onData(List<int> chunk) {
    if (_completer.isCompleted) {
      _wipeListBestEffort(chunk);
      return;
    }
    try {
      checkCancellation?.call();
      _armIdleTimer();
      _eventCount += 1;
      if (_eventCount > ImageToWebUguuLimits.maxResponseEvents ||
          chunk.length > ImageToWebUguuLimits.maxResponseBytes - _total) {
        _fail(const FormatException('Uguu response exceeds the size limit.'));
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
      _wipeListBestEffort(chunk);
    }
  }

  void _onError(Object error, StackTrace stackTrace) {
    _fail(error, stackTrace);
  }

  void _onDone() {
    if (_completer.isCompleted) {
      return;
    }
    try {
      checkCancellation?.call();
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
    } on Object catch (error, stackTrace) {
      _fail(error, stackTrace);
    }
  }

  void _fail(Object error, [StackTrace? stackTrace]) {
    if (_completer.isCompleted) {
      return;
    }
    if (_subscriptionStarted) {
      unawaited(_subscription.cancel());
    }
    if (stackTrace == null) {
      _completer.completeError(error);
    } else {
      _completer.completeError(error, stackTrace);
    }
  }

  void _armIdleTimer() {
    _idleTimer?.cancel();
    _idleTimer = Timer(idleTimeout, () {
      _fail(
        TimeoutException(
          'Uguu response exceeded its idle deadline.',
          idleTimeout,
        ),
      );
    });
  }

  static void _wipeListBestEffort(List<int> bytes) {
    try {
      wipeSensitiveListBestEffort(bytes);
    } on Object {
      // Provider buffers may be immutable; never mask the primary result.
    }
  }
}
