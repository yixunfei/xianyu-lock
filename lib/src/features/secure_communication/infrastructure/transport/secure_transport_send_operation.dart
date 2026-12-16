import 'dart:async';
import 'dart:math';

import '../../application/transport_ports.dart';
import '../../domain/transport_capability_models.dart';

/// One platform send at a time. Reservations are bounded and identifiers do
/// not encode capsule content. A new dispatch gets a new attempt identity.
final class SecureTransportOperationSlot {
  SecureTransportOperationSlot(this.kind);

  final SecureTransportKind kind;
  static final Random _random = Random.secure();
  String? _reservedDigest;
  String? _reservedId;
  SecureTransportSendOperation? active;
  bool unavailable = false;

  String reserve(OpaqueDeliveryCapsule capsule) {
    if (unavailable || active != null) {
      throw StateError('Transport endpoint is busy or requires reopening.');
    }
    final digest = capsule.sha256Digest.join(',');
    if (_reservedDigest != null && _reservedDigest != digest) {
      throw StateError('Transport already has a reserved operation.');
    }
    _reservedDigest = digest;
    return _reservedId ??=
        '${kind.name}-${List.generate(16, (_) => _random.nextInt(256).toRadixString(16).padLeft(2, '0')).join()}';
  }

  SecureTransportSendOperation begin({
    required OpaqueDeliveryCapsule capsule,
    required Duration totalTimeout,
    required Duration idleTimeout,
    required Future<void> Function() abort,
    bool monitorIdle = true,
  }) {
    final id = reserve(capsule);
    _reservedDigest = null;
    _reservedId = null;
    return active = SecureTransportSendOperation(
      operationId: id,
      kind: kind,
      capsule: capsule,
      totalTimeout: totalTimeout,
      idleTimeout: idleTimeout,
      abort: abort,
      monitorIdle: monitorIdle,
    );
  }

  void release(SecureTransportSendOperation operation) {
    if (!identical(active, operation)) return;
    unavailable = unavailable || !operation.abortConfirmed;
    active = null;
  }

  bool ownsReservation(String operationId) => _reservedId == operationId;

  void cancelReservation(String operationId) {
    if (active == null && _reservedId == operationId) {
      _reservedId = null;
      _reservedDigest = null;
    }
  }
}

/// Owns every timer and terminal transition for a send, including cleanup.
/// Only strictly increasing capsule payload bytes refresh the idle budget.
final class SecureTransportSendOperation {
  SecureTransportSendOperation({
    required this.operationId,
    required this.kind,
    required this.capsule,
    required this.totalTimeout,
    required this.idleTimeout,
    this.monitorIdle = true,
    required Future<void> Function() abort,
    // Public named input is stored privately.
    // ignore: prefer_initializing_formals
  }) : _abort = abort;

  static const cancellationBudget = Duration(milliseconds: 250);
  final String operationId;
  final SecureTransportKind kind;
  final OpaqueDeliveryCapsule capsule;
  final Duration totalTimeout;
  final Duration idleTimeout;

  /// False for providers that expose no trustworthy activity during a send.
  /// Such operations remain bounded by totalTimeout and confirmed cancellation.
  final bool monitorIdle;
  final Future<void> Function() _abort;
  final _result = Completer<TransportDispatchReceipt>();
  final _progress = StreamController<SecureTransportProgress>.broadcast();
  final _clock = Stopwatch();
  Timer? _idleTimer;
  Timer? _totalTimer;
  Duration _lastProgress = Duration.zero;
  int _transferred = 0;
  bool _terminal = false;
  bool _started = false;
  bool abortConfirmed = true;
  Future<void>? _cleanup;
  SecureTransportProgress? _latest;

  Stream<SecureTransportProgress> get progress => Stream.multi((sink) {
    final subscription = _progress.stream.listen(
      sink.addSync,
      onError: sink.addErrorSync,
      onDone: sink.closeSync,
    );
    final latest = _latest;
    if (latest != null) sink.addSync(latest);
    sink.onCancel = subscription.cancel;
    sink.onPause = subscription.pause;
    sink.onResume = subscription.resume;
  });
  bool get terminal => _terminal;

  static void validateTimeouts(Duration total, Duration idle) {
    if (total <= Duration.zero ||
        idle <= Duration.zero ||
        idle > total ||
        total > const Duration(minutes: 30)) {
      throw ArgumentError('Transport timeout bounds are invalid.');
    }
  }

  Future<TransportDispatchReceipt> run(
    Future<void> Function(void Function(int) progress) send,
  ) {
    if (_started) throw StateError('Transport operation already started.');
    _started = true;
    _clock.start();
    if (monitorIdle) {
      _idleTimer = Timer(idleTimeout, () => _timeout('idle_timeout'));
    }
    _totalTimer = Timer(totalTimeout, () => _timeout('total_timeout'));
    _emit(SecureTransportStatus.connecting);
    // Attach handlers before exposing the operation to callers. Late platform
    // completion is observed but cannot change a terminal result.
    unawaited(
      Future<void>.sync(() => send(reportProgress)).then(
        (_) => _accept(),
        onError: (Object error, StackTrace stack) => _fail(error, stack),
      ),
    );
    return _result.future;
  }

  void reportProgress(int bytes) {
    if (_terminal || _checkDeadline()) return;
    if (bytes < _transferred || bytes > capsule.byteLength || bytes < 0) {
      _fail(
        StateError('Invalid transport payload progress.'),
        StackTrace.current,
      );
      return;
    }
    if (bytes == _transferred) return;
    _transferred = bytes;
    _lastProgress = _clock.elapsed;
    _idleTimer?.cancel();
    if (monitorIdle) {
      _idleTimer = Timer(idleTimeout, () => _timeout('idle_timeout'));
    }
    _emit(SecureTransportStatus.transferring);
  }

  Future<void> cancel() {
    if (!_terminal) {
      _fail(const SecureTransportCancelledException(), StackTrace.current);
    }
    return _cleanup ?? Future<void>.value();
  }

  bool _checkDeadline() {
    if (_clock.elapsed >= totalTimeout) {
      _timeout('total_timeout');
      return true;
    }
    if (monitorIdle && _clock.elapsed - _lastProgress >= idleTimeout) {
      _timeout('idle_timeout');
      return true;
    }
    return false;
  }

  void _accept() {
    if (_terminal || _checkDeadline()) return;
    _finishTimers();
    _transferred = capsule.byteLength;
    _emit(SecureTransportStatus.accepted);
    _result.complete(
      TransportDispatchReceipt(
        operationId: operationId,
        transport: kind,
        accepted: true,
        capsuleDigest: capsule.sha256Digest,
        capsuleLength: capsule.byteLength,
      ),
    );
    unawaited(_progress.close());
  }

  void _timeout(String code) =>
      _fail(TimeoutException(code), StackTrace.current);

  void _fail(Object error, StackTrace stack) {
    if (_terminal) return;
    _finishTimers();
    abortConfirmed = false;
    _cleanup = _abortAndSettle(error, stack);
  }

  Future<void> _abortAndSettle(Object error, StackTrace stack) async {
    Object failure = error;
    try {
      await Future<void>.sync(_abort).timeout(cancellationBudget);
      abortConfirmed = true;
    } on Object {
      failure = const SecureTransportIndeterminateException();
    }
    final cancelled = failure is SecureTransportCancelledException;
    _emit(
      cancelled
          ? SecureTransportStatus.cancelled
          : SecureTransportStatus.failed,
      errorCode: failure is SecureTransportIndeterminateException
          ? 'cancellation_unconfirmed'
          : failure is TimeoutException
          ? failure.message
          : cancelled
          ? 'cancelled'
          : 'transport_failed',
    );
    _result.completeError(failure, stack);
    // A paused progress consumer must not retain platform ownership.
    unawaited(_progress.close());
  }

  void _finishTimers() {
    _terminal = true;
    _idleTimer?.cancel();
    _totalTimer?.cancel();
    _clock.stop();
  }

  void _emit(SecureTransportStatus status, {String? errorCode}) {
    _latest = SecureTransportProgress(
      operationId: operationId,
      kind: kind,
      status: status,
      bytesTransferred: _transferred,
      bytesTotal: capsule.byteLength,
      errorCode: errorCode,
    );
    _progress.add(_latest!);
  }
}
