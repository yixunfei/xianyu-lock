import 'dart:async';
import 'dart:typed_data';

import '../../application/communication_lan_ports.dart';
import '../../application/transport_ports.dart';
import '../../domain/secure_communication_limits.dart';

/// ABI v1 send snapshots contain transport facts only, never MLS receipts.
final class NativeLanSendSnapshot {
  const NativeLanSendSnapshot({
    required this.id,
    required this.status,
    required this.phase,
    required this.transferred,
    required this.error,
  });

  final int id;
  final int status;
  final int phase;
  final int transferred;
  final int error;
  bool get terminal => status != 1;

  void validate(int expectedId, int length, int previous, int previousPhase) {
    if (id != expectedId ||
        status < 1 ||
        status > 4 ||
        phase < 1 ||
        phase > 4 ||
        phase < previousPhase ||
        transferred < previous ||
        transferred > length ||
        error < 0 ||
        error > 11 ||
        (terminal != (phase == 4)) ||
        ((status == 1 || status == 2) != (error == 0)) ||
        (status == 4 && error != 9) ||
        (status == 3 && error == 9) ||
        (status == 2 && transferred != length) ||
        (phase == 1 && transferred != 0) ||
        (phase == 3 && transferred != length)) {
      throw const CommunicationLanException(4);
    }
  }

  void requireSuccess() {
    if (status == 2) return;
    if (status == 4) throw const SecureTransportCancelledException();
    if (error == 6 || error == 10 || error == 11) {
      throw TimeoutException(switch (error) {
        10 => 'connect_timeout',
        11 => 'idle_timeout',
        _ => 'total_timeout',
      });
    }
    throw CommunicationLanSendException(error);
  }
}

abstract interface class NativeLanSendPort {
  int startSend(
    Uint8List bytes,
    String peer,
    Duration idleTimeout, [
    Duration totalTimeout = const Duration(minutes: 30),
  ]);
  NativeLanSendSnapshot pollSend(int id);
  void requestSendCancellation(int id);
  void releaseSend(int id);
}

/// One native operation owns its poll loop and cleanup acknowledgment.
final class NativeCommunicationLanSender {
  NativeCommunicationLanSender(this.port, {Stopwatch Function()? clockFactory})
    : _clockFactory = clockFactory ?? Stopwatch.new;

  final Stopwatch Function() _clockFactory;

  final NativeLanSendPort port;
  _ActiveSend? _active;
  bool _unavailable = false;
  static const _pollInterval = Duration(milliseconds: 100);
  static const _cleanupBudget = Duration(milliseconds: 200);

  Future<void> send(
    Uint8List bytes,
    String peer, {
    required String operationId,
    required Duration idleTimeout,
    Duration totalTimeout = const Duration(minutes: 30),
    required CommunicationLanProgress onProgress,
  }) async {
    if (_active != null || _unavailable) {
      throw const CommunicationLanException(13);
    }
    if (idleTimeout <= Duration.zero ||
        !SecureCommunicationLimits.isSafeOperationId(operationId)) {
      throw ArgumentError('Invalid LAN send request.');
    }
    final boundedIdle = idleTimeout;
    if (totalTimeout <= Duration.zero ||
        totalTimeout > const Duration(minutes: 30) ||
        boundedIdle > totalTimeout) {
      throw ArgumentError('Invalid LAN send timeout.');
    }
    final id = port.startSend(bytes, peer, boundedIdle, totalTimeout);
    if (id <= 0) throw const CommunicationLanException(4);
    final active = _ActiveSend(id, peer, bytes.length, operationId);
    _active = active;
    try {
      await _observe(active, onProgress, totalTimeout);
    } finally {
      try {
        await _cleanUp(active);
      } on Object catch (error) {
        active.cleanupError = error;
        _unavailable = true;
        rethrow;
      } finally {
        if (identical(_active, active)) _active = null;
        active.finished.complete();
      }
    }
  }

  Future<void> _observe(
    _ActiveSend active,
    CommunicationLanProgress onProgress,
    Duration totalTimeout,
  ) async {
    final clock = _clockFactory()..start();
    var transferred = 0;
    while (true) {
      if (active.cancelRequested) {
        throw const SecureTransportCancelledException();
      }
      final snapshot = _poll(active);
      if (!active.cancelRequested && snapshot.transferred > transferred) {
        transferred = snapshot.transferred;
        onProgress(transferred);
      }
      if (snapshot.terminal) {
        snapshot.requireSuccess();
        if (active.cancelRequested) {
          throw const SecureTransportCancelledException();
        }
        return;
      }
      if (clock.elapsed >= totalTimeout) {
        throw TimeoutException('native_send_timeout');
      }
      await Future<void>.delayed(_pollInterval);
    }
  }

  Future<void> cancel(String peer, {required String operationId}) async {
    final active = _active;
    if (active == null ||
        active.peer != peer ||
        active.operationId != operationId) {
      return;
    }
    if (!active.cancelRequested && !active.terminal) {
      _requestCancellation(active);
    }
    try {
      await active.finished.future.timeout(_cleanupBudget + _pollInterval);
    } on TimeoutException {
      // A delayed poll loop can lose the race with this outer deadline.
      // Neither timeout proves native ownership was released.
      _unavailable = true;
      throw const SecureTransportIndeterminateException();
    }
    if (active.cleanupError != null) {
      throw const SecureTransportIndeterminateException();
    }
  }

  Future<void> _cleanUp(_ActiveSend active) async {
    if (!active.terminal) {
      if (!active.cancelRequested) _requestCancellation(active);
      while (!_poll(active).terminal) {
        if (active.cancellationClock.elapsed >= _cleanupBudget) {
          throw const SecureTransportIndeterminateException();
        }
        await Future<void>.delayed(_pollInterval);
      }
    }
    port.releaseSend(active.id);
  }

  NativeLanSendSnapshot _poll(_ActiveSend active) {
    final snapshot = port.pollSend(active.id);
    snapshot.validate(
      active.id,
      active.length,
      active.transferred,
      active.phase,
    );
    active.transferred = snapshot.transferred;
    active.phase = snapshot.phase;
    active.terminal = snapshot.terminal;
    return snapshot;
  }

  void _requestCancellation(_ActiveSend active) {
    active.cancelRequested = true;
    active.cancellationClock.start();
    port.requestSendCancellation(active.id);
  }
}

final class _ActiveSend {
  _ActiveSend(this.id, this.peer, this.length, this.operationId);
  final int id;
  final String peer;
  final int length;
  final String operationId;
  final cancellationClock = Stopwatch();
  int transferred = 0;
  int phase = 1;
  final finished = Completer<void>();
  bool terminal = false;
  bool cancelRequested = false;
  Object? cleanupError;
}
