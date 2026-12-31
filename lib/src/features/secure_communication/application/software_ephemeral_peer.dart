import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import 'application_notifier.dart';
import 'ephemeral_message_window.dart';
import '../domain/secure_time_slot.dart';
import 'ephemeral_operation_scope.dart';
import 'software_ephemeral_ports.dart';
import 'software_ephemeral_session.dart';

/// Stable local failure categories. Presentation maps these to the active
/// locale instead of exposing transport or protocol implementation text.
enum SoftwareEphemeralFailure {
  invalidEndpoint,
  invalidConnectionToken,
  confirmationRequired,
  invalidSafetyCode,
  messageSize,
  sessionInactive,
  coordinatorRequired,
}

/// Stable presentation-independent progress values for the temporary session.
/// UI maps progress and failure values to the current locale.
enum SoftwareEphemeralStage {
  idle,
  waitingForPeer,
  connecting,
  exchangingInvitation,
  awaitingSafetyCode,
  waitingForWelcome,
  verified,
  ready,
  sent,
  expired,
  destroyed,
  updating,
  waitingForEpochAck,
  failed,
}

enum SoftwareEphemeralSessionFailure {
  expired,
  initialization,
  disconnected,
  invalidChannel,
  timeout,
  operation,
}

/// A caller attempted an operation that is invalid for the current local
/// phase. It must not revoke the native ephemeral session.
final class SoftwareEphemeralUsageException implements Exception {
  const SoftwareEphemeralUsageException(this.failure);
  final SoftwareEphemeralFailure failure;
}

/// One bounded, non-recoverable product conversation. All protocol mutations
/// are serialized, and every await rechecks the revocation generation.
final class SoftwareEphemeralPeer extends ApplicationNotifier {
  SoftwareEphemeralPeer({
    required this.lifecycle,
    required this.factory,
    required this.transport,
    int Function()? currentSlot,
    this.pairingTimeout = const Duration(seconds: 120),
    this.transitionTimeout = const Duration(seconds: 20),
  }) : currentSlot = currentSlot ?? (() => SecureTimeSlot.now()) {
    _generation = lifecycle.generation;
    lifecycle.addListener(_onLifecycle);
  }
  final SoftwareEphemeralSessionController lifecycle;
  final EphemeralEndpointFactory factory;
  final EphemeralTransport transport;
  final int Function() currentSlot;
  final Duration pairingTimeout;
  final Duration transitionTimeout;
  EphemeralEndpoint? _endpoint;
  EphemeralListener? _listener;
  EphemeralChannel? _channel;
  Timer? _deadline;
  Timer? _expiry;
  Future<void> _queue = Future<void>.value();
  EphemeralOperationScope _operations = EphemeralOperationScope();
  late int _generation;
  bool _disposed = false;
  bool _confirmed = false;
  bool _peerReady = false;
  bool _initiator = false;
  bool _welcomeSent = false;
  bool _inspected = false;
  int _phase = 0;
  int epoch = 0;
  bool updateDue = false;
  bool _updatePending = false;
  int _updateStartEpoch = 0;
  Completer<void>? _updateTransition;
  bool coordinator = false;
  String safetyCode = '';
  SoftwareEphemeralStage stage = SoftwareEphemeralStage.idle;
  SoftwareEphemeralSessionFailure? failure;
  int? listeningPort;
  String get connectionToken => _listener?.connectionToken ?? '';
  late final _messages = EphemeralMessageWindow(notifyListeners);
  List<String> get messages => _messages.messages;
  bool get started => _endpoint != null;
  bool get active => _sessionOpen && !_updatePending;
  bool get _sessionOpen =>
      _phase == 3 && _confirmed && lifecycle.riskAcknowledged;
  bool get awaitingConfirmation => _inspected && !_confirmed;
  bool get supported => factory.supported;

  Future<void> _start(Future<EphemeralChannel?> Function() establish) async {
    if (_disposed || started || !lifecycle.riskAcknowledged || !supported) {
      throw StateError('Temporary communication is not admitted.');
    }
    final generation = _generation;
    failure = null;
    _operations = EphemeralOperationScope();
    try {
      _endpoint = factory.create(currentSlot());
      stage = SoftwareEphemeralStage.connecting;
      _setDeadline(pairingTimeout);
      _expiry = Timer(
        const Duration(minutes: 59),
        () => _fail(SoftwareEphemeralSessionFailure.expired),
      );
      notifyListeners();
      if (!_current(generation)) return;
      final channel = await establish();
      if (!_current(generation)) {
        channel?.dispose();
        return;
      }
      if (channel == null) return;
      _channel = channel;
      stage = SoftwareEphemeralStage.exchangingInvitation;
      await _write(
        EphemeralFrameKind.invitation,
        _call(EphemeralOperation.invitation),
        generation,
      );
      if (!_current(generation)) return;
      unawaited(_read(channel, generation));
      notifyListeners();
    } on Object {
      if (!_disposed &&
          generation == _generation &&
          lifecycle.riskAcknowledged) {
        _fail(SoftwareEphemeralSessionFailure.initialization);
        rethrow;
      }
    }
  }

  /// Revocation releases the caller immediately while retaining ownership of
  /// late resources. The pairing deadline uses the same cancellation path.
  Future<T> _awaitEstablishment<T>(Future<T> operation) =>
      _operations.observe(operation, disposeLate: _disposeLateResource);

  static void _disposeLateResource(Object? value) {
    if (value case final EphemeralChannel channel) {
      channel.dispose();
    } else if (value case final EphemeralListener listener) {
      listener.dispose();
    }
  }

  Future<void> _read(EphemeralChannel channel, int generation) async {
    try {
      await for (final frame in channel.frames) {
        if (!_current(generation)) {
          wipeSensitiveListBestEffort(frame.bytes);
          break;
        }
        try {
          await _serialize(() => _receive(frame, generation));
        } finally {
          // A queued frame may be skipped entirely after revocation.
          wipeSensitiveListBestEffort(frame.bytes);
        }
      }
      if (_current(generation)) {
        _fail(SoftwareEphemeralSessionFailure.disconnected);
      }
    } on Object {
      if (_current(generation)) {
        _fail(SoftwareEphemeralSessionFailure.invalidChannel);
      }
    }
  }

  Future<void> confirm(String peerCode) => _serialize(() async {
    if (!awaitingConfirmation) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.confirmationRequired,
      );
    }
    final text = peerCode.replaceAll(RegExp(r'[\s-]'), '');
    if (!RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(text)) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.invalidSafetyCode,
      );
    }
    final bytes = Uint8List.fromList(
      List.generate(
        16,
        (i) => int.parse(text.substring(i * 2, i * 2 + 2), radix: 16),
      ),
    );
    try {
      _initiator = _call(EphemeralOperation.confirmPeer, bytes).single == 1;
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
    _confirmed = true;
    safetyCode = '';
    stage = SoftwareEphemeralStage.waitingForWelcome;
    notifyListeners();
    final generation = _generation;
    await _write(EphemeralFrameKind.ready, Uint8List(0), generation);
    if (!_current(generation)) return;
    await _maybeWelcome(generation);
    _refresh();
  });

  Future<void> send(String text) async {
    final probe = Uint8List.fromList(utf8.encode(text));
    final validSize = probe.isNotEmpty && probe.length <= 16384;
    wipeSensitiveListBestEffort(probe);
    if (!validSize) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.messageSize,
      );
    }
    final generation = _generation;
    if (!_current(generation)) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.sessionInactive,
      );
    }
    final expires = DateTime.now().add(transitionTimeout);
    var sent = false;
    while (_current(generation)) {
      Completer<void>? transition;
      sent = false;
      await _serialize(() async {
        if (_updatePending) {
          transition = _updateTransition;
          return;
        }
        if (!_sessionOpen) {
          throw const SoftwareEphemeralUsageException(
            SoftwareEphemeralFailure.sessionInactive,
          );
        }
        _refresh();
        if (_updatePending || updateDue) {
          if (!_updatePending) await _beginDueUpdate(generation);
          transition = _updateTransition;
          return;
        }
        final bytes = Uint8List.fromList(utf8.encode(text));
        try {
          await _write(
            EphemeralFrameKind.message,
            _call(EphemeralOperation.send, bytes),
            generation,
          );
        } finally {
          wipeSensitiveListBestEffort(bytes);
        }
        if (!_current(generation)) return;
        sent = true;
        await _refreshAndSchedule(generation);
      }, rethrowUnexpected: true);
      if (sent || !_current(generation)) break;
      final pending = transition;
      if (pending == null) break;
      try {
        final remaining = expires.difference(DateTime.now());
        if (remaining <= Duration.zero) throw TimeoutException('Epoch update.');
        await _operations.observe(pending.future).timeout(remaining);
      } on Object {
        if (_current(generation)) {
          _fail(SoftwareEphemeralSessionFailure.timeout);
        }
        break;
      }
    }
    if (sent && _current(generation)) {
      // Flush is not an authenticated delivery receipt.
      stage = SoftwareEphemeralStage.sent;
      notifyListeners();
    }
  }

  Future<void> updateEpoch() => updateEpochNow();

  Future<void> _beginDueUpdate(int generation) => beginDueUpdate(generation);

  Future<void> _receiveUpdateRequest(Uint8List bytes, int generation) =>
      receiveUpdateRequest(bytes, generation);

  Future<void> _receive(EphemeralFrame frame, int generation) async {
    try {
      switch (frame.kind) {
        case EphemeralFrameKind.invitation:
          if (_inspected) throw StateError('Duplicate invitation.');
          final code = _call(EphemeralOperation.inspectPeer, frame.bytes);
          safetyCode = code
              .map((b) => b.toRadixString(16).padLeft(2, '0'))
              .join();
          wipeSensitiveListBestEffort(code);
          _inspected = true;
          stage = SoftwareEphemeralStage.awaitingSafetyCode;
        case EphemeralFrameKind.ready:
          if (!_inspected || _peerReady || frame.bytes.isNotEmpty) {
            throw StateError('Unexpected ready.');
          }
          _peerReady = true;
          await _maybeWelcome(generation);
        case EphemeralFrameKind.welcome:
          if (!_confirmed || _initiator || !_peerReady) {
            throw StateError('Unexpected Welcome.');
          }
          await _reply(
            EphemeralOperation.join,
            EphemeralFrameKind.bootstrapAck,
            EphemeralOperation.ackWritten,
            frame.bytes,
            generation,
          );
        case EphemeralFrameKind.bootstrapAck:
          _call(EphemeralOperation.acceptAck, frame.bytes);
        case EphemeralFrameKind.message:
          if (!_sessionOpen) throw StateError('Message before ACK.');
          final bytes = _call(EphemeralOperation.receive, frame.bytes);
          try {
            _messages.replace(bytes);
          } finally {
            wipeSensitiveListBestEffort(bytes);
          }
          stage = SoftwareEphemeralStage.verified;
        case EphemeralFrameKind.commit:
          if (!_sessionOpen) throw StateError('Unexpected commit.');
          await _reply(
            EphemeralOperation.acceptCommit,
            EphemeralFrameKind.commitAck,
            EphemeralOperation.commitAckWritten,
            frame.bytes,
            generation,
          );
        case EphemeralFrameKind.commitAck:
          _call(EphemeralOperation.acceptCommitAck, frame.bytes);
        case EphemeralFrameKind.updateRequest:
          // Commit already erased the old epoch. Discard crossed requests
          // without native admission, state changes or a renewed deadline.
          if (_updatePending && _phase == 5) return;
          await _receiveUpdateRequest(frame.bytes, generation);
      }
      if (_current(generation)) await _refreshAndSchedule(generation);
    } finally {
      wipeSensitiveListBestEffort(frame.bytes);
    }
  }

  Future<void> _reply(
    EphemeralOperation operation,
    EphemeralFrameKind kind,
    EphemeralOperation written,
    Uint8List input,
    int generation,
  ) async {
    await _write(kind, _call(operation, input), generation);
    if (_current(generation)) _call(written);
  }

  Future<void> _maybeWelcome(int generation) async {
    if (!_confirmed || !_peerReady || !_initiator || _welcomeSent) return;
    _welcomeSent = true;
    _setDeadline(transitionTimeout);
    await _write(
      EphemeralFrameKind.welcome,
      _call(EphemeralOperation.welcome),
      generation,
    );
  }

  Uint8List _call(EphemeralOperation operation, [Uint8List? input]) =>
      _endpoint!.execute(operation, currentSlot(), input);

  Future<void> _write(
    EphemeralFrameKind kind,
    Uint8List bytes,
    int generation,
  ) async {
    try {
      if (!_current(generation)) throw StateError('Revoked.');
      await _operations
          .observe(_channel!.write(EphemeralFrame(kind, bytes)))
          .timeout(transitionTimeout);
      if (!_current(generation)) throw StateError('Revoked.');
    } finally {
      wipeSensitiveListBestEffort(bytes);
    }
  }

  void _refresh() {
    final previousPhase = _phase;
    final status = _call(EphemeralOperation.status);
    if (status.length != 11 || status[1] > 1 || status[10] > 1) {
      throw const FormatException('Invalid temporary session status.');
    }
    _phase = status[0];
    coordinator = status[1] == 1;
    epoch = ByteData.sublistView(status).getUint64(2, Endian.little);
    updateDue = status[10] == 1;
    if (_updatePending &&
        epoch > _updateStartEpoch &&
        _phase == 3 &&
        !updateDue) {
      _updatePending = false;
      _deadline?.cancel();
      final transition = _updateTransition;
      _updateTransition = null;
      if (transition != null && !transition.isCompleted) {
        transition.complete();
      }
      stage = SoftwareEphemeralStage.ready;
    }
    if (_sessionOpen && !_updatePending) {
      _deadline?.cancel();
      safetyCode = '';
      if (previousPhase != _phase) stage = SoftwareEphemeralStage.ready;
    }
    notifyListeners();
  }

  Future<void> _refreshAndSchedule(int generation) async {
    _refresh();
    if (_current(generation) && _sessionOpen && updateDue && !_updatePending) {
      await _beginDueUpdate(generation);
    }
  }

  Future<void> _serialize(
    Future<void> Function() action, {
    bool rethrowUnexpected = false,
  }) {
    final generation = _generation;
    final result = _queue.then<void>((_) async {
      if (!_current(generation)) return;
      try {
        await action();
      } on SoftwareEphemeralUsageException {
        rethrow;
      } on Object {
        if (_current(generation)) {
          _fail(SoftwareEphemeralSessionFailure.operation);
          if (rethrowUnexpected) rethrow;
        }
      }
    });
    // A rejected local command must be visible to its caller while the
    // serializer remains usable for the next command.
    _queue = result.catchError((_) {});
    return result;
  }

  bool _current(int generation) =>
      !_disposed &&
      started &&
      generation == _generation &&
      lifecycle.riskAcknowledged;

  void _setDeadline(Duration duration) {
    _deadline?.cancel();
    _deadline = Timer(
      duration,
      () => _fail(SoftwareEphemeralSessionFailure.timeout),
    );
  }

  void _fail(SoftwareEphemeralSessionFailure message) {
    if (_disposed) return;
    lifecycle.revoke(reason: 'ephemeral_failure');
    failure = message;
    notifyListeners();
  }

  void _onLifecycle() {
    if (_generation != lifecycle.generation) {
      _generation = lifecycle.generation;
      _clear();
    }
    if (!_disposed) notifyListeners();
  }

  void _clear() {
    _operations.revoke();
    _queue = Future<void>.value();
    _deadline?.cancel();
    _expiry?.cancel();
    _channel?.dispose();
    _channel = null;
    _listener?.dispose();
    _listener = null;
    try {
      _endpoint?.dispose();
    } finally {
      _endpoint = null;
    }
    _confirmed = false;
    _peerReady = false;
    _initiator = false;
    _welcomeSent = false;
    _inspected = false;
    _phase = 0;
    updateDue = false;
    _updatePending = false;
    _updateTransition = null;
    safetyCode = '';
    _messages.clear();
    epoch = 0;
    coordinator = false;
    listeningPort = null;
    stage = SoftwareEphemeralStage.destroyed;
    failure = null;
  }

  void close() => lifecycle.revoke(reason: 'ephemeral_close');

  @override
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    lifecycle.removeListener(_onLifecycle);
    _clear();
    super.dispose();
  }
}

/// Epoch transition orchestration for the ephemeral peer. Kept outside the
/// state owner so the class body stays within the architecture limit; the
/// extension still uses the peer's private, library-scoped state.
extension SoftwareEphemeralEpochUpdates on SoftwareEphemeralPeer {
  Future<void> updateEpochNow() => _serialize(() async {
    if (!_sessionOpen || _updatePending || !coordinator) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.coordinatorRequired,
      );
    }
    await _beginCoordinatorUpdate(_generation);
  });

  Future<void> beginDueUpdate(int generation) async {
    if (_updatePending || !_sessionOpen || !updateDue) return;
    if (coordinator) {
      await _beginCoordinatorUpdate(generation);
    } else {
      await _beginFollowerUpdate(generation);
    }
  }

  Future<void> _beginFollowerUpdate(int generation) async {
    _markUpdatePending();
    _setDeadline(transitionTimeout);
    await _write(
      EphemeralFrameKind.updateRequest,
      _call(EphemeralOperation.requestSend),
      generation,
    );
    if (!_current(generation)) return;
    stage = SoftwareEphemeralStage.updating;
    notifyListeners();
  }

  Future<void> _beginCoordinatorUpdate(int generation) async {
    _markUpdatePending();
    _setDeadline(transitionTimeout);
    await _write(
      EphemeralFrameKind.commit,
      _call(EphemeralOperation.update),
      generation,
    );
    if (!_current(generation)) return;
    _call(EphemeralOperation.commitWritten);
    stage = SoftwareEphemeralStage.waitingForEpochAck;
    _refresh();
  }

  void _markUpdatePending() {
    _updatePending = true;
    _updateStartEpoch = epoch;
    _updateTransition = Completer<void>();
  }

  Future<void> receiveUpdateRequest(Uint8List bytes, int generation) async {
    if (!_sessionOpen || !coordinator) {
      throw StateError('Unexpected epoch update request.');
    }
    _call(EphemeralOperation.requestReceive, bytes);
    if (_current(generation) && !_updatePending) {
      await _beginCoordinatorUpdate(generation);
    }
  }
}

/// Establishes the transport while retaining revocation ownership in the peer.
extension SoftwareEphemeralConnectionSetup on SoftwareEphemeralPeer {
  Future<void> listen(int port) => _start(() async {
    final generation = _generation;
    final listener = await _awaitEstablishment(transport.listen(port));
    if (!_current(generation)) {
      listener.dispose();
      return null;
    }
    _listener = listener;
    listeningPort = listener.port;
    stage = SoftwareEphemeralStage.waitingForPeer;
    notifyListeners();
    if (!_current(generation)) return null;
    final channel = await _awaitEstablishment(listener.accept());
    if (!_current(generation)) {
      channel.dispose();
      return null;
    }
    _listener = null;
    listeningPort = null;
    listener.dispose();
    return channel;
  });

  Future<void> connect(String host, int port, {required String token}) {
    if (!RegExp(r'^[0-9a-fA-F]{32}$').hasMatch(token)) {
      throw const SoftwareEphemeralUsageException(
        SoftwareEphemeralFailure.invalidConnectionToken,
      );
    }
    return _start(
      () => _awaitEstablishment(
        transport.connect(host, port, token: token.toLowerCase()),
      ),
    );
  }
}
