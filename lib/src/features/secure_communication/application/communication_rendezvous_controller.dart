import 'dart:async';
import 'dart:typed_data';

import 'package:cipher_vault_toolbox/src/core/security/sensitive_bytes.dart';

import 'communication_operation_result.dart';
import 'communication_rendezvous_ports.dart';
import 'durable_pairing_ports.dart';

enum CommunicationRendezvousPhase {
  idle,
  roomReady,
  offerPublished,
  peerOfferReady,
}

final class CommunicationRendezvousControllerException implements Exception {
  const CommunicationRendezvousControllerException(this.code);
  final int code;
  @override
  String toString() => 'Rendezvous controller failed ($code).';
}

/// Owns one room. The page obtains the common binding from its native endpoint
/// and revalidates that endpoint before and after every operation. Admission
/// digests remain local; they are never compared between different peers.
final class CommunicationRendezvousController {
  CommunicationRendezvousController({
    required this.port,
    required this.revalidate,
    required this.isCurrent,
    this.onRoomCleared,
  });

  final CommunicationRendezvousPort port;
  final Future<void> Function() revalidate;
  final bool Function() isCurrent;
  final void Function()? onRoomCleared;
  CommunicationRendezvousRoom? _room;
  Uint8List? _peerOffer;
  Timer? _expiry;
  Completer<void>? _waitCancellation;
  CommunicationRendezvousPhase _phase = CommunicationRendezvousPhase.idle;
  bool _published = false;
  bool _busy = false;
  bool _disposed = false;
  int _generation = 0;

  CommunicationRendezvousPhase get phase => _phase;
  bool get busy => _busy;
  bool get open => _room != null;
  bool get canPublish => open && !_busy && !_published;
  bool get canWait => open && !_busy && _peerOffer == null;
  Uint8List? get peerOffer =>
      _peerOffer == null ? null : Uint8List.fromList(_peerOffer!);
  CommunicationRendezvousPeerCredentials? get peerCredentials {
    final room = _room;
    if (room == null ||
        room.creatorToken == null ||
        !room.expiresAt.isAfter(DateTime.now())) {
      return null;
    }
    return CommunicationRendezvousPeerCredentials.fromRoom(room);
  }

  Future<void> createRoom({
    required SecureCommunicationDurableAdmissionHandle admission,
    required Uint8List sessionBinding,
    Duration lifetime = const Duration(seconds: 120),
  }) {
    final expected = Uint8List.fromList(sessionBinding);
    return _run(() async {
      if (_room != null) {
        throw const CommunicationRendezvousControllerException(409);
      }
      final generation = _generation;
      await _check(generation);
      final room = await port.createRoomForSession(
        admission: admission,
        sessionBinding: expected,
        lifetime: lifetime,
      );
      try {
        await _check(generation);
        if (!_sameBytes(expected, room.bindingDigest)) {
          throw const CommunicationRendezvousControllerException(403);
        }
        _adopt(room);
      } on Object {
        await _burn(room);
        rethrow;
      }
    });
  }

  Future<void> adoptPeerCredentials(
    CommunicationRendezvousPeerCredentials credentials, {
    required SecureCommunicationDurableAdmissionHandle admission,
    required Uint8List sessionBinding,
  }) {
    final expected = Uint8List.fromList(sessionBinding);
    return _run(() async {
      if (_room != null) {
        throw const CommunicationRendezvousControllerException(409);
      }
      final generation = _generation;
      await _check(generation);
      if (admission.facts.kind !=
              SecureCommunicationDurablePairingKind.admission ||
          !_sameBytes(expected, credentials.bindingDigest)) {
        throw const CommunicationRendezvousControllerException(403);
      }
      _adopt(credentials.openRoom());
    });
  }

  Future<void> publishOffer(Uint8List signedOffer) async {
    if (_published) throw const CommunicationRendezvousControllerException(409);
    await _run(() async {
      final generation = _generation;
      await _check(generation);
      final room = _requireRoom();
      await port.publishOffer(room, Uint8List.fromList(signedOffer));
      await _check(generation);
      _published = true;
      _phase = CommunicationRendezvousPhase.offerPublished;
    });
  }

  Future<Uint8List> waitForPeerOffer({
    Duration timeout = const Duration(seconds: 30),
  }) async {
    if (_peerOffer != null) {
      throw const CommunicationRendezvousControllerException(409);
    }
    return _runResult(() async {
      final generation = _generation;
      await _check(generation);
      final room = _requireRoom();
      final cancellation = _waitCancellation = Completer<void>();
      try {
        final offer = await port.waitForPeerOffer(
          room,
          timeout: timeout,
          cancellation: cancellation.future,
        );
        await _check(generation);
        if (offer.isEmpty || offer.length > 4096) {
          throw const FormatException('Invalid peer offer.');
        }
        _peerOffer = Uint8List.fromList(offer);
        _phase = CommunicationRendezvousPhase.peerOfferReady;
        return Uint8List.fromList(offer);
      } finally {
        if (!cancellation.isCompleted) cancellation.complete();
        if (identical(_waitCancellation, cancellation)) {
          _waitCancellation = null;
        }
      }
    });
  }

  Future<void> closeRoom() async {
    _generation++;
    final room = _clearRoom();
    final cancellation = _waitCancellation;
    if (cancellation != null && !cancellation.isCompleted) {
      cancellation.complete();
    }
    port.cancelPending();
    if (room != null) await _burn(room);
  }

  Future<void> dispose() async {
    if (_disposed) return;
    _disposed = true;
    try {
      await closeRoom();
    } finally {
      port.close();
    }
  }

  void _adopt(CommunicationRendezvousRoom room) {
    if (!room.expiresAt.isAfter(DateTime.now())) {
      throw const CommunicationRendezvousControllerException(410);
    }
    _room = room;
    _peerOffer = null;
    _phase = CommunicationRendezvousPhase.roomReady;
    _expiry = Timer(
      room.expiresAt.difference(DateTime.now()),
      () => unawaited(closeRoom()),
    );
  }

  CommunicationRendezvousRoom? _clearRoom() {
    _expiry?.cancel();
    _expiry = null;
    final room = _room;
    _room = null;
    _published = false;
    wipeSensitiveListBestEffort(_peerOffer);
    _peerOffer = null;
    _phase = CommunicationRendezvousPhase.idle;
    if (!_disposed && room != null) onRoomCleared?.call();
    return room;
  }

  Future<void> _burn(CommunicationRendezvousRoom room) async {
    try {
      await port.closeRoom(room).timeout(const Duration(milliseconds: 2300));
    } on Object {
      // Local invalidation is complete; unconfirmed remote cleanup relies on TTL.
    }
  }

  Future<void> _check(int generation) async {
    void check() {
      if (_disposed || !isCurrent() || generation != _generation) {
        throw CommunicationOperationIssue.cancelled;
      }
      if (_room != null && !_room!.expiresAt.isAfter(DateTime.now())) {
        throw const CommunicationRendezvousControllerException(410);
      }
    }

    check();
    await revalidate();
    check();
  }

  CommunicationRendezvousRoom _requireRoom() =>
      _room ?? (throw const CommunicationRendezvousControllerException(404));

  static bool _sameBytes(Uint8List left, Uint8List right) {
    if (left.length != right.length) return false;
    var difference = 0;
    for (var index = 0; index < left.length; index++) {
      difference |= left[index] ^ right[index];
    }
    return difference == 0;
  }

  Future<void> _run(Future<void> Function() action) => _runResult(action);

  Future<T> _runResult<T>(Future<T> Function() action) async {
    if (_disposed || _busy) {
      throw const CommunicationRendezvousControllerException(409);
    }
    _busy = true;
    final generation = _generation;
    try {
      return await action();
    } on Object {
      if (generation == _generation) {
        final room = _clearRoom();
        if (room != null) await _burn(room);
      }
      rethrow;
    } finally {
      _busy = false;
    }
  }
}
